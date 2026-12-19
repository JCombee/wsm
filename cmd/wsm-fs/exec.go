package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/JCombee/wsm/internal/fsproto"
)

// procIO is the standard I/O a command inherits.
type procIO struct {
	stdin          *os.File
	stdout, stderr *os.File
}

// checkPIDFile checks that p is an exec PID file directly in dir.
func checkPIDFile(p, dir string) error {
	if filepath.Dir(p) != dir || !fsproto.ValidPIDFileName(filepath.Base(p)) {
		return fmt.Errorf("pid file %q is not %s/.wsm-exec-<16 hex>.pid", p, dir)
	}
	return nil
}

func parseSeconds(s string, max int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > max || strconv.Itoa(n) != s {
		return 0, fmt.Errorf("seconds %q must be 1-%d", s, max)
	}
	return n, nil
}

// runExec implements "wsm-fs exec <pidfile> <timeout> -- <argv...>" with
// PID files in pidDir and returns the exit code.
func runExec(args []string, pidDir string, pio procIO, killAfter time.Duration) int {
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(pio.stderr, "wsm-fs: exec: "+format+"\n", a...)
		return code
	}
	if len(args) < 4 || args[2] != "--" {
		return fail(fsproto.ExitSetupFailed, "usage: wsm-fs exec <pidfile> <timeout-seconds> -- <argv...>")
	}
	pidFile := args[0]
	if err := checkPIDFile(pidFile, pidDir); err != nil {
		return fail(fsproto.ExitSetupFailed, "%v", err)
	}
	argv := args[3:]
	if argv[0] == "" {
		return fail(fsproto.ExitSetupFailed, "empty command")
	}
	maxTimeout := fsproto.MaxExecTimeout
	if len(argv) == 2 && argv[0] == fsproto.Binary && argv[1] == fsproto.OpConnect {
		maxTimeout = fsproto.MaxConnectDuration
	}
	timeout, err := parseSeconds(args[1], maxTimeout)
	if err != nil {
		return fail(fsproto.ExitSetupFailed, "timeout: %v", err)
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		code := fsproto.ExitNotFound
		if errors.Is(err, fs.ErrPermission) {
			code = fsproto.ExitCannotRun
		}
		return fail(code, "%v", err)
	}

	// Signals to wsm-fs itself go on to the command's group.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigs)

	cmd := &exec.Cmd{
		Path: path, Args: argv,
		Stdin: pio.stdin, Stdout: pio.stdout, Stderr: pio.stderr,
		// A new process group, so stop and the deadline reach everything
		// the command starts, unless it leaves the group itself.
		SysProcAttr: &syscall.SysProcAttr{Setpgid: true},
	}
	if err := cmd.Start(); err != nil {
		code := fsproto.ExitCannotRun
		if errors.Is(err, fs.ErrNotExist) {
			code = fsproto.ExitNotFound
		}
		return fail(code, "%v", err)
	}
	pgid := cmd.Process.Pid
	if err := writePIDFile(pidFile, pgid); err != nil {
		syscall.Kill(-pgid, syscall.SIGKILL)
		cmd.Wait()
		return fail(fsproto.ExitSetupFailed, "%v", err)
	}
	defer os.Remove(pidFile)

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.NewTimer(time.Duration(timeout) * time.Second)
	defer deadline.Stop()
	for {
		select {
		case err := <-done:
			return exitCode(err)
		case s := <-sigs:
			syscall.Kill(-pgid, s.(syscall.Signal))
		case <-deadline.C:
			syscall.Kill(-pgid, syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(killAfter):
				syscall.Kill(-pgid, syscall.SIGKILL)
				<-done
			}
			// Whatever is left of the group goes too.
			syscall.Kill(-pgid, syscall.SIGKILL)
			return fsproto.ExitTimeout
		}
	}
}

// writePIDFile creates the PID file; it must not exist yet.
func writePIDFile(path string, pid int) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("pid file: %w", err)
	}
	_, werr := fmt.Fprintf(f, "%d\n", pid)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(path)
		return fmt.Errorf("pid file: %w", werr)
	}
	return nil
}

// exitCode maps the result of Wait to a shell-style exit code.
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	return fsproto.ExitSetupFailed
}

// runStop implements "wsm-fs stop <pidfile> <grace>" and returns the exit
// code. It prints none, gone, term or kill.
func runStop(args []string, pidDir string, stdout, stderr io.Writer, wait time.Duration) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "wsm-fs: stop: usage: wsm-fs stop <pidfile> <grace-seconds>")
		return 2
	}
	if err := checkPIDFile(args[0], pidDir); err != nil {
		fmt.Fprintf(stderr, "wsm-fs: stop: %v\n", err)
		return 2
	}
	grace, err := parseSeconds(args[1], fsproto.MaxStopGrace)
	if err != nil {
		fmt.Fprintf(stderr, "wsm-fs: stop: grace: %v\n", err)
		return 2
	}
	// An exec that is just starting writes its PID file a moment later.
	pid, ok := readPIDFile(args[0])
	for end := time.Now().Add(wait); !ok && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
		pid, ok = readPIDFile(args[0])
	}
	if !ok {
		fmt.Fprintln(stdout, "none")
		return 0
	}
	if syscall.Kill(-pid, syscall.SIGTERM) != nil && syscall.Kill(pid, syscall.SIGTERM) != nil {
		fmt.Fprintln(stdout, "gone")
		return 0
	}
	for end := time.Now().Add(time.Duration(grace) * time.Second); time.Now().Before(end); {
		if syscall.Kill(-pid, 0) != nil {
			fmt.Fprintln(stdout, "term")
			return 0
		}
		time.Sleep(100 * time.Millisecond)
	}
	syscall.Kill(-pid, syscall.SIGKILL)
	fmt.Fprintln(stdout, "kill")
	return 0
}

// readPIDFile reads a PID of 2 or more. 0, 1 and negative numbers would
// make kill reach the caller's own group or every process.
func readPIDFile(path string) (int, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 32))
	if err != nil {
		return 0, false
	}
	s := strings.TrimSuffix(string(data), "\n")
	pid, err := strconv.Atoi(s)
	if err != nil || pid < 2 || strconv.Itoa(pid) != s {
		return 0, false
	}
	return pid, true
}
