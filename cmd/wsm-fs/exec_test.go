package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/fsproto"
)

const token = "0123456789abcdef"

type execRun struct {
	dir     string
	pidFile string
	pio     procIO
	stdin   *os.File // write end of stdin, when the test sends input
}

func newExecRun(t *testing.T, withStdin bool) *execRun {
	t.Helper()
	dir := t.TempDir()
	r := &execRun{dir: dir, pidFile: filepath.Join(dir, ".wsm-exec-"+token+".pid")}
	out, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	errf, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { out.Close(); errf.Close() })
	r.pio.stdout, r.pio.stderr = out, errf
	if withStdin {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pr.Close(); pw.Close() })
		r.pio.stdin, r.stdin = pr, pw
	} else {
		null, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { null.Close() })
		r.pio.stdin = null
	}
	return r
}

func (r *execRun) run(timeout string, argv ...string) int {
	return runExec(append([]string{r.pidFile, timeout, "--"}, argv...), r.dir, r.pio, 300*time.Millisecond)
}

func (r *execRun) output(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// waitPID waits for the PID file and returns the process group in it.
func (r *execRun) waitPID(t *testing.T) int {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if pid, ok := readPIDFile(r.pidFile); ok {
			return pid
		}
	}
	t.Fatal("no pid file")
	return 0
}

// groupGone reports whether the process group is gone within a few seconds.
// Killed members that were reparented stay zombies until their new parent
// (init or a subreaper) reaps them, and kill(2) still finds a zombie, so a
// check right after the kill races with that reaper.
func groupGone(pgid int) bool {
	for deadline := time.Now().Add(3 * time.Second); ; {
		if syscall.Kill(-pgid, 0) != nil {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestExecExitAndOutput(t *testing.T) {
	t.Parallel()
	r := newExecRun(t, false)
	if code := r.run("10", "sh", "-c", "echo out; echo err >&2; exit 3"); code != 3 {
		t.Errorf("exit code %d, want 3", code)
	}
	if got := r.output(t, "stdout"); got != "out\n" {
		t.Errorf("stdout %q", got)
	}
	if got := r.output(t, "stderr"); got != "err\n" {
		t.Errorf("stderr %q", got)
	}
	if _, err := os.Lstat(r.pidFile); !os.IsNotExist(err) {
		t.Errorf("pid file left behind: %v", err)
	}
}

func TestExecStdinAndEnv(t *testing.T) {
	r := newExecRun(t, true)
	t.Setenv("WSM_FS_TEST_VALUE", "from-env")
	go func() {
		r.stdin.Write([]byte("hello\n"))
		r.stdin.Close()
	}()
	if code := r.run("10", "sh", "-c", `cat; printf '%s\n' "$WSM_FS_TEST_VALUE"`); code != 0 {
		t.Errorf("exit code %d", code)
	}
	if got := r.output(t, "stdout"); got != "hello\nfrom-env\n" {
		t.Errorf("stdout %q", got)
	}
}

func TestExecPIDFileNamesTheGroup(t *testing.T) {
	t.Parallel()
	r := newExecRun(t, false)
	done := make(chan int, 1)
	go func() { done <- r.run("10", "sh", "-c", "sleep 0.5") }()
	pgid := r.waitPID(t)
	if got, err := syscall.Getpgid(pgid); err != nil || got != pgid {
		t.Errorf("getpgid(%d) = %d, %v; the command must lead its own group", pgid, got, err)
	}
	if pgid == syscall.Getpgrp() {
		t.Error("the command shares the caller's process group")
	}
	if code := <-done; code != 0 {
		t.Errorf("exit code %d", code)
	}
}

func TestExecTimeout(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		argv []string
	}{
		{"term", []string{"sleep", "30"}},
		{"kill after ignored term", []string{"sh", "-c", `trap "" TERM; sleep 30`}},
		{"background child", []string{"sh", "-c", "sleep 30 & sleep 30"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newExecRun(t, false)
			done := make(chan int, 1)
			start := time.Now()
			go func() { done <- r.run("1", tt.argv...) }()
			pgid := r.waitPID(t)
			select {
			case code := <-done:
				if code != fsproto.ExitTimeout {
					t.Errorf("exit code %d, want %d", code, fsproto.ExitTimeout)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("exec did not end at its deadline")
			}
			if d := time.Since(start); d < time.Second {
				t.Errorf("ended after %v, before the deadline", d)
			}
			if !groupGone(pgid) {
				t.Errorf("process group %d still exists", pgid)
				syscall.Kill(-pgid, syscall.SIGKILL)
			}
		})
	}
}

func TestExecSetupFailures(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := filepath.Join(dir, ".wsm-exec-"+token+".pid")
	tests := []struct {
		name string
		args []string
		code int
	}{
		{"no separator", []string{good, "10", "true"}, fsproto.ExitSetupFailed},
		{"no command", []string{good, "10", "--"}, fsproto.ExitSetupFailed},
		{"empty command", []string{good, "10", "--", ""}, fsproto.ExitSetupFailed},
		{"pid file elsewhere", []string{"/etc/.wsm-exec-" + token + ".pid", "10", "--", "true"}, fsproto.ExitSetupFailed},
		{"pid file name", []string{filepath.Join(dir, "x.pid"), "10", "--", "true"}, fsproto.ExitSetupFailed},
		{"pid file traversal", []string{dir + "/../.wsm-exec-" + token + ".pid", "10", "--", "true"}, fsproto.ExitSetupFailed},
		{"timeout zero", []string{good, "0", "--", "true"}, fsproto.ExitSetupFailed},
		{"timeout too long", []string{good, strconv.Itoa(fsproto.MaxExecTimeout + 1), "--", "true"}, fsproto.ExitSetupFailed},
		{"connect may run past the exec limit", []string{good, strconv.Itoa(fsproto.MaxExecTimeout + 1), "--", fsproto.Binary, fsproto.OpConnect}, fsproto.ExitNotFound},
		{"connect has a limit too", []string{good, strconv.Itoa(fsproto.MaxConnectDuration + 1), "--", fsproto.Binary, fsproto.OpConnect}, fsproto.ExitSetupFailed},
		{"only the bare connect gets it", []string{good, strconv.Itoa(fsproto.MaxExecTimeout + 1), "--", fsproto.Binary, fsproto.OpConnect, "x"}, fsproto.ExitSetupFailed},
		{"timeout padded", []string{good, "010", "--", "true"}, fsproto.ExitSetupFailed},
		{"not found", []string{good, "10", "--", "wsm-fs-no-such-command"}, fsproto.ExitNotFound},
		{"not found path", []string{good, "10", "--", filepath.Join(dir, "missing")}, fsproto.ExitNotFound},
	}
	null, _ := os.Open(os.DevNull)
	defer null.Close()
	var stderr bytes.Buffer
	errf, _ := os.Create(filepath.Join(dir, "stderr"))
	defer errf.Close()
	for _, tt := range tests {
		code := runExec(tt.args, dir, procIO{null, null, errf}, time.Second)
		if code != tt.code {
			t.Errorf("%s: exit code %d, want %d", tt.name, code, tt.code)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "stderr"))
	stderr.Write(b)
	if !strings.Contains(stderr.String(), "wsm-fs: exec:") {
		t.Errorf("stderr %q has no wsm-fs message", stderr.String())
	}
}

func TestExecRefusesExistingPIDFile(t *testing.T) {
	t.Parallel()
	r := newExecRun(t, false)
	if err := os.WriteFile(r.pidFile, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(r.dir, "ran")
	code := r.run("10", "sh", "-c", "sleep 0.3; touch "+marker)
	if code != fsproto.ExitSetupFailed {
		t.Errorf("exit code %d, want %d", code, fsproto.ExitSetupFailed)
	}
	time.Sleep(500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Error("the command kept running without a pid file")
	}
	// A symlink in place of the PID file is refused as well.
	r2 := newExecRun(t, false)
	if err := os.Symlink(filepath.Join(r2.dir, "target"), r2.pidFile); err != nil {
		t.Fatal(err)
	}
	if code := r2.run("10", "true"); code != fsproto.ExitSetupFailed {
		t.Errorf("symlink pid file: exit code %d", code)
	}
	if _, err := os.Lstat(filepath.Join(r2.dir, "target")); err == nil {
		t.Error("wsm-fs followed the symlink")
	}
}

func TestStop(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		argv     []string
		word     string
		wantCode int
	}{
		{"term", []string{"sleep", "30"}, "term", 128 + int(syscall.SIGTERM)},
		{"kill", []string{"sh", "-c", `trap "" TERM; sleep 30`}, "kill", 128 + int(syscall.SIGKILL)},
		{"background child", []string{"sh", "-c", "sleep 30 & wait"}, "term", 128 + int(syscall.SIGTERM)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newExecRun(t, false)
			done := make(chan int, 1)
			go func() { done <- r.run("30", tt.argv...) }()
			pgid := r.waitPID(t)
			time.Sleep(100 * time.Millisecond) // let sh set up its trap
			var out, errb bytes.Buffer
			if code := runStop([]string{r.pidFile, "1"}, r.dir, &out, &errb, time.Second); code != 0 {
				t.Fatalf("stop exit %d: %s", code, errb.String())
			}
			if got := strings.TrimSpace(out.String()); got != tt.word {
				t.Errorf("stop printed %q, want %q", got, tt.word)
			}
			select {
			case code := <-done:
				if code != tt.wantCode {
					t.Errorf("exec exit code %d, want %d", code, tt.wantCode)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("exec did not end after stop")
			}
			if !groupGone(pgid) {
				t.Errorf("process group %d still exists", pgid)
				syscall.Kill(-pgid, syscall.SIGKILL)
			}
		})
	}
}

func TestStopWithoutProcess(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pidFile := filepath.Join(dir, ".wsm-exec-"+token+".pid")
	stop := func() string {
		var out, errb bytes.Buffer
		if code := runStop([]string{pidFile, "1"}, dir, &out, &errb, 0); code != 0 {
			t.Fatalf("stop exit %d: %s", code, errb.String())
		}
		return strings.TrimSpace(out.String())
	}
	if got := stop(); got != "none" {
		t.Errorf("no pid file: %q, want none", got)
	}
	// A PID that cannot be a process here (above pid_max's maximum).
	os.WriteFile(pidFile, []byte(fmt.Sprintf("%d\n", 1<<22+1)), 0o600)
	if got := stop(); got != "gone" {
		t.Errorf("missing process: %q, want gone", got)
	}
	// PIDs that would reach the caller's group or every process.
	for _, bad := range []string{"0\n", "1\n", "-1\n", "-5\n", "01\n", "abc\n", "", "2 3\n"} {
		os.WriteFile(pidFile, []byte(bad), 0o600)
		if got := stop(); got != "none" {
			t.Errorf("pid file %q: %q, want none", bad, got)
		}
	}
	var out, errb bytes.Buffer
	for _, args := range [][]string{
		{pidFile},
		{pidFile, "0"},
		{pidFile, strconv.Itoa(fsproto.MaxStopGrace + 1)},
		{"/etc/passwd", "1"},
	} {
		if code := runStop(args, dir, &out, &errb, 0); code != 2 {
			t.Errorf("stop %q: exit %d, want 2", args, code)
		}
	}
}

func TestExecArgv(t *testing.T) {
	pf := fsproto.PIDFile(token)
	if pf != "/tmp/.wsm-exec-"+token+".pid" || !fsproto.ValidPIDFileName(filepath.Base(pf)) {
		t.Errorf("PIDFile = %q", pf)
	}
	got := fsproto.ExecArgv(pf, 30, []string{"echo", "hi"})
	want := []string{fsproto.Binary, "exec", pf, "30", "--", "echo", "hi"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("ExecArgv = %q", got)
	}
	if err := checkPIDFile(pf, fsproto.ExecPIDDir); err != nil {
		t.Errorf("checkPIDFile(%q): %v", pf, err)
	}
}
