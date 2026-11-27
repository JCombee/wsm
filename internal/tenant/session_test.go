package tenant

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/fsproto"
)

type frame struct {
	typ     byte
	payload []byte
}

// startSession runs a session against fake and returns the client end, the
// frames the client receives, and the session result.
func startSession(t *testing.T, fake *fakeExecer, spec ExecSpec) (net.Conn, <-chan frame, <-chan sessionResult) {
	t.Helper()
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	ss := &session{
		logf: t.Logf, conn: server, br: bufio.NewReader(server), fw: &frameWriter{w: server},
		ex: fake, container: "sbx-x-work", spec: spec, pidFile: fsproto.PIDFile("0123456789abcdef"),
		killDone: make(chan struct{}),
	}
	frames := make(chan frame, 64)
	go func() {
		defer close(frames)
		for {
			typ, p, err := ReadFrame(client)
			if err != nil {
				return
			}
			frames <- frame{typ, p}
		}
	}()
	results := make(chan sessionResult, 1)
	go func() { results <- ss.run() }()
	return client, frames, results
}

func collect(t *testing.T, frames <-chan frame) (stdout, stderr, errs string, exit ExitInfo) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case f, ok := <-frames:
			if !ok {
				return
			}
			switch f.typ {
			case FrameStdout:
				stdout += string(f.payload)
			case FrameStderr:
				stderr += string(f.payload)
			case FrameError:
				errs += string(f.payload)
			case FrameExit:
				if err := json.Unmarshal(f.payload, &exit); err != nil {
					t.Fatal(err)
				}
			}
		case <-timeout:
			t.Fatal("no end of stream")
		}
	}
}

func spec(argv ...string) ExecSpec { return ExecSpec{Argv: argv, TimeoutSeconds: 30} }

// waitStream waits until the session started a stream and returns it.
func waitStream(t *testing.T, fake *fakeExecer) *fakeStream {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		fake.mu.Lock()
		n := fake.next
		var s *fakeStream
		if n > 0 {
			s = fake.streams[n-1]
		}
		fake.mu.Unlock()
		if s != nil {
			return s
		}
	}
	t.Fatal("no exec started")
	return nil
}

func TestSessionExit(t *testing.T) {
	fake := &fakeExecer{}
	_, frames, results := startSession(t, fake, ExecSpec{Argv: []string{"node", "x.js"},
		Env: map[string]string{"K": "v\nw"}, Workdir: "/workspace", TimeoutSeconds: 30})
	fs := waitStream(t, fake)
	go func() {
		fs.emit(1, "out\n")
		fs.emit(2, "err\n")
		fs.end(7)
	}()
	stdout, stderr, errs, exit := collect(t, frames)
	res := <-results
	if stdout != "out\n" || stderr != "err\n" || errs != "" || exit.Code == nil || *exit.Code != 7 || exit.Reason != ReasonExit {
		t.Fatalf("stdout %q stderr %q errs %q exit %+v", stdout, stderr, errs, exit)
	}
	if res.Stopped || fake.stopRuns() != 0 || res.BytesOut != 4 || res.BytesErr != 4 {
		t.Fatalf("result %+v, %d stop runs", res, fake.stopRuns())
	}
	cfg := fake.lastCfg()
	want := []string{fsproto.Binary, "exec", fsproto.PIDFile("0123456789abcdef"), "30", "--", "node", "x.js"}
	if strings.Join(cfg.Cmd, " ") != strings.Join(want, " ") {
		t.Errorf("cmd %q, want %q", cfg.Cmd, want)
	}
	if len(cfg.Env) != 1 || cfg.Env[0] != "K=v\nw" || cfg.User != "1000:1000" || cfg.Privileged ||
		cfg.WorkingDir != "/workspace" || cfg.AttachStdin || cfg.Tty {
		t.Errorf("exec config %+v", cfg)
	}
}

func TestSessionTimeout(t *testing.T) {
	fake := &fakeExecer{}
	s := spec("sleep", "9")
	s.TimeoutSeconds = 1
	_, frames, results := startSession(t, fake, s)
	fs := waitStream(t, fake)
	go func() {
		time.Sleep(1100 * time.Millisecond)
		fs.end(fsproto.ExitTimeout)
	}()
	_, _, _, exit := collect(t, frames)
	<-results
	if !exit.TimedOut || exit.Reason != ReasonTimeout || exit.Stopped || exit.Code == nil || *exit.Code != fsproto.ExitTimeout {
		t.Fatalf("exit %+v", exit)
	}
}

func TestSessionExit124IsNotATimeout(t *testing.T) {
	fake := &fakeExecer{}
	_, frames, results := startSession(t, fake, spec("sh"))
	fs := waitStream(t, fake)
	go fs.end(fsproto.ExitTimeout)
	_, _, _, exit := collect(t, frames)
	<-results
	if exit.TimedOut || exit.Reason != ReasonExit {
		t.Fatalf("a quick exit 124 counted as a timeout: %+v", exit)
	}
}

func TestSessionOutputLimit(t *testing.T) {
	fake := &fakeExecer{}
	s := spec("yes")
	s.StdoutLimit = 10
	_, frames, results := startSession(t, fake, s)
	fs := waitStream(t, fake)
	fake.mu.Lock()
	fake.onStop = func() { fs.end(137) }
	fake.mu.Unlock()
	go fs.emit(1, strings.Repeat("y\n", 10))
	stdout, _, errs, exit := collect(t, frames)
	res := <-results
	if !strings.Contains(errs, "limit of 10 bytes") || !exit.Stopped || exit.Reason != ReasonLimit || fake.stopRuns() != 1 {
		t.Fatalf("errs %q exit %+v result %+v stop runs %d", errs, exit, res, fake.stopRuns())
	}
	if stdout != "" {
		t.Errorf("output beyond the limit reached the client: %q", stdout)
	}
	// The stop goes through wsm-fs stop with the exec's PID file.
	fake.mu.Lock()
	var stop []string
	for _, r := range fake.runs {
		if len(r) > 1 && r[1] == fsproto.OpStop {
			stop = r
		}
	}
	fake.mu.Unlock()
	if want := fsproto.StopArgv(fsproto.PIDFile("0123456789abcdef"), stopGrace); strings.Join(stop, " ") != strings.Join(want, " ") {
		t.Errorf("stop command %q, want %q", stop, want)
	}
}

func TestSessionStopFrame(t *testing.T) {
	fake := &fakeExecer{}
	client, frames, results := startSession(t, fake, spec("sleep", "300"))
	fs := waitStream(t, fake)
	fake.mu.Lock()
	fake.onStop = func() { fs.end(143) }
	fake.mu.Unlock()
	if err := WriteFrame(client, FrameStop, nil); err != nil {
		t.Fatal(err)
	}
	_, _, _, exit := collect(t, frames)
	res := <-results
	if !exit.Stopped || exit.Reason != ReasonStop || res.Reason != ReasonStop || fake.stopRuns() != 1 {
		t.Fatalf("exit %+v result %+v stop runs %d", exit, res, fake.stopRuns())
	}
}

func TestSessionCancelOnDisconnect(t *testing.T) {
	fake := &fakeExecer{}
	client, _, results := startSession(t, fake, spec("sleep", "300"))
	fs := waitStream(t, fake)
	fake.mu.Lock()
	fake.onStop = func() { fs.end(143) }
	fake.mu.Unlock()
	client.Close()
	select {
	case res := <-results:
		if res.Reason != ReasonCancel || !res.Stopped || fake.stopRuns() != 1 {
			t.Fatalf("result %+v stop runs %d", res, fake.stopRuns())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("session did not end after the client left")
	}
}

func TestSessionStdin(t *testing.T) {
	fake := &fakeExecer{}
	s := spec("cat")
	s.Stdin = true
	client, frames, results := startSession(t, fake, s)
	fs := waitStream(t, fake)
	if err := WriteFrame(client, FrameStdin, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(client, FrameStdinEOF, nil); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		fs.mu.Lock()
		done := fs.closedWrite
		fs.mu.Unlock()
		if done {
			break
		}
	}
	fs.end(0)
	_, _, _, exit := collect(t, frames)
	res := <-results
	fs.mu.Lock()
	in, closed := fs.stdin.String(), fs.closedWrite
	fs.mu.Unlock()
	if in != "abc" || !closed || exit.Code == nil || *exit.Code != 0 || res.BytesIn != 3 || !fake.lastCfg().AttachStdin {
		t.Fatalf("stdin %q closed %v exit %+v result %+v", in, closed, exit, res)
	}
}

func TestSessionStdinWithoutStdinIsAProtocolError(t *testing.T) {
	fake := &fakeExecer{}
	client, frames, results := startSession(t, fake, spec("true"))
	fs := waitStream(t, fake)
	fake.mu.Lock()
	fake.onStop = func() { fs.end(143) }
	fake.mu.Unlock()
	if err := WriteFrame(client, FrameStdin, []byte("x")); err != nil {
		t.Fatal(err)
	}
	_, _, errs, exit := collect(t, frames)
	<-results
	if !strings.Contains(errs, "stdin") || exit.Reason != ReasonProtocol {
		t.Fatalf("errs %q exit %+v", errs, exit)
	}
}

func TestSessionStartFailure(t *testing.T) {
	fake := &fakeExecer{startErr: errors.New("no such container")}
	_, frames, results := startSession(t, fake, spec("true"))
	_, _, errs, exit := collect(t, frames)
	res := <-results
	if !strings.Contains(errs, "failed to start") || res.Reason != ReasonError || exit.Reason != "" {
		t.Fatalf("errs %q exit %+v result %+v", errs, exit, res)
	}
}
