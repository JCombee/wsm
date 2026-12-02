package tenant

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/fsproto"
)

func TestExecSpecValidate(t *testing.T) {
	ok := func() ExecSpec {
		return ExecSpec{Argv: []string{"sh", "-c", "true"}, Env: map[string]string{"A": "x\ny=z"}, TimeoutSeconds: 10}
	}
	tests := []struct {
		name   string
		change func(*ExecSpec)
		want   string
	}{
		{"valid", func(*ExecSpec) {}, ""},
		{"empty env value", func(s *ExecSpec) { s.Env["EMPTY"] = "" }, ""},
		{"no argv", func(s *ExecSpec) { s.Argv = nil }, "argv"},
		{"65 args", func(s *ExecSpec) { s.Argv = make([]string, MaxArgs+1); s.Argv[0] = "x" }, "argv"},
		{"NUL in argv", func(s *ExecSpec) { s.Argv[2] = "a\x00b" }, "NUL"},
		{"dash argv0", func(s *ExecSpec) { s.Argv[0] = "-x" }, "argv[0]"},
		{"empty argv0", func(s *ExecSpec) { s.Argv[0] = "" }, "argv[0]"},
		{"big argv", func(s *ExecSpec) { s.Argv[2] = strings.Repeat("a", MaxArgvBytes) }, "argv"},
		{"bad env name", func(s *ExecSpec) { s.Env["1A"] = "x" }, "name"},
		{"env name with =", func(s *ExecSpec) { s.Env["A=B"] = "x" }, "name"},
		{"NUL in env", func(s *ExecSpec) { s.Env["B"] = "\x00" }, "NUL"},
		{"big env", func(s *ExecSpec) { s.Env["B"] = strings.Repeat("v", MaxEnvBytes) }, "env"},
		{"relative workdir", func(s *ExecSpec) { s.Workdir = "work" }, "workdir"},
		{"unclean workdir", func(s *ExecSpec) { s.Workdir = "/a/../b" }, "workdir"},
		{"no timeout", func(s *ExecSpec) { s.TimeoutSeconds = 0 }, "timeout"},
		{"timeout above 4 h", func(s *ExecSpec) { s.TimeoutSeconds = fsproto.MaxExecTimeout + 1 }, "timeout"},
		{"output limit too high", func(s *ExecSpec) { s.StdoutLimit = MaxOutputCap + 1 }, "limit"},
		{"negative output limit", func(s *ExecSpec) { s.StderrLimit = -1 }, "limit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := ok()
			tt.change(&s)
			err := s.Validate()
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				if s.StdoutLimit != DefaultOutputCap || s.StderrLimit != DefaultOutputCap {
					t.Fatalf("default limits not set: %d %d", s.StdoutLimit, s.StderrLimit)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate = %v, want an error about %q", err, tt.want)
			}
		})
	}
}

func TestAuditInfoHasNoValues(t *testing.T) {
	s := ExecSpec{Argv: []string{"node", "--token=SECRET1"}, Env: map[string]string{"TOKEN": "SECRET2", "A": "1"}, TimeoutSeconds: 5}
	info := s.auditInfo()
	got := strings.Join(append([]string{info.Argv0}, info.EnvNames...), " ")
	if strings.Contains(got, "SECRET") || info.Argc != 2 || got != "node A TOKEN" {
		t.Fatalf("audit info %+v", info)
	}
	long := ExecSpec{Argv: []string{strings.Repeat("x", 1000)}, TimeoutSeconds: 5}
	if n := len(long.auditInfo().Argv0); n != maxAuditArgv0Size {
		t.Errorf("argv0 kept %d bytes, want %d", n, maxAuditArgv0Size)
	}
}

func TestDropEnv(t *testing.T) {
	s := ExecSpec{Env: map[string]string{"GH_TOKEN": "x", "PATH": "/bin", "DATABASE_URL": "postgres://u:p@h/d"}}
	dropped := s.dropEnv([]string{"DATABASE_URL", "GH_TOKEN", "NOT_SENT"})
	if !slices.Equal(dropped, []string{"DATABASE_URL", "GH_TOKEN"}) {
		t.Errorf("dropped %q", dropped)
	}
	if len(s.Env) != 1 || s.Env["PATH"] != "/bin" {
		t.Errorf("env after drop %q", s.Env)
	}
	if got := s.envList(); !slices.Equal(got, []string{"PATH=/bin"}) {
		t.Errorf("envList %q", got)
	}
}

func TestFrames(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FrameStdout, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&buf, FrameStdinEOF, nil); err != nil {
		t.Fatal(err)
	}
	typ, p, err := ReadFrame(&buf)
	if err != nil || typ != FrameStdout || string(p) != "hello" {
		t.Fatalf("frame 1: %x %q %v", typ, p, err)
	}
	typ, p, err = ReadFrame(&buf)
	if err != nil || typ != FrameStdinEOF || len(p) != 0 {
		t.Fatalf("frame 2: %x %q %v", typ, p, err)
	}
	if _, _, err := ReadFrame(&buf); err != io.EOF {
		t.Fatalf("after the last frame: %v, want EOF", err)
	}
	if err := WriteFrame(&buf, FrameStdout, make([]byte, MaxFramePayload+1)); err == nil {
		t.Error("an oversized frame was written")
	}
	// A declared size above the maximum is refused before reading it.
	if _, _, err := ReadFrame(bytes.NewReader([]byte{FrameStdin, 0xff, 0xff, 0xff, 0xff})); err == nil ||
		!strings.Contains(err.Error(), "too large") {
		t.Errorf("huge declared size: %v", err)
	}
	if _, _, err := ReadFrame(bytes.NewReader([]byte{FrameStdin, 0, 0, 0, 5, 'a'})); err != io.ErrUnexpectedEOF {
		t.Errorf("truncated payload: %v, want ErrUnexpectedEOF", err)
	}
	// frameWriter splits a payload above the frame maximum.
	buf.Reset()
	fw := &frameWriter{w: &buf}
	if err := fw.write(FrameStderr, make([]byte, MaxFramePayload+3)); err != nil {
		t.Fatal(err)
	}
	_, p1, _ := ReadFrame(&buf)
	_, p2, _ := ReadFrame(&buf)
	if len(p1) != MaxFramePayload || len(p2) != 3 {
		t.Errorf("split into %d and %d bytes", len(p1), len(p2))
	}
}

func TestParseRoute(t *testing.T) {
	tests := []struct {
		method, path string
		route, id    string
		status       int
	}{
		{"GET", "/v1/tenant/whoami", routeWhoami, "", 0},
		{"POST", "/v1/tenant/whoami", routeWhoami, "", 405},
		{"GET", "/v1/tenant/sandboxes", routeList, "", 0},
		{"POST", "/v1/tenant/sandboxes", routeCreate, "", 0},
		{"PUT", "/v1/tenant/sandboxes", "sandboxes", "", 405},
		{"GET", "/v1/tenant/sandboxes/tabc", routeGet, "tabc", 0},
		{"DELETE", "/v1/tenant/sandboxes/tabc", routeDelete, "tabc", 0},
		{"PATCH", "/v1/tenant/sandboxes/tabc", "sandbox", "tabc", 405},
		{"POST", "/v1/tenant/sandboxes/tabc/start", routeStart, "tabc", 0},
		{"POST", "/v1/tenant/sandboxes/tabc/stop", routeStop, "tabc", 0},
		{"POST", "/v1/tenant/sandboxes/tabc/exec", routeExec, "tabc", 0},
		{"GET", "/v1/tenant/sandboxes/tabc/exec", routeExec, "tabc", 405},
		{"POST", "/v1/tenant/sandboxes/tabc/restart", routeUnknown, "", 404},
		{"GET", "/v1/projects", routeUnknown, "", 404},
		{"GET", "/v1/tenant/projects/x/sandboxes", routeUnknown, "", 404},
		{"GET", "/v1/tenant/code/bundle", routeCode, "", 0},
		{"POST", "/v1/tenant/code/bundle", routeCode, "", 405},
		{"GET", "/v1/tenant/code", routeUnknown, "", 404},
		{"GET", "/v1/tenant/code/bundle/x", routeUnknown, "", 404},
	}
	for _, tt := range tests {
		route, id, status := parseRoute(tt.method, tt.path)
		if route != tt.route || id != tt.id || status != tt.status {
			t.Errorf("%s %s = %q %q %d, want %q %q %d", tt.method, tt.path, route, id, status, tt.route, tt.id, tt.status)
		}
	}
}

func TestNewSandboxID(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		id, err := newSandboxID()
		if err != nil || !ValidSandboxID(id) || seen[id] {
			t.Fatalf("newSandboxID = %q, %v", id, err)
		}
		seen[id] = true
	}
	for _, bad := range []string{"", "t", "tABCDEFGHIJ", "x0123456789", "t0123456789a", "t012345678-", "../t01234567"} {
		if ValidSandboxID(bad) {
			t.Errorf("ValidSandboxID(%q) = true", bad)
		}
	}
}
