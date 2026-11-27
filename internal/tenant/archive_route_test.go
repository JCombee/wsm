package tenant

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/fsproto"
	"github.com/JCombee/wsm/internal/sandbox"
)

func TestArchiveSpecValidate(t *testing.T) {
	for _, ok := range []ArchiveSpec{
		{Path: "/workspace", Exclude: []string{"node_modules", "*.log", "-rf"}, TimeoutSeconds: 60},
		{Path: "/", Exclude: []string{".git", "a/b"}, ExcludeExact: true, TimeoutSeconds: fsproto.MaxExecTimeout},
	} {
		if err := ok.Validate(); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	many := slices.Repeat([]string{"x"}, MaxExcludes+1)
	large := slices.Repeat([]string{strings.Repeat("a", maxExclude)}, MaxExcludeBytes/maxExclude+1)
	for _, tt := range []struct {
		name string
		s    ArchiveSpec
	}{
		{"empty path", ArchiveSpec{TimeoutSeconds: 1}},
		{"relative path", ArchiveSpec{Path: "workspace", TimeoutSeconds: 1}},
		{"unclean path", ArchiveSpec{Path: "/a/../b", TimeoutSeconds: 1}},
		{"trailing slash", ArchiveSpec{Path: "/a/", TimeoutSeconds: 1}},
		{"long path", ArchiveSpec{Path: "/" + strings.Repeat("a", maxWorkdir), TimeoutSeconds: 1}},
		{"NUL in the path", ArchiveSpec{Path: "/a\x00b", TimeoutSeconds: 1}},
		{"too many excludes", ArchiveSpec{Path: "/a", Exclude: many, TimeoutSeconds: 1}},
		{"empty exclude", ArchiveSpec{Path: "/a", Exclude: []string{""}, TimeoutSeconds: 1}},
		{"newline in an exclude", ArchiveSpec{Path: "/a", Exclude: []string{"a\nb"}, TimeoutSeconds: 1}},
		{"NUL in an exclude", ArchiveSpec{Path: "/a", Exclude: []string{"a\x00"}, TimeoutSeconds: 1}},
		{"long exclude", ArchiveSpec{Path: "/a", Exclude: []string{strings.Repeat("a", maxExclude+1)}, TimeoutSeconds: 1}},
		{"excludes too large", ArchiveSpec{Path: "/a", Exclude: large, TimeoutSeconds: 1}},
		{"absolute exact exclude", ArchiveSpec{Path: "/a", Exclude: []string{"/etc"}, ExcludeExact: true, TimeoutSeconds: 1}},
		{"climbing exact exclude", ArchiveSpec{Path: "/a", Exclude: []string{"../x"}, ExcludeExact: true, TimeoutSeconds: 1}},
		{"unclean exact exclude", ArchiveSpec{Path: "/a", Exclude: []string{"a/../b"}, ExcludeExact: true, TimeoutSeconds: 1}},
		{"dot exact exclude", ArchiveSpec{Path: "/a", Exclude: []string{"."}, ExcludeExact: true, TimeoutSeconds: 1}},
		{"no timeout", ArchiveSpec{Path: "/a"}},
		{"timeout too long", ArchiveSpec{Path: "/a", TimeoutSeconds: fsproto.MaxExecTimeout + 1}},
	} {
		if err := tt.s.Validate(); err == nil {
			t.Errorf("%s: no error", tt.name)
		}
	}
}

func TestArchiveTarArgv(t *testing.T) {
	s := ArchiveSpec{Path: "/w", Exclude: []string{"-rf", "*.log"}, FollowSymlinks: true}
	want := []string{"tar", "-c", "--format=pax", "--hard-dereference", "-f", "-", "-C", "/w",
		"--exclude=-rf", "--exclude=*.log", "-h", "."}
	if got := s.tarArgv(); !slices.Equal(got, want) {
		t.Errorf("patterns: %q", got)
	}
	s = ArchiveSpec{Path: "/w", Exclude: []string{".git", "a b"}, ExcludeExact: true}
	want = []string{"tar", "-c", "--format=pax", "--hard-dereference", "-f", "-", "-C", "/w",
		"--anchored", "--no-wildcards", "--exclude=./.git", "--exclude=./a b", "."}
	if got := s.tarArgv(); !slices.Equal(got, want) {
		t.Errorf("exact: %q", got)
	}
}

// emitBytes writes one multiplexed frame to the fake stream's output.
func emitBytes(s *fakeStream, stream byte, data []byte) error {
	var hdr [8]byte
	hdr[0] = stream
	binary.BigEndian.PutUint32(hdr[4:], uint32(len(data)))
	_, err := s.outW.Write(append(hdr[:], data...))
	return err
}

// feed writes stdout to the stream in chunks and stops when it is closed.
func feed(s *fakeStream, stdout []byte) {
	for len(stdout) > 0 {
		n := min(4096, len(stdout))
		if emitBytes(s, 1, stdout[:n]) != nil {
			return
		}
		stdout = stdout[n:]
	}
}

// endLast ends the newest stream with code, as wsm-fs stop would.
func (f *fakeExecer) endLast(code int) {
	f.mu.Lock()
	s := f.streams[f.next-1]
	f.mu.Unlock()
	s.end(code)
}

type archiveReply struct {
	status  int
	ctype   string
	body    []byte
	readErr error
}

func (r archiveReply) errorText() string {
	var e Error
	_ = json.Unmarshal(r.body, &e)
	return e.Error
}

// archiveCall sends an archive request to the test server in the
// background and delivers the whole answer.
func archiveCall(t *testing.T, addr, id string, spec any) <-chan archiveReply {
	t.Helper()
	b, _ := json.Marshal(spec)
	ch := make(chan archiveReply, 1)
	go func() {
		c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 30 * time.Second}
		resp, err := c.Post("http://"+addr+Prefix+"sandboxes/"+id+"/archive", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Errorf("archive request: %v", err)
			ch <- archiveReply{}
			return
		}
		defer resp.Body.Close()
		body, rerr := io.ReadAll(resp.Body)
		ch <- archiveReply{status: resp.StatusCode, ctype: resp.Header.Get("Content-Type"), body: body, readErr: rerr}
	}()
	return ch
}

// archiveEnd waits for the end line of an archive.
func archiveEnd(t *testing.T, au *memAudit) (audit.Event, archiveAudit) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		for _, ev := range au.list() {
			if ev.Tool == "tenant.archive.end" {
				a := argsOf(ev)
				if a.Archive == nil {
					t.Fatalf("end line without archive args: %s", ev.Args)
				}
				return ev, *a.Archive
			}
		}
	}
	t.Fatal("no archive end line")
	return audit.Event{}, archiveAudit{}
}

// gnuPad pads an archive to a record of 10 KiB, as GNU tar does.
func gnuPad(b []byte) []byte {
	return append(b, make([]byte, 10240-len(b)%10240)...)
}

func tarNames(t *testing.T, b []byte) []string {
	t.Helper()
	var names []string
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names
		}
		if err != nil {
			t.Fatalf("read the archive: %v", err)
		}
		names = append(names, h.Name)
	}
}

func TestArchiveRoute(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	src := gnuPad(mkTar(t,
		member{name: "./", typ: tar.TypeDir, mode: 0o755},
		member{name: "./src/", typ: tar.TypeDir},
		member{name: "./src/main.go", typ: tar.TypeReg, body: strings.Repeat("z", 20000)},
		member{name: "./link", typ: tar.TypeSymlink, link: "src/main.go"},
	))
	spec := ArchiveSpec{Path: "/workspace", Exclude: []string{"node_modules"}, TimeoutSeconds: 30}
	reply := archiveCall(t, addr, sb.Slug, spec)
	fs := waitStream(t, e.b.ex)
	feed(fs, src)
	emitBytes(fs, 2, []byte("tar: warning\n"))
	fs.end(0)
	r := <-reply
	if r.status != http.StatusOK || r.ctype != "application/x-tar" || r.readErr != nil {
		t.Fatalf("status %d type %q read %v", r.status, r.ctype, r.readErr)
	}
	if got := strings.Join(tarNames(t, r.body), " "); got != "src/ src/main.go link" {
		t.Errorf("names %q", got)
	}
	if !bytes.Equal(r.body[len(r.body)-1024:], make([]byte, 1024)) {
		t.Error("the archive has no end marker")
	}
	cfg := e.b.ex.lastCfg()
	if cfg.User != execUser || cfg.AttachStdin || !cfg.AttachStdout || cfg.WorkingDir != "/" || len(cfg.Env) != 0 ||
		!slices.Equal(cfg.Cmd[:2], []string{fsproto.Binary, fsproto.OpExec}) ||
		!slices.Equal(cfg.Cmd[len(cfg.Cmd)-len(spec.tarArgv()):], spec.tarArgv()) || e.b.ex.container != sandbox.WorkContainer(sb.ID) {
		t.Errorf("exec config %+v in %q", cfg, e.b.ex.container)
	}
	ev, done := archiveEnd(t, e.au)
	evs := e.au.list()
	start := argsOf(evs[0])
	if evs[0].Tool != "tenant.archive" || evs[0].Result != audit.ResultOK || start.Archive == nil ||
		start.Archive.Path != "/workspace" || start.Archive.Excludes != 1 || start.Sandbox != sb.Slug {
		t.Errorf("decision %+v args %s", evs[0], evs[0].Args)
	}
	if ev.Result != audit.ResultOK || done.Reason != ReasonExit || done.ExitCode == nil || *done.ExitCode != 0 ||
		done.Files != 1 || done.Dirs != 1 || done.Symlinks != 1 || done.Bytes != 20000 ||
		done.BytesOut != int64(len(src)) || done.BytesErr != 13 || done.BytesSent != int64(len(r.body)) {
		t.Errorf("end line %+v", done)
	}
	for _, ev := range e.au.list() {
		if strings.Contains(string(ev.Args), "node_modules") || strings.Contains(string(ev.Args), "zzz") {
			t.Errorf("the audit holds an exclude or content: %s", ev.Args)
		}
	}
	if e.b.ex.stopRuns() != 0 {
		t.Error("a finished archive was stopped")
	}
}

func TestArchiveRouteRefusesBeforeSending(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	e.b.ex.onStop = func() { e.b.ex.endLast(143) }
	reply := archiveCall(t, addr, sb.Slug, ArchiveSpec{Path: "/workspace", TimeoutSeconds: 30})
	fs := waitStream(t, e.b.ex)
	go feed(fs, mkTar(t, member{name: "etc", typ: tar.TypeSymlink, link: "/etc"}))
	r := <-reply
	if r.status != http.StatusUnprocessableEntity || !strings.Contains(r.errorText(), "absolute path") {
		t.Fatalf("status %d body %q", r.status, r.body)
	}
	ev, done := archiveEnd(t, e.au)
	if ev.Result != audit.ResultDenied || ev.Detail != ReasonRefused || done.Reason != ReasonRefused || done.BytesSent != 0 {
		t.Errorf("end line %+v / %+v", ev, done)
	}
	if e.b.ex.stopRuns() != 1 {
		t.Errorf("stops %d, want 1", e.b.ex.stopRuns())
	}
}

func TestArchiveRouteBreaksTheStream(t *testing.T) {
	// Above holdStart, so the response has begun when it goes wrong.
	big := strings.Repeat("a", 100<<10)
	for _, tt := range []struct {
		name   string
		src    []byte
		code   int // the exit code; -1: wsm stops tar
		reason string
	}{
		{"refused member", mkTar(t, member{name: "big", typ: tar.TypeReg, body: big},
			member{name: "../evil", typ: tar.TypeReg, body: "x"}), -1, ReasonRefused},
		{"member below a symlink", mkTar(t, member{name: "big", typ: tar.TypeReg, body: big},
			member{name: "d", typ: tar.TypeSymlink, link: "."}, member{name: "d/x", typ: tar.TypeReg, body: "x"}), -1, ReasonRefused},
		{"tar failed after a whole archive", mkTar(t, member{name: "big", typ: tar.TypeReg, body: big}), 1, ReasonExit},
		{"tar killed halfway", mkTar(t, member{name: "big", typ: tar.TypeReg, body: big})[:80<<10], 137, ReasonExit},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
			addr := execServer(t, e, crUID)
			e.b.ex.onStop = func() { e.b.ex.endLast(143) }
			reply := archiveCall(t, addr, sb.Slug, ArchiveSpec{Path: "/workspace", TimeoutSeconds: 30})
			fs := waitStream(t, e.b.ex)
			if tt.code < 0 {
				go feed(fs, tt.src)
			} else {
				feed(fs, tt.src)
				fs.end(tt.code)
			}
			r := <-reply
			if r.status != http.StatusOK || r.readErr == nil {
				t.Fatalf("status %d read error %v: the stream was not broken", r.status, r.readErr)
			}
			if len(r.body) >= 1024 && bytes.Equal(r.body[len(r.body)-1024:], make([]byte, 1024)) {
				t.Error("the broken stream ends with an end marker")
			}
			ev, done := archiveEnd(t, e.au)
			if done.Reason != tt.reason || ev.Result == audit.ResultOK || done.BytesSent == 0 {
				t.Errorf("end line %+v / %+v", ev, done)
			}
		})
	}
}

func TestArchiveRouteTarFails(t *testing.T) {
	small := gnuPad(mkTar(t, member{name: "a", typ: tar.TypeReg, body: "x"}))
	for _, tt := range []struct {
		name   string
		stdout []byte
		stderr string
		code   int
		want   string
	}{
		{"missing path", nil, "tar: /nope: Cannot open: No such file or directory\n", 2, "tar exited with code 2: tar: /nope: Cannot open"},
		{"no tar", nil, "", fsproto.ExitNotFound, "tar is not installed in the sandbox"},
		{"whole archive, then exit 1", small, "tar: ./a: file changed as we read it\n", 1, "tar exited with code 1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
			addr := execServer(t, e, crUID)
			reply := archiveCall(t, addr, sb.Slug, ArchiveSpec{Path: "/nope", TimeoutSeconds: 30})
			fs := waitStream(t, e.b.ex)
			feed(fs, tt.stdout)
			if tt.stderr != "" {
				emitBytes(fs, 2, []byte(tt.stderr))
			}
			fs.end(tt.code)
			r := <-reply
			if r.status != http.StatusBadGateway || !strings.HasPrefix(r.errorText(), tt.want) {
				t.Fatalf("status %d body %q", r.status, r.body)
			}
			ev, done := archiveEnd(t, e.au)
			if ev.Result != audit.ResultError || done.Reason != ReasonExit || done.ExitCode == nil || *done.ExitCode != tt.code {
				t.Errorf("end line %+v / %+v", ev, done)
			}
			if strings.Contains(string(ev.Args), "Cannot open") || strings.Contains(string(ev.Args), "changed") {
				t.Errorf("the audit holds stderr: %s", ev.Args)
			}
		})
	}
}

func TestArchiveRouteTimeout(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	reply := archiveCall(t, addr, sb.Slug, ArchiveSpec{Path: "/workspace", TimeoutSeconds: 1})
	fs := waitStream(t, e.b.ex)
	time.Sleep(1100 * time.Millisecond)
	fs.end(fsproto.ExitTimeout)
	r := <-reply
	if r.status != http.StatusGatewayTimeout {
		t.Fatalf("status %d body %q", r.status, r.body)
	}
	if _, done := archiveEnd(t, e.au); done.Reason != ReasonTimeout || !done.TimedOut {
		t.Errorf("end line %+v", done)
	}
}

func TestArchiveRouteClientGone(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	e.b.ex.onStop = func() { e.b.ex.endLast(143) }
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	body := `{"path":"/workspace","timeout_seconds":30}`
	if _, err := io.WriteString(conn, "POST "+Prefix+"sandboxes/"+sb.Slug+"/archive HTTP/1.1\r\nHost: tenant\r\n"+
		"Content-Type: application/json\r\nContent-Length: "+itoa(len(body))+"\r\n\r\n"+body); err != nil {
		t.Fatal(err)
	}
	fs := waitStream(t, e.b.ex)
	// A file that never ends: tar keeps writing until it is stopped.
	var hdr bytes.Buffer
	tw := tar.NewWriter(&hdr)
	tw.WriteHeader(&tar.Header{Name: "big", Typeflag: tar.TypeReg, Size: 1 << 30, Mode: 0o644, Format: tar.FormatPAX})
	go func() {
		if emitBytes(fs, 1, hdr.Bytes()) != nil {
			return
		}
		chunk := make([]byte, 32<<10)
		for emitBytes(fs, 1, chunk) == nil {
		}
	}()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("response %v, err %v", resp, err)
	}
	if _, err := io.ReadFull(resp.Body, make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	ev, done := archiveEnd(t, e.au)
	if done.Reason != ReasonCancel || ev.Result != audit.ResultError {
		t.Errorf("end line %+v / %+v", ev, done)
	}
	if e.b.ex.stopRuns() != 1 {
		t.Errorf("stops %d, want 1", e.b.ex.stopRuns())
	}
}

func TestArchiveRouteRefusals(t *testing.T) {
	const secret = "s3cr3t-value-of-the-control-room"
	e := newTestEnv(t)
	e.b.secrets = []string{secret}
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	stopped := e.b.add(db.Sandbox{Slug: "tstopped001", Origin: db.OriginTenant, Status: db.StatusStopped})
	owners := e.b.add(db.Sandbox{Slug: "towner00001", Origin: db.OriginDashboard})
	route := func(id string) string { return Prefix + "sandboxes/" + id + "/archive" }
	good := `{"path":"/workspace","timeout_seconds":30}`
	for _, tt := range []struct {
		name, method, path, body string
		status                   int
		want                     string
	}{
		{"wrong method", "GET", route(sb.Slug), "", http.StatusMethodNotAllowed, ""},
		{"query", "POST", route(sb.Slug) + "?path=/etc", good, http.StatusBadRequest, ""},
		{"bad body", "POST", route(sb.Slug), `{"path":"/workspace","timeout_seconds":30,"x":1}`, http.StatusBadRequest, "invalid archive spec"},
		{"bad spec", "POST", route(sb.Slug), `{"path":"workspace","timeout_seconds":30}`, http.StatusBadRequest, "clean absolute path"},
		{"secret in the path", "POST", route(sb.Slug), `{"path":"/w/` + secret + `","timeout_seconds":30}`, http.StatusForbidden, "secret"},
		{"secret in an exclude", "POST", route(sb.Slug), `{"path":"/w","exclude":["x` + secret + `"],"timeout_seconds":30}`, http.StatusForbidden, "secret"},
		{"unknown sandbox", "POST", route("tnope000000"), good, http.StatusNotFound, noSuchSandbox},
		{"owner's sandbox", "POST", route(owners.Slug), good, http.StatusNotFound, noSuchSandbox},
		{"stopped sandbox", "POST", route(stopped.Slug), good, http.StatusConflict, "not running"},
	} {
		w := e.call(crUID, tt.method, tt.path, tt.body)
		if w.Code != tt.status || !strings.Contains(errorOf(w), tt.want) {
			t.Errorf("%s: %d %q", tt.name, w.Code, w.Body.String())
		}
		ev := e.lastEvent(t)
		if ev.Result != audit.ResultDenied || strings.Contains(string(ev.Args), secret) {
			t.Errorf("%s: audit %+v %s", tt.name, ev, ev.Args)
		}
	}
	if e.b.ex.next != 0 {
		t.Fatal("a refused request started an exec")
	}

	e.s.MaxExecs = 1
	e.h.execs.Store(1)
	if w := e.call(crUID, "POST", route(sb.Slug), good); w.Code != http.StatusTooManyRequests {
		t.Errorf("over the exec limit: %d %q", w.Code, w.Body.String())
	}
	e.h.execs.Store(0)
	e.b.noHelper = true
	if w := e.call(crUID, "POST", route(sb.Slug), good); w.Code != http.StatusServiceUnavailable {
		t.Errorf("no wsm-fs: %d %q", w.Code, w.Body.String())
	}
	e.b.noHelper = false
	e.au.fail = true
	if w := e.call(crUID, "POST", route(sb.Slug), good); w.Code != http.StatusServiceUnavailable || e.b.ex.next != 0 {
		t.Errorf("audit down: %d %q", w.Code, w.Body.String())
	}
}
