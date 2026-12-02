package tenant

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/sandbox"
)

const crUID = 60600

type testEnv struct {
	s  *Server
	h  *handler
	b  *fakeBackend
	au *memAudit
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	b := newFakeBackend()
	au := &memAudit{}
	s := &Server{Backend: b, Audit: au, Logf: t.Logf, ReadyTimeout: 1500 * time.Millisecond}
	return &testEnv{s: s, h: &handler{s: s, projectID: b.project.ID, crUID: crUID}, b: b, au: au}
}

// call serves one request as peer uid and returns the recorder.
func (e *testEnv) call(uid uint32, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r = r.WithContext(WithPeer(r.Context(), Peer{UID: uid, GID: uid, PID: 4242}))
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *testEnv) lastEvent(t *testing.T) audit.Event {
	t.Helper()
	evs := e.au.list()
	if len(evs) == 0 {
		t.Fatal("no audit event")
	}
	return evs[len(evs)-1]
}

func errorOf(w *httptest.ResponseRecorder) string {
	var e Error
	_ = json.Unmarshal(w.Body.Bytes(), &e)
	return e.Error
}

func TestPeerCheck(t *testing.T) {
	e := newTestEnv(t)
	for _, uid := range []uint32{0, crUID + 1, 50000, 1000} {
		w := e.call(uid, "GET", "/v1/tenant/whoami", "")
		if w.Code != http.StatusForbidden {
			t.Errorf("uid %d: status %d, want 403", uid, w.Code)
		}
		ev := e.lastEvent(t)
		a := argsOf(ev)
		if ev.Result != audit.ResultDenied || a.PeerUID != uid || a.PeerPID != 4242 || ev.Actor != "tenant:"+e.b.project.ID {
			t.Errorf("uid %d: audit %+v args %+v", uid, ev, a)
		}
	}
	// No peer credentials at all.
	r := httptest.NewRequest("GET", "/v1/tenant/whoami", nil)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || !strings.Contains(errorOf(w), "peer") {
		t.Errorf("no peer: %d %q", w.Code, w.Body.String())
	}

	w = e.call(crUID, "GET", "/v1/tenant/whoami", "")
	var who Whoami
	if err := json.Unmarshal(w.Body.Bytes(), &who); err != nil || w.Code != http.StatusOK {
		t.Fatalf("whoami: %d %s", w.Code, w.Body.String())
	}
	want := Ceiling{Image: "localhost/app:1", CPUMillis: 2000, MemBytes: 1 << 30, PidsLimit: 512, MaxSandboxes: 3}
	if who.Project != "app" || who.PeerUID != crUID || who.Ceiling != want || who.BaseBranch != "" {
		t.Errorf("whoami %+v", who)
	}
	if got := baseBranch(db.Project{RepoURL: "git@h:a.git", BaseBranch: "trunk", DeployKeyPub: "ssh-ed25519 A",
		DeployKeySealed: []byte{1}}); got != "trunk" {
		t.Errorf("base branch of a project with a repository: %q", got)
	}
	if ev := e.lastEvent(t); ev.Tool != "tenant.whoami" || ev.Result != audit.ResultOK {
		t.Errorf("whoami audit %+v", ev)
	}
}

func TestCreateListGet(t *testing.T) {
	e := newTestEnv(t)
	w := e.call(crUID, "POST", "/v1/tenant/sandboxes", `{"cpu_millis": 500}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var sb Sandbox
	if err := json.Unmarshal(w.Body.Bytes(), &sb); err != nil {
		t.Fatal(err)
	}
	if !ValidSandboxID(sb.ID) || sb.Status != db.StatusRunning || sb.CPUMillis != 500 || sb.MemBytes != 1<<30 || sb.PidsLimit != 512 {
		t.Errorf("created %+v", sb)
	}
	if calls := e.b.callList(); !slices.Equal(calls, []string{"create " + sb.ID, "start " + sb.ID}) {
		t.Errorf("backend calls %q", calls)
	}
	if e.b.ex.lastCfg().Cmd != nil {
		t.Error("the ready check started a stream")
	}
	stored, _ := e.b.Sandboxes(context.Background(), e.b.project.ID)
	if len(stored) != 1 || stored[0].Origin != db.OriginTenant {
		t.Fatalf("stored %+v", stored)
	}
	evs := e.au.list()
	if len(evs) != 1 || evs[0].Tool != "tenant.create" || evs[0].Result != audit.ResultOK || argsOf(evs[0]).Sandbox != sb.ID ||
		argsOf(evs[0]).Create == nil || argsOf(evs[0]).Create.CPUMillis != 500 {
		t.Errorf("create audit %+v", evs)
	}

	w = e.call(crUID, "GET", "/v1/tenant/sandboxes", "")
	var list []Sandbox
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0].ID != sb.ID {
		t.Errorf("list: %d %s", w.Code, w.Body.String())
	}
	w = e.call(crUID, "GET", "/v1/tenant/sandboxes/"+sb.ID, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), sb.ID) {
		t.Errorf("get: %d %s", w.Code, w.Body.String())
	}
	if ev := e.lastEvent(t); ev.SandboxID != stored[0].ID {
		t.Errorf("get audit sandbox %q, want %q", ev.SandboxID, stored[0].ID)
	}
}

func TestCreateCeiling(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		owners int
		status int
		reason string
	}{
		{"other image", `{"image": "docker.io/evil:1"}`, 0, 403, "image"},
		{"cpu above", `{"cpu_millis": 2001}`, 0, 403, "cpu_millis"},
		{"memory above", `{"mem_bytes": 1073741825}`, 0, 403, "mem_bytes"},
		{"pids above", `{"pids_limit": 513}`, 0, 403, "pids_limit"},
		{"negative", `{"cpu_millis": -1}`, 0, 400, "negative"},
		{"cpu below minimum", `{"cpu_millis": 1}`, 0, 400, "below"},
		{"unknown field", `{"privileged": true}`, 0, 400, "invalid body"},
		{"project field", `{"project": "other"}`, 0, 400, "invalid body"},
		{"trailing data", `{} {}`, 0, 400, "invalid body"},
		{"no body", ``, 0, 400, "invalid body"},
		{"huge body", `{"image": "` + strings.Repeat("a", maxCreateBody) + `"}`, 0, 400, "invalid body"},
		{"limit reached by owner sandboxes", `{}`, 3, 403, "sandbox limit reached"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			for i := range tt.owners {
				e.b.add(db.Sandbox{Slug: fmt.Sprintf("owner%d", i), Origin: db.OriginCLI})
			}
			w := e.call(crUID, "POST", "/v1/tenant/sandboxes", tt.body)
			if w.Code != tt.status || !strings.Contains(errorOf(w), tt.reason) {
				t.Fatalf("status %d %q, want %d %q", w.Code, errorOf(w), tt.status, tt.reason)
			}
			if calls := e.b.callList(); len(calls) != 0 {
				t.Errorf("backend called: %q", calls)
			}
			if ev := e.lastEvent(t); ev.Result != audit.ResultDenied || !strings.Contains(ev.Detail, tt.reason) {
				t.Errorf("audit %+v", ev)
			}
		})
	}
	// The project's own image may be named.
	e := newTestEnv(t)
	if w := e.call(crUID, "POST", "/v1/tenant/sandboxes", `{"image": "localhost/app:1"}`); w.Code != http.StatusCreated {
		t.Errorf("project image: %d %s", w.Code, w.Body.String())
	}
}

func TestCreateFailures(t *testing.T) {
	t.Run("ceiling race", func(t *testing.T) {
		e := newTestEnv(t)
		e.b.createErr = fmt.Errorf("%w: full", sandbox.ErrCeiling)
		w := e.call(crUID, "POST", "/v1/tenant/sandboxes", `{}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("status %d", w.Code)
		}
		evs := e.au.list()
		if len(evs) != 2 || evs[0].Result != audit.ResultOK || evs[1].Tool != "tenant.create.result" || evs[1].Result != audit.ResultError {
			t.Errorf("audit %+v", evs)
		}
	})
	t.Run("start fails", func(t *testing.T) {
		e := newTestEnv(t)
		e.b.startErr = fmt.Errorf("pod start failed")
		w := e.call(crUID, "POST", "/v1/tenant/sandboxes", `{}`)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("status %d", w.Code)
		}
		calls := e.b.callList()
		if len(calls) != 3 || !strings.HasPrefix(calls[2], "delete ") {
			t.Errorf("backend calls %q, want create, start, delete", calls)
		}
	})
	t.Run("never ready", func(t *testing.T) {
		e := newTestEnv(t)
		e.b.ex.notReady = true
		w := e.call(crUID, "POST", "/v1/tenant/sandboxes", `{}`)
		if w.Code != http.StatusGatewayTimeout {
			t.Fatalf("status %d", w.Code)
		}
		if sbs, _ := e.b.Sandboxes(context.Background(), e.b.project.ID); len(sbs) != 0 {
			t.Errorf("sandbox left after a failed ready check: %+v", sbs)
		}
	})
}

func TestOtherSandboxesAreInvisible(t *testing.T) {
	e := newTestEnv(t)
	owner := e.b.add(db.Sandbox{Slug: "tabcdefghij", Origin: db.OriginCLI})      // the owner's, with a tenant-like slug
	dash := e.b.add(db.Sandbox{Slug: "tdashboard1", Origin: db.OriginDashboard}) // the owner's, from the dashboard
	other := e.b.add(db.Sandbox{Slug: "totherproj1", Origin: db.OriginTenant, ProjectID: "otherprojecx"})
	mine := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	w := e.call(crUID, "GET", "/v1/tenant/sandboxes", "")
	var list []Sandbox
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0].ID != mine.Slug {
		t.Fatalf("list %s", w.Body.String())
	}
	unknown := e.call(crUID, "GET", "/v1/tenant/sandboxes/tunknown001", "")
	for _, id := range []string{owner.Slug, dash.Slug, other.Slug, "main", "..", "%2e%2e"} {
		for _, req := range []struct{ method, suffix string }{
			{"GET", ""}, {"DELETE", ""}, {"POST", "/start"}, {"POST", "/stop"},
		} {
			w := e.call(crUID, req.method, "/v1/tenant/sandboxes/"+id+req.suffix, "")
			if w.Code != http.StatusNotFound || w.Body.String() != unknown.Body.String() {
				t.Errorf("%s %s%s: %d %s, want the 404 of an unknown ID", req.method, id, req.suffix, w.Code, w.Body.String())
			}
		}
	}
	if calls := e.b.callList(); len(calls) != 0 {
		t.Errorf("backend acted on a sandbox it must not see: %q", calls)
	}
}

func TestActions(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	for _, step := range []struct{ method, suffix, call string }{
		{"POST", "/stop", "stop"}, {"POST", "/start", "start"}, {"DELETE", "", "delete"},
	} {
		w := e.call(crUID, step.method, "/v1/tenant/sandboxes/"+sb.Slug+step.suffix, "")
		if w.Code != http.StatusNoContent {
			t.Fatalf("%s: %d %s", step.call, w.Code, w.Body.String())
		}
		calls := e.b.callList()
		if calls[len(calls)-1] != step.call+" "+sb.Slug {
			t.Errorf("%s: backend calls %q", step.call, calls)
		}
		if ev := e.lastEvent(t); ev.Tool != "tenant."+step.call || ev.SandboxID != sb.ID || ev.Result != audit.ResultOK {
			t.Errorf("%s: audit %+v", step.call, ev)
		}
	}
	if w := e.call(crUID, "POST", "/v1/tenant/sandboxes?project=other", "{}"); w.Code != http.StatusBadRequest {
		t.Errorf("query string: %d", w.Code)
	}
	if w := e.call(crUID, "GET", "/v1/projects", ""); w.Code != http.StatusNotFound {
		t.Errorf("management path: %d", w.Code)
	}
}

func TestAuditFailureStopsTheCall(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	e.au.fail = true
	for _, req := range []struct{ method, path, body string }{
		{"GET", "/v1/tenant/whoami", ""},
		{"POST", "/v1/tenant/sandboxes", "{}"},
		{"POST", "/v1/tenant/sandboxes/" + sb.Slug + "/stop", ""},
		{"DELETE", "/v1/tenant/sandboxes/" + sb.Slug, ""},
		{"GET", "/v1/tenant/sandboxes/tunknown001", ""},
	} {
		w := e.call(crUID, req.method, req.path, req.body)
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s: %d, want 503", req.method, req.path, w.Code)
		}
	}
	if w := e.call(0, "GET", "/v1/tenant/whoami", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("refused peer without audit: %d, want 503", w.Code)
	}
	if calls := e.b.callList(); len(calls) != 0 {
		t.Errorf("acted without an audit event: %q", calls)
	}
}

// execServer serves the handler over loopback TCP with peer uid, so exec
// can hijack a real connection.
func execServer(t *testing.T, e *testEnv, uid uint32) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(e.h)
	srv.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return WithPeer(ctx, Peer{UID: uid, GID: uid, PID: 99})
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// openExec sends an exec request and returns the connection, its reader
// and the response.
func openExec(t *testing.T, addr, id string, spec any, upgrade bool) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	body, _ := json.Marshal(spec)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	req, _ := http.NewRequest("POST", "http://tenant/v1/tenant/sandboxes/"+id+"/exec", strings.NewReader(string(body)))
	if upgrade {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", Protocol)
	}
	req.Header.Set(RequestIDHeader, "req-1")
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	return conn, br, resp
}

func TestExecRoute(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	spec := ExecSpec{Argv: []string{"node", "--secret-arg"}, Env: map[string]string{"GH_TOKEN": "ghp_x", "MODE": "test"}, TimeoutSeconds: 30}
	conn, br, resp := openExec(t, addr, sb.Slug, spec, true)
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != Protocol {
		t.Fatalf("status %d", resp.StatusCode)
	}
	fs := waitStream(t, e.b.ex)
	fs.emit(1, "hi\n")
	fs.end(0)
	var out string
	var exit ExitInfo
	for {
		typ, p, err := ReadFrame(br)
		if err != nil {
			break
		}
		switch typ {
		case FrameStdout:
			out += string(p)
		case FrameExit:
			json.Unmarshal(p, &exit)
		}
	}
	conn.Close()
	if out != "hi\n" || exit.Code == nil || *exit.Code != 0 || exit.Reason != ReasonExit {
		t.Fatalf("out %q exit %+v", out, exit)
	}
	if cfg := e.b.ex.lastCfg(); !slices.Equal(cfg.Env, []string{"MODE=test"}) || e.b.ex.container != sandbox.WorkContainer(sb.ID) {
		t.Errorf("exec env %q container %q", cfg.Env, e.b.ex.container)
	}
	// The end line comes after the session; wait for it.
	var evs []audit.Event
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if evs = e.au.list(); len(evs) == 2 {
			break
		}
	}
	if len(evs) != 2 {
		t.Fatalf("audit events %+v", evs)
	}
	start, done := argsOf(evs[0]), argsOf(evs[1])
	if evs[0].Tool != "tenant.exec" || evs[1].Tool != "tenant.exec.end" || evs[1].Result != audit.ResultOK ||
		start.ReqID != "req-1" || start.Exec == nil || !slices.Equal(start.Exec.EnvNames, []string{"MODE"}) ||
		!slices.Equal(start.Exec.EnvDropped, []string{"GH_TOKEN"}) || start.Exec.Argc != 2 || start.Exec.Argv0 != "node" ||
		done.Exec == nil || done.Exec.ExitCode == nil || *done.Exec.ExitCode != 0 || done.Exec.BytesOut != 3 {
		t.Errorf("audit %+v / %+v", start, done)
	}
	for _, ev := range evs {
		if strings.Contains(string(ev.Args), "ghp_x") || strings.Contains(string(ev.Args), "secret-arg") || strings.Contains(string(ev.Args), "test") {
			t.Errorf("audit holds a value: %s", ev.Args)
		}
	}
}

func TestExecRefusals(t *testing.T) {
	ok := ExecSpec{Argv: []string{"true"}, TimeoutSeconds: 5}
	t.Run("no upgrade", func(t *testing.T) {
		e := newTestEnv(t)
		sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
		_, _, resp := openExec(t, execServer(t, e, crUID), sb.Slug, ok, false)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status %d", resp.StatusCode)
		}
	})
	t.Run("bad spec", func(t *testing.T) {
		e := newTestEnv(t)
		sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
		_, _, resp := openExec(t, execServer(t, e, crUID), sb.Slug, map[string]any{"argv": []string{"-x"}, "timeout_seconds": 5}, true)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status %d", resp.StatusCode)
		}
	})
	t.Run("stopped sandbox", func(t *testing.T) {
		e := newTestEnv(t)
		sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant, Status: db.StatusStopped})
		_, _, resp := openExec(t, execServer(t, e, crUID), sb.Slug, ok, true)
		if resp.StatusCode != http.StatusConflict {
			t.Errorf("status %d", resp.StatusCode)
		}
	})
	t.Run("owner sandbox", func(t *testing.T) {
		e := newTestEnv(t)
		sb := e.b.add(db.Sandbox{Slug: "tabcdefghij", Origin: db.OriginCLI})
		_, _, resp := openExec(t, execServer(t, e, crUID), sb.Slug, ok, true)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("status %d", resp.StatusCode)
		}
	})
	t.Run("no wsm-fs", func(t *testing.T) {
		e := newTestEnv(t)
		e.b.noHelper = true
		sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
		_, _, resp := openExec(t, execServer(t, e, crUID), sb.Slug, ok, true)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("status %d", resp.StatusCode)
		}
	})
	t.Run("wrong peer", func(t *testing.T) {
		e := newTestEnv(t)
		sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
		_, _, resp := openExec(t, execServer(t, e, 50000), sb.Slug, ok, true)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("status %d", resp.StatusCode)
		}
	})
	t.Run("too many", func(t *testing.T) {
		e := newTestEnv(t)
		e.s.MaxExecs = 1
		sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
		addr := execServer(t, e, crUID)
		_, _, first := openExec(t, addr, sb.Slug, ok, true)
		if first.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("first exec: %d", first.StatusCode)
		}
		fs := waitStream(t, e.b.ex)
		_, _, second := openExec(t, addr, sb.Slug, ok, true)
		if second.StatusCode != http.StatusTooManyRequests {
			t.Errorf("second exec: %d, want 429", second.StatusCode)
		}
		fs.end(0)
	})
}

// TestExecValueFilter covers the filter on the control room's own secrets
// (ADR 0024): env values that hold one are dropped, also inside a longer
// value; argv, the workdir or an env name that holds one is refused; the
// audit never holds a value.
func TestExecValueFilter(t *testing.T) {
	pw := strings.Repeat("a1", 16)
	token := strings.Repeat("0f", 32)
	secrets := []string{pw, token}
	noValue := func(t *testing.T, e *testEnv) {
		t.Helper()
		for _, ev := range e.au.list() {
			if strings.Contains(string(ev.Args), pw) || strings.Contains(string(ev.Args), token) ||
				strings.Contains(ev.Detail, pw) || strings.Contains(ev.Detail, token) {
				t.Errorf("audit holds a secret: %s %s", ev.Args, ev.Detail)
			}
		}
	}

	t.Run("env values", func(t *testing.T) {
		e := newTestEnv(t)
		e.b.secrets = secrets
		sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
		spec := ExecSpec{Argv: []string{"node"}, TimeoutSeconds: 30, Env: map[string]string{
			"PG_URL":   "postgres://paperclip:" + pw + "@127.0.0.1:5432/postgres",
			"TOKEN_X":  token,
			"GH_TOKEN": "ghp_x",
			"MODE":     "test",
		}}
		conn, br, resp := openExec(t, execServer(t, e, crUID), sb.Slug, spec, true)
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status %d", resp.StatusCode)
		}
		waitStream(t, e.b.ex).end(0)
		for {
			if _, _, err := ReadFrame(br); err != nil {
				break
			}
		}
		conn.Close()
		if cfg := e.b.ex.lastCfg(); !slices.Equal(cfg.Env, []string{"MODE=test"}) {
			t.Errorf("exec env %q, want only MODE", cfg.Env)
		}
		start := argsOf(e.au.list()[0])
		if start.Exec == nil || !slices.Equal(start.Exec.EnvDropped, []string{"GH_TOKEN", "PG_URL", "TOKEN_X"}) ||
			!slices.Equal(start.Exec.EnvNames, []string{"MODE"}) || start.Exec.Argv0 != "node" {
			t.Errorf("audit %+v", start.Exec)
		}
		noValue(t, e)
	})

	for _, tt := range []struct {
		name string
		spec ExecSpec
	}{
		{"argument", ExecSpec{Argv: []string{"node", "--key=" + token}, TimeoutSeconds: 5}},
		{"argv0", ExecSpec{Argv: []string{"/bin/" + pw}, TimeoutSeconds: 5}},
		{"workdir", ExecSpec{Argv: []string{"true"}, Workdir: "/tmp/" + pw, TimeoutSeconds: 5}},
		{"env name", ExecSpec{Argv: []string{"true"}, Env: map[string]string{"X_" + pw: "1"}, TimeoutSeconds: 5}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.b.secrets = secrets
			sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
			_, _, resp := openExec(t, execServer(t, e, crUID), sb.Slug, tt.spec, true)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status %d, want 403", resp.StatusCode)
			}
			if e.b.ex.lastCfg().Cmd != nil {
				t.Error("the exec reached Podman")
			}
			ev := e.lastEvent(t)
			a := argsOf(ev)
			if ev.Tool != "tenant.exec" || ev.Result != audit.ResultDenied || a.Exec == nil ||
				a.Exec.Argv0 != "" || a.Exec.EnvNames != nil || a.Exec.Argc != len(tt.spec.Argv) {
				t.Errorf("audit %s %s %+v", ev.Tool, ev.Result, a.Exec)
			}
			noValue(t, e)
		})
	}

	t.Run("secrets unavailable", func(t *testing.T) {
		e := newTestEnv(t)
		e.b.secretsErr = fmt.Errorf("cannot open")
		sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
		_, _, resp := openExec(t, execServer(t, e, crUID), sb.Slug, ExecSpec{Argv: []string{"true"}, TimeoutSeconds: 5}, true)
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status %d, want 502", resp.StatusCode)
		}
		if e.b.ex.lastCfg().Cmd != nil {
			t.Error("the exec reached Podman")
		}
	})
}

// TestRealAuditChain runs requests against the real audit table and
// verifies its hash chain.
func TestRealAuditChain(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := db.Open(ctx, filepath.Join(t.TempDir(), "wsm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	e := newTestEnv(t)
	log := audit.New(sqlDB)
	e.s.Audit = log
	e.call(0, "GET", "/v1/tenant/whoami", "")
	e.call(crUID, "GET", "/v1/tenant/whoami", "")
	e.call(crUID, "POST", "/v1/tenant/sandboxes", `{"image": "evil"}`)
	e.call(crUID, "POST", "/v1/tenant/sandboxes", `{}`)
	n, err := log.Verify(ctx)
	if err != nil || n != 4 {
		t.Fatalf("Verify = %d, %v; want 4 events", n, err)
	}
	recs, err := log.List(ctx, 0, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if !strings.HasPrefix(r.Actor, "tenant:") || !strings.HasPrefix(r.Tool, "tenant.") {
			t.Errorf("record %+v", r)
		}
	}
}

// TestAuditStaysBounded checks that the largest valid exec spec still fits
// the audit's argument limit, and that a reason quoting the caller's input
// is cut, so every request leaves an event.
func TestAuditStaysBounded(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := db.Open(ctx, filepath.Join(t.TempDir(), "wsm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	e := newTestEnv(t)
	log := audit.New(sqlDB)
	e.s.Audit = log
	e.b.mu.Lock()
	e.b.cr.EnvDeny = []string{"GH_TOKEN", strings.Repeat("D", MaxEnvName)}
	e.b.mu.Unlock()
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)

	// MaxEnv names of the longest allowed size, two of them denied.
	env := map[string]string{"GH_TOKEN": "x", strings.Repeat("D", MaxEnvName): "x"}
	for i := 0; len(env) < MaxEnv; i++ {
		name := fmt.Sprintf("N%d_", i)
		env[name+strings.Repeat("A", MaxEnvName-len(name))] = "v"
	}
	argv := []string{strings.Repeat("a", 4096), "x"}
	spec := ExecSpec{Argv: argv, Env: env, TimeoutSeconds: 5}
	_, _, resp := openExec(t, addr, sb.Slug, spec, true)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("largest spec: status %d, want 101", resp.StatusCode)
	}
	waitStream(t, e.b.ex).end(0)

	long := ExecSpec{Argv: []string{"true"}, Env: map[string]string{strings.Repeat("L", MaxEnvName+1): "v"}, TimeoutSeconds: 5}
	if _, _, resp := openExec(t, addr, sb.Slug, long, true); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("env name above %d bytes: status %d, want 400", MaxEnvName, resp.StatusCode)
	}
	// A parse error quotes the unknown field; the reason is cut.
	w := e.call(crUID, "POST", "/v1/tenant/sandboxes", `{"`+strings.Repeat("f", 1<<14-8)+`":1}`)
	if w.Code != http.StatusBadRequest || len(errorOf(w)) > maxReason {
		t.Errorf("unknown field: status %d, reason of %d bytes", w.Code, len(errorOf(w)))
	}

	// The exec's decision, its end, the refused spec and the refused
	// create are all in the chain.
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, err := log.Verify(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n == 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Verify = %d events, want 4", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	recs, err := log.List(ctx, 0, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	tools := map[string]int{}
	for _, r := range recs {
		tools[r.Tool]++
		if len(r.Detail) > maxReason {
			t.Errorf("%s: detail of %d bytes", r.Tool, len(r.Detail))
		}
		if strings.Contains(r.ArgsJSON, strings.Repeat("a", maxAuditArgv0Size+1)) {
			t.Errorf("%s: argv[0] not cut in the audit", r.Tool)
		}
	}
	if tools["tenant.exec"] != 2 || tools["tenant.exec.end"] != 1 || tools["tenant.create"] != 1 {
		t.Errorf("audit tools = %v", tools)
	}
}

func TestClipReason(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want int
	}{
		{"short", 5},
		{strings.Repeat("x", maxReason), maxReason},
		{strings.Repeat("x", maxReason+1), maxReason},
		{strings.Repeat("é", maxReason), maxReason - 1},
	} {
		got := clipReason(tt.in)
		if len(got) != tt.want || !utf8.ValidString(got) {
			t.Errorf("clipReason(%d bytes) = %d bytes, valid %v; want %d", len(tt.in), len(got), utf8.ValidString(got), tt.want)
		}
	}
}
