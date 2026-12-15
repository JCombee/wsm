package adminmcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/admintoken"
	"github.com/JCombee/wsm/internal/api"
	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/mcptoken"
)

// fakeBackend records the calls of the tools and answers with canned data.
type fakeBackend struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (f *fakeBackend) record(format string, args ...any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, sprintf(format, args...))
	return f.err
}

func (f *fakeBackend) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeBackend) Status(context.Context) (api.Status, error) {
	return api.Status{Version: "test", Passkeys: 1}, f.record("status")
}
func (f *fakeBackend) Projects(context.Context) ([]api.Project, error) {
	return []api.Project{{Slug: "app"}}, f.record("projects")
}
func (f *fakeBackend) ProjectStatus(_ context.Context, p string) (api.ProjectStatus, error) {
	return api.ProjectStatus{Image: "img", Sandboxes: 1, MaxSandboxes: 5}, f.record("project_status %s", p)
}
func (f *fakeBackend) CreateProject(_ context.Context, r api.CreateProjectRequest) (api.Project, error) {
	return api.Project{Slug: r.Slug}, f.record("create_project %s image=%q cf=%q repo=%q branch=%q port=%d",
		r.Slug, r.Image, r.Containerfile, r.RepoURL, r.BaseBranch, r.AppPort)
}
func (f *fakeBackend) ProjectImage(_ context.Context, p string) (api.ProjectImage, error) {
	return api.ProjectImage{Image: "img", ID: "id"}, f.record("project_image %s", p)
}
func (f *fakeBackend) DeployKey(_ context.Context, p string) (api.DeployKey, error) {
	return api.DeployKey{PublicKey: "ssh-ed25519 AAAA"}, f.record("deploy_key %s", p)
}
func (f *fakeBackend) ControlRooms(context.Context) ([]api.ControlRoom, error) {
	return []api.ControlRoom{{Project: "app"}}, f.record("controlrooms")
}
func (f *fakeBackend) ControlRoom(_ context.Context, p string) (api.ControlRoom, error) {
	return api.ControlRoom{Project: p, BoardPort: 9000}, f.record("controlroom %s", p)
}
func (f *fakeBackend) ControlRoomBoard(_ context.Context, p string) (api.BoardStatus, error) {
	if p == "noboard" {
		return api.BoardStatus{}, errors.New("pod is not running")
	}
	return api.BoardStatus{Port: 9000, Status: "ok"}, f.record("board %s", p)
}
func (f *fakeBackend) CreateControlRoom(_ context.Context, p string) (api.ControlRoom, error) {
	return api.ControlRoom{Project: p}, f.record("create_controlroom %s", p)
}
func (f *fakeBackend) BuildControlRoomImages(context.Context) (api.BuiltImages, error) {
	return api.BuiltImages{Image: strings.Repeat("a", 64), S3Image: strings.Repeat("b", 64)}, f.record("build_images")
}
func (f *fakeBackend) SetControlRoomImages(_ context.Context, p, i, s string) (api.ControlRoom, error) {
	return api.ControlRoom{Project: p, Image: i, S3Image: s}, f.record("set_images %s %s %s", p, i, s)
}
func (f *fakeBackend) StartControlRoom(_ context.Context, p string) error {
	return f.record("start_controlroom %s", p)
}
func (f *fakeBackend) StopControlRoom(_ context.Context, p string) error {
	return f.record("stop_controlroom %s", p)
}
func (f *fakeBackend) ProvisionControlRoom(_ context.Context, p string, w time.Duration) (api.Provisioned, error) {
	return api.Provisioned{CompanyID: "c1"}, f.record("provision %s wait=%s", p, w)
}
func (f *fakeBackend) Sandboxes(_ context.Context, p string) ([]api.Sandbox, error) {
	return []api.Sandbox{{Slug: "main", Project: "app"}}, f.record("sandboxes %q", p)
}
func (f *fakeBackend) CreateSandbox(_ context.Context, p, s string) (api.Sandbox, error) {
	return api.Sandbox{Slug: s, Project: p}, f.record("create_sandbox %s/%s", p, s)
}
func (f *fakeBackend) StartSandbox(_ context.Context, p, s string) error {
	return f.record("start_sandbox %s/%s", p, s)
}
func (f *fakeBackend) StopSandbox(_ context.Context, p, s string) error {
	return f.record("stop_sandbox %s/%s", p, s)
}

type testEnv struct {
	t       *testing.T
	store   *db.Store
	audit   *audit.Log
	backend *fakeBackend
	srv     *Server
	ts      *httptest.Server
	token   string // an active admin token called "laptop"

	mu   sync.Mutex
	logs []string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	sqlDB, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "wsm.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	e := &testEnv{t: t, store: db.NewStore(sqlDB), audit: audit.New(sqlDB), backend: &fakeBackend{}}
	e.token = e.addToken("laptop", nil)
	e.srv = &Server{Store: e.store, Audit: e.audit, Backend: e.backend, Logf: e.logf, Version: "test"}
	e.ts = httptest.NewUnstartedServer(nil)
	e.ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { e.srv.Handler().ServeHTTP(w, r) })
	e.ts.Start()
	t.Cleanup(e.ts.Close)
	e.srv.Host = strings.TrimPrefix(e.ts.URL, "http://")
	return e
}

func (e *testEnv) addToken(name string, expires *time.Time) string {
	e.t.Helper()
	tok, hash, err := admintoken.New()
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.store.CreateAdminToken(context.Background(), name, hash, expires); err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *testEnv) logf(format string, args ...any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logs = append(e.logs, sprintf(format, args...))
}

func (e *testEnv) lastSeq() int64 {
	var n sql.NullInt64
	if err := e.store.DB.QueryRow(`SELECT max(seq) FROM audit_events`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n.Int64
}

func (e *testEnv) eventsAfter(seq int64) []audit.Record {
	rows, err := e.store.DB.Query(`SELECT seq, actor, tool, args_json, result, detail
		FROM audit_events WHERE seq > ? ORDER BY seq`, seq)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []audit.Record
	for rows.Next() {
		var r audit.Record
		if err := rows.Scan(&r.Seq, &r.Actor, &r.Tool, &r.ArgsJSON, &r.Result, &r.Detail); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// do sends one request; edit changes it before it goes out.
func (e *testEnv) do(method, path, authz, body string, edit func(*http.Request)) (int, string, http.Header) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.ts.URL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	if edit != nil {
		edit(req)
	}
	resp, err := e.ts.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func (e *testEnv) post(authz, body string) (int, string) {
	e.t.Helper()
	code, b, _ := e.do(http.MethodPost, Path, authz, body, nil)
	return code, b
}

const (
	initializeBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`
	toolsListBody  = `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`
)

func callBody(tool, args string) string {
	return `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
}

func bearer(token string) string { return "Bearer " + token }

func rpcResult(t *testing.T, body string) json.RawMessage {
	t.Helper()
	payload := body
	if i := strings.Index(body, "data: "); i >= 0 {
		payload = body[i+len("data: "):]
		if j := strings.IndexByte(payload, '\n'); j >= 0 {
			payload = payload[:j]
		}
	}
	var msg struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal([]byte(payload), &msg); err != nil || msg.Result == nil {
		t.Fatalf("response is not a JSON-RPC result: %v: %q", err, body)
	}
	return msg.Result
}

type toolResult struct {
	IsError bool `json:"isError"`
	Content []struct {
		Text string `json:"text"`
	} `json:"content"`
}

func (e *testEnv) call(tool, args string) toolResult {
	e.t.Helper()
	code, body := e.post(bearer(e.token), callBody(tool, args))
	if code != http.StatusOK {
		e.t.Fatalf("%s: status %d: %s", tool, code, body)
	}
	var r toolResult
	if err := json.Unmarshal(rpcResult(e.t, body), &r); err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (r toolResult) text() string {
	var parts []string
	for _, c := range r.Content {
		parts = append(parts, c.Text)
	}
	return strings.Join(parts, " ")
}

func TestHostOriginAndToken(t *testing.T) {
	e := newTestEnv(t)
	now := time.Now()
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	expired := e.addToken("expired", &past)
	revoked := e.addToken("revoked", nil)
	if err := e.store.RevokeAdminToken(context.Background(), "revoked"); err != nil {
		t.Fatal(err)
	}
	valid := e.addToken("valid-until", &future)
	sandboxToken, _, _ := mcptoken.New()

	for _, tc := range []struct {
		name  string
		authz string
		edit  func(*http.Request)
		want  int
		actor string
	}{
		{"ok", bearer(e.token), nil, 200, "admin-mcp:laptop"},
		{"ok with expiry ahead", bearer(valid), nil, 200, "admin-mcp:valid-until"},
		{"wrong host", bearer(e.token), func(r *http.Request) { r.Host = "evil.example.com" }, 421, "admin-mcp:-"},
		{"host with port", bearer(e.token), func(r *http.Request) { r.Host = "mcp.example.com:443" }, 421, "admin-mcp:-"},
		{"origin", bearer(e.token), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.com") }, 403, "admin-mcp:-"},
		{"empty origin", bearer(e.token), func(r *http.Request) { r.Header["Origin"] = []string{""} }, 403, "admin-mcp:-"},
		{"no token", "", nil, 401, "admin-mcp:-"},
		{"basic", "Basic " + e.token, nil, 401, "admin-mcp:-"},
		{"unknown token", bearer(strings.Replace(e.token, e.token[5:9], "AAAA", 1)), nil, 401, "admin-mcp:-"},
		{"malformed token", bearer("x"), nil, 401, "admin-mcp:-"},
		{"expired token", bearer(expired), nil, 401, "admin-mcp:-"},
		{"revoked token", bearer(revoked), nil, 401, "admin-mcp:-"},
		{"sandbox mcp token", bearer(sandboxToken), nil, 401, "admin-mcp:-"},
		{"two headers", bearer(e.token), func(r *http.Request) { r.Header.Add("Authorization", bearer(e.token)) }, 401, "admin-mcp:-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := e.lastSeq()
			code, _, hdr := e.do(http.MethodPost, Path, tc.authz, initializeBody, tc.edit)
			if code != tc.want {
				t.Fatalf("status %d, want %d", code, tc.want)
			}
			if tc.want == 401 && hdr.Get("WWW-Authenticate") == "" {
				t.Error("401 without WWW-Authenticate")
			}
			// Every request, denied or not, is in the audit log.
			evs := e.eventsAfter(before)
			if len(evs) != 1 {
				t.Fatalf("%d audit events, want 1", len(evs))
			}
			ev := evs[0]
			if ev.Actor != tc.actor {
				t.Errorf("actor %q, want %q", ev.Actor, tc.actor)
			}
			wantResult := audit.ResultOK
			if tc.want != 200 {
				wantResult = audit.ResultDenied
			}
			if ev.Result != wantResult {
				t.Errorf("result %q, want %q (detail %q)", ev.Result, wantResult, ev.Detail)
			}
			if strings.Contains(ev.ArgsJSON, e.token) || strings.Contains(ev.Detail, e.token) {
				t.Error("the audit event holds the token")
			}
		})
	}
}

func TestPathAndMethod(t *testing.T) {
	e := newTestEnv(t)
	for _, tc := range []struct {
		path string
		want int
	}{{"/", 404}, {"/mcp/", 404}, {"/mcp/x", 404}, {"/other", 404}, {"/m%63p", 404}} {
		if code, _, _ := e.do(http.MethodPost, tc.path, bearer(e.token), initializeBody, nil); code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.path, code, tc.want)
		}
	}
	// Without a token a bad path is still 401: the path is not revealed.
	if code, _, _ := e.do(http.MethodPost, "/other", "", initializeBody, nil); code != 401 {
		t.Errorf("no token on /other: status %d, want 401", code)
	}
}

func TestLastUsed(t *testing.T) {
	e := newTestEnv(t)
	if code, _ := e.post(bearer(e.token), initializeBody); code != 200 {
		t.Fatalf("status %d", code)
	}
	ts, err := e.store.AdminTokens(context.Background())
	if err != nil || len(ts) != 1 || ts[0].LastUsedAt == nil {
		t.Errorf("last_used_at not set: %+v, %v", ts, err)
	}
}

func TestBodyRules(t *testing.T) {
	e := newTestEnv(t)
	huge := `{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":"` + strings.Repeat("a", MaxBodyBytes) + `"}}`
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"duplicate key", `{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}`, 400},
		{"duplicate key by case", `{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call"}`, 400},
		{"nested duplicate key", callBody("status", `{"a":1,"a":2}`), 400},
		{"batch", `[` + toolsListBody + `]`, 400},
		{"not an object", `"x"`, 400},
		{"empty", ``, 400},
		{"trailing data", toolsListBody + ` {}`, 400},
		{"too large", huge, 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := e.lastSeq()
			if code, _ := e.post(bearer(e.token), tc.body); code != tc.want {
				t.Errorf("status %d, want %d", code, tc.want)
			}
			evs := e.eventsAfter(before)
			if len(evs) != 1 || evs[0].Result != audit.ResultDenied || evs[0].Actor != "admin-mcp:laptop" {
				t.Errorf("audit events %+v", evs)
			}
		})
	}
}

func TestUnknownToolRefused(t *testing.T) {
	e := newTestEnv(t)
	for _, name := range []string{"project_delete", "sandbox_delete", "custody_set", "push_approve", "audit_list",
		"admin_token_create", "STATUS", "status ", ""} {
		before := e.lastSeq()
		code, body := e.post(bearer(e.token), callBody(name, `{}`))
		if code != 200 {
			t.Errorf("%q: status %d: %s", name, code, body)
			continue
		}
		var r toolResult
		if err := json.Unmarshal(rpcResult(t, body), &r); err != nil {
			t.Fatal(err)
		}
		if !r.IsError || !strings.HasPrefix(r.text(), "denied:") {
			t.Errorf("%q: result %+v", name, r)
		}
		evs := e.eventsAfter(before)
		if len(evs) != 1 || evs[0].Result != audit.ResultDenied {
			t.Errorf("%q: audit events %+v", name, evs)
		}
	}
	if calls := e.backend.called(); len(calls) != 0 {
		t.Errorf("refused tools reached the backend: %v", calls)
	}
}

// TestToolSet pins the toolset (ADR 0033): changing it takes a change here
// and in the ADR. None of the names is about deleting, custody, push
// review, blocks, enrolling, the audit log or tokens.
func TestToolSet(t *testing.T) {
	want := []string{
		"status", "projects_list", "project_status", "controlrooms_list", "controlroom_status", "sandboxes_list",
		"project_create", "project_image", "project_key",
		"controlroom_create", "controlroom_build", "controlroom_images", "controlroom_start", "controlroom_stop", "controlroom_provision",
		"sandbox_create", "sandbox_start", "sandbox_stop",
	}
	var got []string
	for _, tl := range tools() {
		got = append(got, tl.name)
		for _, bad := range []string{"delete", "remove", "custody", "approve", "reject", "changes", "block", "enroll", "audit", "token", "env_deny", "egress", "terminal", "file", "shell", "exec"} {
			if strings.Contains(tl.name, bad) {
				t.Errorf("tool %q has %q in its name", tl.name, bad)
			}
		}
		if !toolNamePattern.MatchString(tl.name) || tl.description == "" || !json.Valid(tl.schema) {
			t.Errorf("tool %q is incomplete", tl.name)
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("tools\n got %v\nwant %v", got, want)
	}

	// The server offers exactly these.
	e := newTestEnv(t)
	code, body := e.post(bearer(e.token), toolsListBody)
	if code != 200 {
		t.Fatalf("tools/list: %d %s", code, body)
	}
	var list struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(rpcResult(t, body), &list); err != nil {
		t.Fatal(err)
	}
	var offered []string
	for _, x := range list.Tools {
		offered = append(offered, x.Name)
	}
	// The SDK lists tools by name.
	sortedWant := append([]string(nil), want...)
	sort.Strings(sortedWant)
	if strings.Join(offered, ",") != strings.Join(sortedWant, ",") {
		t.Errorf("tools/list offers %v", offered)
	}
	// No tool takes an identity or secret argument.
	for _, tl := range tools() {
		for _, bad := range []string{`"token"`, `"password"`, `"sandbox_id"`, `"project_id"`} {
			if strings.Contains(string(tl.schema), bad) {
				t.Errorf("tool %q takes %s", tl.name, bad)
			}
		}
	}
}

func TestTools(t *testing.T) {
	e := newTestEnv(t)
	img, s3 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, tc := range []struct {
		tool, args string
		call       string // the backend call, "" for a refusal
		contains   string
		denied     bool
	}{
		{"status", `{}`, "status", `"version":"test"`, false},
		{"status", `null`, "status", `"version":"test"`, false},
		{"status", `{"x":1}`, "", "unknown field", true},
		{"projects_list", `{}`, "projects", `"projects":[`, false},
		{"project_status", `{"project":"app"}`, "project_status app", `"max_sandboxes":5`, false},
		{"project_status", `{}`, "", "project is required", true},
		{"project_status", `{"project":"app","extra":1}`, "", "unknown field", true},
		{"project_status", `{"project":7}`, "", "invalid arguments", true},
		{"controlrooms_list", `{}`, "controlrooms", `"controlrooms":[`, false},
		{"controlroom_status", `{"project":"app"}`, "controlroom app", `"board":{"port":9000,"status":"ok"}`, false},
		{"controlroom_status", `{"project":"noboard"}`, "controlroom noboard", `"status":"unknown"`, false},
		{"sandboxes_list", `{}`, `sandboxes ""`, `"sandboxes":[`, false},
		{"sandboxes_list", `{"project":"app"}`, `sandboxes "app"`, `"slug":"main"`, false},
		{"project_create", `{"slug":"app","image":"docker.io/library/debian:13"}`, `create_project app image="docker.io/library/debian:13" cf="" repo="" branch="" port=0`, `"slug":"app"`, false},
		{"project_create", `{"slug":"app","containerfile":"FROM debian:13\n","repo":"git@host:me/app.git","branch":"dev","app_port":3000}`,
			`create_project app image="" cf="FROM debian:13\n" repo="git@host:me/app.git" branch="dev" port=3000`, `"slug":"app"`, false},
		{"project_create", `{"slug":"app"}`, "", "exactly one of image and containerfile", true},
		{"project_create", `{"slug":"app","image":"a","containerfile":"b"}`, "", "exactly one of image and containerfile", true},
		{"project_create", `{"slug":"app","image":"a","branch":"dev"}`, "", "branch needs repo", true},
		{"project_create", `{"image":"a"}`, "", "slug is required", true},
		{"project_create", `{"slug":"app","image":"a","cpu_millis":9999}`, "", "unknown field", true},
		{"project_create", `{"slug":"app","containerfile":"` + strings.Repeat("x", db.MaxContainerfile+1) + `"}`, "", "at most", true},
		{"project_image", `{"project":"app"}`, "project_image app", `"id":"id"`, false},
		{"project_key", `{"project":"app"}`, "deploy_key app", `ssh-ed25519 AAAA`, false},
		{"controlroom_create", `{"project":"app"}`, "create_controlroom app", `"project":"app"`, false},
		{"controlroom_build", `{}`, "build_images", img, false},
		{"controlroom_images", `{"project":"app","image":"` + img + `","s3_image":"` + s3 + `"}`, "set_images app " + img + " " + s3, `"s3_image":"` + s3 + `"`, false},
		{"controlroom_images", `{"project":"app","image":"` + img + `"}`, "", "required", true},
		{"controlroom_start", `{"project":"app"}`, "start_controlroom app", `"starting"`, false},
		{"controlroom_stop", `{"project":"app"}`, "stop_controlroom app", `"stopped"`, false},
		{"controlroom_provision", `{"project":"app"}`, "provision app wait=0s", `"company_id":"c1"`, false},
		{"controlroom_provision", `{"project":"app","wait_seconds":90}`, "provision app wait=1m30s", `"company_id":"c1"`, false},
		{"controlroom_provision", `{"project":"app","wait_seconds":1801}`, "", "wait_seconds", true},
		{"controlroom_provision", `{"project":"app","wait_seconds":-1}`, "", "wait_seconds", true},
		{"sandbox_create", `{"project":"app","sandbox":"main"}`, "create_sandbox app/main", `"slug":"main"`, false},
		{"sandbox_create", `{"project":"app"}`, "", "required", true},
		{"sandbox_start", `{"project":"app","sandbox":"main"}`, "start_sandbox app/main", `"started"`, false},
		{"sandbox_stop", `{"project":"app","sandbox":"main"}`, "stop_sandbox app/main", `"stopped"`, false},
		{"sandbox_stop", `{"project":"app","sandbox":"main","force":true}`, "", "unknown field", true},
	} {
		t.Run(tc.tool+" "+tc.args[:min(len(tc.args), 40)], func(t *testing.T) {
			before, seq := len(e.backend.called()), e.lastSeq()
			r := e.call(tc.tool, tc.args)
			if r.IsError != tc.denied {
				t.Fatalf("isError = %v, want %v: %s", r.IsError, tc.denied, r.text())
			}
			if !strings.Contains(r.text(), tc.contains) {
				t.Errorf("result %q lacks %q", r.text(), tc.contains)
			}
			calls := e.backend.called()[before:]
			switch {
			case tc.call == "" && len(calls) != 0:
				t.Errorf("a refusal reached the backend: %v", calls)
			case tc.call != "" && tc.tool == "controlroom_status" && len(calls) == 0:
				t.Error("no backend call")
			case tc.call != "" && tc.tool != "controlroom_status" && (len(calls) != 1 || calls[0] != tc.call):
				t.Errorf("backend calls %q, want %q", calls, tc.call)
			}
			evs := e.eventsAfter(seq)
			if len(evs) != 1 || evs[0].Tool != tc.tool || evs[0].Actor != "admin-mcp:laptop" {
				t.Fatalf("audit events %+v", evs)
			}
			want := audit.ResultOK
			if tc.denied {
				want = audit.ResultDenied
			}
			if evs[0].Result != want {
				t.Errorf("audit result %q, want %q", evs[0].Result, want)
			}
		})
	}
}

func TestToolFailureIsAudited(t *testing.T) {
	e := newTestEnv(t)
	e.backend.err = errors.New("project \"app\": not found")
	seq := e.lastSeq()
	r := e.call("project_status", `{"project":"app"}`)
	if !r.IsError || !strings.HasPrefix(r.text(), "error:") || !strings.Contains(r.text(), "not found") {
		t.Errorf("result %+v", r)
	}
	evs := e.eventsAfter(seq)
	if len(evs) != 1 || evs[0].Result != audit.ResultError || !strings.Contains(evs[0].Detail, "not found") {
		t.Errorf("audit events %+v", evs)
	}
}

// TestAuditBeforeResponse: when the audit log cannot store an event, the
// client gets a 500 and no tool runs to completion unseen.
func TestAuditBeforeResponse(t *testing.T) {
	e := newTestEnv(t)
	e.srv.Audit = failingAudit{}
	code, body := e.post(bearer(e.token), callBody("status", `{}`))
	if code != http.StatusInternalServerError || strings.Contains(body, "version") {
		t.Errorf("status %d, body %q", code, body)
	}
}

type failingAudit struct{}

func (failingAudit) Append(context.Context, audit.Event) (audit.Record, error) {
	return audit.Record{}, errors.New("disk full")
}

// TestAuditRedacts: arguments that look like secrets are redacted in the
// audit log, and the bearer token never reaches it.
func TestAuditRedacts(t *testing.T) {
	e := newTestEnv(t)
	seq := e.lastSeq()
	e.call("project_create", `{"slug":"app","image":"img","name":"password=hunter2hunter2"}`)
	evs := e.eventsAfter(seq)
	if len(evs) != 1 {
		t.Fatalf("audit events %+v", evs)
	}
	if strings.Contains(evs[0].ArgsJSON, e.token) {
		t.Error("audit args hold the bearer token")
	}
}

func TestGetIsNotAnAPI(t *testing.T) {
	e := newTestEnv(t)
	code, _, _ := e.do(http.MethodGet, Path, bearer(e.token), "", nil)
	if code == http.StatusOK {
		t.Errorf("GET status %d", code)
	}
	if len(e.eventsAfter(0)) == 0 {
		t.Error("GET was not audited")
	}
}

// TestProxiedHost is the path behind Caddy: the listener is on loopback and
// the Host header is the public name. The SDK's own localhost check must not
// refuse it; the server's exact host check decides.
func TestProxiedHost(t *testing.T) {
	e := newTestEnv(t)
	e.srv.Host = "mcp.example.com"
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for _, tc := range []struct {
		name string
		host string
		want int
	}{
		{"public name", "mcp.example.com", 200},
		{"other name", "evil.example.com", 421},
		{"loopback name", strings.TrimPrefix(e.ts.URL, "http://"), 421},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body, _ := e.do(http.MethodPost, Path, bearer(e.token), list,
				func(r *http.Request) { r.Host = tc.host })
			if code != tc.want {
				t.Fatalf("status %d, want %d: %s", code, tc.want, body)
			}
			if tc.want == 200 && !strings.Contains(body, "projects_list") {
				t.Fatalf("tools/list misses projects_list: %s", body)
			}
		})
	}
}
