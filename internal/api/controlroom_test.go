package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/cruid"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/helper"
	"github.com/JCombee/wsm/internal/netpolicy"
	"github.com/JCombee/wsm/internal/sandbox"
)

type fakeCRUsers struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeCRUsers) CreateControlRoomUser(_ context.Context, crUID, projectUID int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("create %d %d", crUID, projectUID))
	return nil
}

func (f *fakeCRUsers) DeleteControlRoomUser(_ context.Context, crUID, projectUID int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("delete %d %d", crUID, projectUID))
	return nil
}

// fakeTenants is both the manager's TenantSockets and the API's
// TenantStatus.
type fakeTenants struct {
	mu   sync.Mutex
	open map[string]string
}

func (f *fakeTenants) Open(_ context.Context, p db.Project, _ db.ControlRoom) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.open[p.ID] = fmt.Sprintf("/run/wsm/tenant/%d/tenant.sock", p.LinuxUID)
	return nil
}

func (f *fakeTenants) Close(projectID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.open, projectID)
	return nil
}

func (f *fakeTenants) Status(projectID string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.open[projectID]
	return s, ok
}

func newControlRoomAPI(t *testing.T) (*Client, string, *fakeCRUsers, *fakeTenants) {
	t.Helper()
	users, tenants := &fakeCRUsers{}, &fakeTenants{open: map[string]string{}}
	c, url, _ := newTestAPIWith(t, func(s *Server) {
		s.Manager.ControlRoomUsers = users
		s.Manager.Tenants = tenants
		s.Tenants = tenants
		s.ControlRoomUserName = func(uid int) string { return fmt.Sprintf("wsm-cr-%d", uid) }
	})
	return c, url, users, tenants
}

// call sends a raw request and returns the status and body.
func call(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func TestControlRoomRoutes(t *testing.T) {
	ctx := context.Background()
	c, url, users, tenants := newControlRoomAPI(t)
	p, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "app", Image: "img"})
	if err != nil {
		t.Fatal(err)
	}

	cr, err := c.CreateControlRoom(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	wantUser := fmt.Sprintf("wsm-cr-%d", cruid.Min)
	if cr.Project != "app" || cr.LinuxUID != cruid.Min || cr.LinuxUser != wantUser || !cr.Open ||
		cr.Socket != fmt.Sprintf("/run/wsm/tenant/%d/tenant.sock", p.LinuxUID) {
		t.Errorf("control room = %+v", cr)
	}
	if want := slices.Sorted(slices.Values(sandbox.DefaultEnvDeny)); !slices.Equal(cr.EnvDeny, want) {
		t.Errorf("env_deny = %q, want the default %q", cr.EnvDeny, want)
	}
	if want := []string{fmt.Sprintf("create %d %d", cruid.Min, p.LinuxUID)}; !slices.Equal(users.calls, want) {
		t.Errorf("helper calls = %q, want %q", users.calls, want)
	}

	for _, tt := range []struct {
		name, method, path, body string
		want                     int
	}{
		{"second control room", "POST", "/v1/projects/app/controlroom", "", 409},
		{"missing project", "POST", "/v1/projects/none/controlroom", "", 404},
		{"show missing project", "GET", "/v1/projects/none/controlroom", "", 404},
		{"env-deny without names", "PUT", "/v1/projects/app/controlroom/env-deny", `{}`, 400},
		{"env-deny with null names", "PUT", "/v1/projects/app/controlroom/env-deny", `{"names":null}`, 400},
		{"env-deny with a bad name", "PUT", "/v1/projects/app/controlroom/env-deny", `{"names":["BAD NAME"]}`, 400},
		{"env-deny with an unknown field", "PUT", "/v1/projects/app/controlroom/env-deny", `{"names":[],"values":["x"]}`, 400},
		{"max_sandboxes missing", "PATCH", "/v1/projects/app", `{}`, 400},
		{"max_sandboxes negative", "PATCH", "/v1/projects/app", `{"max_sandboxes":-1}`, 400},
		{"max_sandboxes above the bound", "PATCH", "/v1/projects/app", fmt.Sprintf(`{"max_sandboxes":%d}`, db.MaxMaxSandboxes+1), 400},
		{"max_sandboxes of a missing project", "PATCH", "/v1/projects/none", `{"max_sandboxes":1}`, 404},
		{"unknown project field", "PATCH", "/v1/projects/app", `{"image":"other"}`, 400},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, body := call(t, tt.method, url+tt.path, tt.body); got != tt.want {
				t.Errorf("status %d, want %d: %s", got, tt.want, body)
			}
		})
	}
	if len(users.calls) != 1 {
		t.Errorf("refused requests called the helper: %q", users.calls)
	}

	crs, err := c.ControlRooms(ctx)
	if err != nil || len(crs) != 1 || crs[0].Project != "app" || crs[0].LinuxUser != wantUser {
		t.Errorf("ControlRooms = %+v, %v", crs, err)
	}
	got, err := c.SetEnvDeny(ctx, "app", []string{"B_TOKEN", "A_TOKEN"})
	if err != nil || !slices.Equal(got.EnvDeny, []string{"A_TOKEN", "B_TOKEN"}) {
		t.Errorf("SetEnvDeny = %+v, %v", got, err)
	}
	// An empty list stays a list, in the database and in JSON.
	if code, body := call(t, "PUT", url+"/v1/projects/app/controlroom/env-deny", `{"names":[]}`); code != 200 ||
		!strings.Contains(body, `"env_deny":[]`) {
		t.Errorf("empty env_deny: %d %s", code, body)
	}

	up, err := c.SetMaxSandboxes(ctx, "app", 2)
	if err != nil || up.MaxSandboxes != 2 {
		t.Errorf("SetMaxSandboxes = %+v, %v", up, err)
	}
	if ps, err := c.Projects(ctx); err != nil || len(ps) != 1 || ps[0].MaxSandboxes != 2 {
		t.Errorf("Projects = %+v, %v", ps, err)
	}

	if err := c.DeleteControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if len(tenants.open) != 0 {
		t.Errorf("tenant sockets still open: %v", tenants.open)
	}
	if code, _ := call(t, "GET", url+"/v1/projects/app/controlroom", ""); code != 404 {
		t.Errorf("show after delete: status %d, want 404", code)
	}
	if code, _ := call(t, "DELETE", url+"/v1/projects/app/controlroom", ""); code != 404 {
		t.Errorf("second delete: status %d, want 404", code)
	}
	if crs, err := c.ControlRooms(ctx); err != nil || len(crs) != 0 {
		t.Errorf("ControlRooms after delete = %+v, %v", crs, err)
	}
}

func TestControlRoomsUnavailable(t *testing.T) {
	ctx := context.Background()
	c, url := newTestAPI(t)
	if _, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "app", Image: "img"}); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, "POST", url+"/v1/projects/app/controlroom", ""); code != http.StatusNotImplemented {
		t.Errorf("create without a helper: status %d, want 501: %s", code, body)
	}
	// The manager refuses too when only the user names are configured.
	c2, url2, _ := newTestAPIWith(t, func(s *Server) {
		s.ControlRoomUserName = func(uid int) string { return fmt.Sprintf("wsm-cr-%d", uid) }
	})
	if _, err := c2.CreateProject(ctx, CreateProjectRequest{Slug: "app", Image: "img"}); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, "POST", url2+"/v1/projects/app/controlroom", ""); code != http.StatusNotImplemented {
		t.Errorf("create without control-room users: status %d, want 501: %s", code, body)
	}
}

func TestSandboxOriginAndLimits(t *testing.T) {
	ctx := context.Background()
	c, _, s := newTestAPIWith(t, nil)
	dash := httptest.NewServer(s.DashboardHandler())
	t.Cleanup(dash.Close)
	p, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "app", Image: "img",
		CPUMillis: 1500, MemBytes: 512 << 20, PidsLimit: 256})
	if err != nil {
		t.Fatal(err)
	}
	if p.MaxSandboxes != db.DefaultMaxSandboxes {
		t.Errorf("max_sandboxes = %d, want %d", p.MaxSandboxes, db.DefaultMaxSandboxes)
	}
	if _, err := c.CreateSandbox(ctx, "app", "cli"); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, "POST", dash.URL+"/v1/projects/app/sandboxes", `{"slug":"web"}`); code != http.StatusCreated {
		t.Fatalf("create through the dashboard handler: %d %s", code, body)
	}
	// The owner's API does not take an origin or limits from the body.
	if code, _ := call(t, "POST", dash.URL+"/v1/projects/app/sandboxes", `{"slug":"t1","origin":"tenant"}`); code != 400 {
		t.Errorf("origin in the body: status %d, want 400", code)
	}
	sbs, err := c.Sandboxes(ctx, "app")
	if err != nil || len(sbs) != 2 {
		t.Fatalf("Sandboxes = %+v, %v", sbs, err)
	}
	origins := map[string]string{}
	for _, sb := range sbs {
		origins[sb.Slug] = sb.Origin
		if sb.CPUMillis != 1500 || sb.MemBytes != 512<<20 || sb.PidsLimit != 256 {
			t.Errorf("limits of %s = %d/%d/%d, want the project's", sb.Slug, sb.CPUMillis, sb.MemBytes, sb.PidsLimit)
		}
	}
	if origins["cli"] != db.OriginCLI || origins["web"] != db.OriginDashboard {
		t.Errorf("origins = %v", origins)
	}
}

// fakePods is the manager's ControlRoomPods.
type fakePods struct {
	mu    sync.Mutex
	calls []string
	// notBuilt makes the transfer fail as when the build user lacks an
	// image.
	notBuilt bool
}

func (f *fakePods) record(s string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
	return nil
}

func (f *fakePods) EnsureControlRoomPod(_ context.Context, crUID, _ int, _, _ string, _ controlroom.PodHosts, _ controlroom.Secrets) error {
	return f.record(fmt.Sprintf("ensure %d", crUID))
}
func (f *fakePods) StartControlRoom(_ context.Context, crUID int) error {
	return f.record(fmt.Sprintf("start %d", crUID))
}
func (f *fakePods) StopControlRoom(_ context.Context, crUID int) error {
	return f.record(fmt.Sprintf("stop %d", crUID))
}
func (f *fakePods) SetControlRoomEgress(_ context.Context, crUID int, rules []netpolicy.EgressRule, dns bool) error {
	return f.record(fmt.Sprintf("egress %d %d %t", crUID, len(rules), dns))
}
func (f *fakePods) BuildControlRoomImages(context.Context) (string, string, error) {
	return strings.Repeat("e", 64), strings.Repeat("f", 64), f.record("build")
}
func (f *fakePods) TransferControlRoomImages(_ context.Context, crUID int, _, _ string) error {
	f.record(fmt.Sprintf("transfer %d", crUID))
	if f.notBuilt {
		return fmt.Errorf("helper: %w: wsm-build has no image", helper.ErrNotFound)
	}
	return nil
}

func TestControlRoomPodRoutes(t *testing.T) {
	ctx := context.Background()
	pods := &fakePods{}
	c, url, _ := newTestAPIWith(t, func(s *Server) {
		tenants := &fakeTenants{open: map[string]string{}}
		s.Manager.ControlRoomUsers = &fakeCRUsers{}
		s.Manager.Tenants, s.Tenants = tenants, tenants
		s.Manager.ControlRoomPods = pods
		s.ControlRoomUserName = func(uid int) string { return fmt.Sprintf("wsm-cr-%d", uid) }
	})
	if _, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "app", Image: "img"}); err != nil {
		t.Fatal(err)
	}
	cr, err := c.CreateControlRoom(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	if cr.Egress == nil || len(cr.Egress) != 0 || cr.EgressDNS || cr.Image != "" || cr.PodEnabled || cr.BoardPort != 21000 {
		t.Errorf("new control room = %+v; want closed egress, no images, board port 21000", cr)
	}
	base := url + "/v1/projects/app/controlroom"

	cr, err = c.SetControlRoomEgress(ctx, "app", []string{"198.51.100.7:443", "192.0.2.0/24:443"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cr.Egress, []string{"192.0.2.0/24:443", "198.51.100.7/32:443"}) || !cr.EgressDNS {
		t.Errorf("egress = %q dns %v", cr.Egress, cr.EgressDNS)
	}
	for _, tt := range []struct {
		body string
		want int
	}{
		{`{"allow":["127.0.0.1:80"],"dns":false}`, http.StatusBadRequest},
		{`{"allow":["10.255.0.1:7443"],"dns":false}`, http.StatusBadRequest},
		{`{"allow":["192.0.2.1"],"dns":false}`, http.StatusBadRequest},
		{`{"dns":true}`, http.StatusBadRequest},
		{`{"allow":[],"dns":false,"extra":1}`, http.StatusBadRequest},
	} {
		if code, body := call(t, http.MethodPut, base+"/egress", tt.body); code != tt.want {
			t.Errorf("PUT egress %s: %d %s, want %d", tt.body, code, body, tt.want)
		}
	}

	// Start needs approved images first.
	if code, body := call(t, http.MethodPost, base+"/start", ""); code != http.StatusConflict {
		t.Errorf("start without images: %d %s, want 409", code, body)
	}
	img, s3img := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if code, body := call(t, http.MethodPut, base+"/images", `{"image":"localhost/cr:1","s3_image":"`+s3img+`"}`); code != http.StatusBadRequest {
		t.Errorf("image by name: %d %s, want 400", code, body)
	}
	if cr, err = c.SetControlRoomImages(ctx, "app", img, s3img); err != nil || cr.Image != img || cr.S3Image != s3img {
		t.Fatalf("set images: %+v, %v", cr, err)
	}
	if code, body := call(t, http.MethodPost, base+"/start", ""); code != http.StatusAccepted {
		t.Errorf("start: %d %s, want 202", code, body)
	}
	if cr, _ = c.ControlRoom(ctx, "app"); !cr.PodEnabled {
		t.Error("pod not enabled after start")
	}
	if err := c.StopControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if cr, _ = c.ControlRoom(ctx, "app"); cr.PodEnabled {
		t.Error("pod still enabled after stop")
	}
	for _, path := range []string{"/start", "/stop"} {
		if code, _ := call(t, http.MethodPost, url+"/v1/projects/nope/controlroom"+path, ""); code != http.StatusNotFound {
			t.Errorf("%s of a missing project: %d, want 404", path, code)
		}
	}
	pods.mu.Lock()
	calls := slices.Clone(pods.calls)
	pods.mu.Unlock()
	want := []string{"egress 60600 0 false", "egress 60600 2 true", "transfer 60600", "egress 60600 2 true", "transfer 60600", "ensure 60600", "start 60600", "stop 60600"}
	if !slices.Equal(calls, want) {
		t.Errorf("helper calls = %q, want %q", calls, want)
	}

	// Images the build user lacks: 409.
	pods.notBuilt = true
	if code, body := call(t, http.MethodPost, base+"/start", ""); code != http.StatusConflict || !strings.Contains(body, "build them first") {
		t.Errorf("start without built images: %d %s, want 409", code, body)
	}

	// A build answers with both IDs.
	b, err := c.BuildControlRoomImages(ctx)
	if err != nil || b.Image != strings.Repeat("e", 64) || b.S3Image != strings.Repeat("f", 64) {
		t.Errorf("build = %+v, %v", b, err)
	}
	if code, _ := call(t, http.MethodGet, url+"/v1/controlrooms/build", ""); code != http.StatusMethodNotAllowed {
		t.Errorf("GET build: %d, want 405", code)
	}
}

func TestControlRoomPodsUnavailable(t *testing.T) {
	ctx := context.Background()
	c, url, _, _ := newControlRoomAPI(t)
	if _, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "app", Image: "img"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, http.MethodPost, url+"/v1/projects/app/controlroom/start", ""); code != http.StatusNotImplemented {
		t.Errorf("start without pods: %d, want 501", code)
	}
	if code, _ := call(t, http.MethodPost, url+"/v1/controlrooms/build", ""); code != http.StatusNotImplemented {
		t.Errorf("build without pods: %d, want 501", code)
	}
}

// fakeBoard is a control room's Paperclip that is ready at once.
type fakeBoard struct{ status string }

func (f fakeBoard) Health(context.Context) (string, error) { return f.status, nil }
func (f fakeBoard) Provision(_ context.Context, op controlroom.Operator, _ controlroom.Secrets) (string, error) {
	if f.status != "ok" {
		return "", fmt.Errorf("%w: %s", controlroom.ErrBoardNotReady, f.status)
	}
	return "company-" + op.StackID[:4], nil
}

func TestControlRoomBoardRoutes(t *testing.T) {
	ctx := context.Background()
	var status atomic.Value
	status.Store("starting")
	c, url, _ := newTestAPIWith(t, func(s *Server) {
		tenants := &fakeTenants{open: map[string]string{}}
		s.Manager.ControlRoomUsers = &fakeCRUsers{}
		s.Manager.Tenants, s.Tenants = tenants, tenants
		s.Manager.ControlRoomPods = &fakePods{}
		s.Manager.Boards = func(int) sandbox.ControlRoomBoard { return fakeBoard{status: status.Load().(string)} }
		s.Manager.BoardPoll = time.Millisecond
		s.ControlRoomUserName = func(uid int) string { return fmt.Sprintf("wsm-cr-%d", uid) }
	})
	if _, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "app", Image: "img"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if st, err := c.ControlRoomBoard(ctx, "app"); err != nil || st != (BoardStatus{Port: 21000, Status: "starting"}) {
		t.Errorf("board = %+v, %v", st, err)
	}
	base := url + "/v1/projects/app/controlroom"
	for _, q := range []string{"?wait=-1", "?wait=x", "?wait=1801", "?wait=1.5"} {
		if code, body := call(t, http.MethodPost, base+"/provision"+q, ""); code != http.StatusBadRequest {
			t.Errorf("provision%s: %d %s, want 400", q, code, body)
		}
	}
	// Not ready: 409 once the wait is over.
	if code, body := call(t, http.MethodPost, base+"/provision?wait=0", ""); code != http.StatusConflict {
		t.Errorf("provision of a starting board: %d %s, want 409", code, body)
	}
	status.Store("ok")
	out, err := c.ProvisionControlRoom(ctx, "app", time.Second)
	if err != nil || !strings.HasPrefix(out.CompanyID, "company-") {
		t.Errorf("provision = %+v, %v", out, err)
	}
	for _, path := range []string{"/board", "/provision"} {
		method := http.MethodGet
		if path == "/provision" {
			method = http.MethodPost
		}
		if code, _ := call(t, method, url+"/v1/projects/nope/controlroom"+path, ""); code != http.StatusNotFound {
			t.Errorf("%s of a missing project: %d, want 404", path, code)
		}
	}
}
