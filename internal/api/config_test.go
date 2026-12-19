package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/projectconfig"
)

func TestConfigRoutes(t *testing.T) {
	ctx := context.Background()
	c, _, s := newTestAPIWith(t, func(s *Server) {
		s.Config = &projectconfig.Service{Manager: s.Manager}
		s.Audit = audit.New(s.Manager.Store.DB)
	})
	secretLine := "RUN echo SECRET-CONTAINERFILE-LINE"
	p, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "shop", Containerfile: "FROM alpine\n" + secretLine + "\n"})
	if err != nil {
		t.Fatal(err)
	}
	yaml, rev, err := c.ProjectConfig(ctx, "shop")
	if err != nil || len(rev) != 64 || !strings.Contains(string(yaml), "project: shop") {
		t.Fatalf("get config: %q %q %v", yaml, rev, err)
	}

	// The same text applies as "no changes", and writes no audit event.
	res, err := c.ApplyProjectConfig(ctx, "shop", yaml, rev, false)
	if err != nil || !res.NoChanges || res.NewRevision != rev {
		t.Fatalf("round trip: %+v %v", res, err)
	}
	events := func() []audit.Record {
		t.Helper()
		all, err := s.Audit.List(ctx, 0, 100, "")
		if err != nil {
			t.Fatal(err)
		}
		var out []audit.Record
		for _, r := range all {
			if r.Tool == "project.config.apply" {
				out = append(out, r)
			}
		}
		return out
	}
	if len(events()) != 0 {
		t.Fatal("a no-op apply was audited")
	}

	changed := strings.Replace(string(yaml), "memory: 2Gi", "memory: 3Gi", 1)
	// (d) A dry run changes nothing and writes no audit event.
	res, err = c.ApplyProjectConfig(ctx, "shop", []byte(changed), rev, true)
	if err != nil || !res.DryRun || len(res.Changes) != 1 || res.Changes[0].Path != "limits.memory" {
		t.Fatalf("dry run: %+v %v", res, err)
	}
	if _, rev2, _ := c.ProjectConfig(ctx, "shop"); rev2 != rev || len(events()) != 0 {
		t.Fatal("a dry run changed the project")
	}

	// (a) A stale If-Match is 409.
	dash := httptest.NewServer(s.DashboardHandler())
	t.Cleanup(dash.Close)
	var grant string
	s.StepUp = func(r *http.Request, scope string) bool {
		return scope == grant && r.Header.Get("X-WSM-Step-Up") == "ok"
	}
	put := func(base, body, ifMatch, token string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPut, base+"/v1/projects/shop/config", strings.NewReader(body))
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		if token != "" {
			req.Header.Set("X-WSM-Step-Up", token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	cli := httptest.NewServer(s.Handler())
	t.Cleanup(cli.Close)
	if code := put(cli.URL, changed, strings.Repeat("0", 64), ""); code != http.StatusConflict {
		t.Fatalf("stale If-Match: %d", code)
	}

	// (b) From the dashboard it needs step-up for the exact body.
	if code := put(dash.URL, changed, rev, ""); code != http.StatusForbidden {
		t.Fatalf("dashboard without step-up: %d", code)
	}
	grant = ConfigScope(p.ID, []byte(changed+" "))
	if code := put(dash.URL, changed, rev, "ok"); code != http.StatusForbidden {
		t.Fatalf("dashboard with a step-up for another body: %d", code)
	}
	if _, rev2, _ := c.ProjectConfig(ctx, "shop"); rev2 != rev || len(events()) != 0 {
		t.Fatal("a refused request changed the project")
	}
	grant = ConfigScope(p.ID, []byte(changed))
	if code := put(dash.URL, changed, rev, "ok"); code != http.StatusOK {
		t.Fatalf("dashboard with step-up: %d", code)
	}

	// (e) One audit event, with paths and revisions but no values.
	ev := events()
	if len(ev) != 1 || ev[0].Actor != "dashboard" || ev[0].Result != audit.ResultOK {
		t.Fatalf("audit events: %+v", ev)
	}
	for _, bad := range []string{"SECRET-CONTAINERFILE-LINE", "alpine", "3Gi"} {
		if strings.Contains(ev[0].ArgsJSON, bad) || strings.Contains(ev[0].Detail, bad) {
			t.Errorf("audit event holds %q: %s", bad, ev[0].ArgsJSON)
		}
	}
	if !strings.Contains(ev[0].ArgsJSON, `"limits.memory"`) || !strings.Contains(ev[0].ArgsJSON, rev) {
		t.Errorf("audit args: %s", ev[0].ArgsJSON)
	}

	// (c) A repository change with a sandbox is refused, and changes nothing.
	if _, err := c.CreateSandbox(ctx, "shop", "main"); err != nil {
		t.Fatal(err)
	}
	_, rev3, _ := c.ProjectConfig(ctx, "shop")
	withRepo := string(yaml) + "repo:\n  url: git@github.com:org/shop.git\n"
	if _, err := c.ApplyProjectConfig(ctx, "shop", []byte(withRepo), rev3, false); err == nil ||
		!strings.Contains(err.Error(), "1 sandboxes") {
		t.Fatalf("repo change with a sandbox: %v", err)
	}
	if _, rev4, _ := c.ProjectConfig(ctx, "shop"); rev4 != rev3 || len(events()) != 1 {
		t.Fatal("a refused repo change changed the project")
	}
	// A bad document names the field.
	if _, err := c.ApplyProjectConfig(ctx, "shop", []byte("version: 1\nproject: shop\nbogus: 1\n"), "", false); err == nil ||
		!strings.Contains(err.Error(), "bogus: unknown field") {
		t.Fatalf("bad document: %v", err)
	}
}

func TestConfigRoutesWithoutService(t *testing.T) {
	c, _ := newTestAPI(t)
	if _, _, err := c.ProjectConfig(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("config without a service: %v", err)
	}
}

func TestDriftAndRecreateRoutes(t *testing.T) {
	ctx := context.Background()
	c, _, s := newTestAPIWith(t, func(s *Server) {
		s.Config = &projectconfig.Service{Manager: s.Manager}
		s.Audit = audit.New(s.Manager.Store.DB)
	})
	if _, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "shop", Image: "localhost/wsm-test:latest"}); err != nil {
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.CreateSandbox(ctx, "shop", "main"); err != nil {
			t.Fatal(err)
		}
		if err := c.StartSandbox(ctx, "shop", "main"); err != nil {
			t.Fatal(err)
		}
		list := func() Sandbox {
			t.Helper()
			sbs, err := c.Sandboxes(ctx, "shop")
			if err != nil || len(sbs) != 1 {
				t.Fatalf("sandboxes: %+v %v", sbs, err)
			}
			return sbs[0]
		}
		if sb := list(); sb.Drift || len(sb.DriftReasons) != 0 {
			t.Fatalf("a new sandbox has drift: %+v", sb)
		}

		// A limit change in the config gives drift with the reason limits.
		yaml, rev, _ := c.ProjectConfig(ctx, "shop")
		changed := strings.Replace(string(yaml), "memory: 2Gi", "memory: 1Gi", 1)
		if _, err := c.ApplyProjectConfig(ctx, "shop", []byte(changed), rev, false); err != nil {
			t.Fatal(err)
		}
		if sb := list(); !sb.Drift || strings.Join(sb.DriftReasons, ",") != "limits" {
			t.Fatalf("after a limit change: %+v", sb)
		}

		// From the dashboard, recreate needs step-up for this sandbox.
		sb := list()
		dash := httptest.NewServer(s.DashboardHandler())
		t.Cleanup(dash.Close)
		var grant string
		s.StepUp = func(r *http.Request, scope string) bool {
			return scope == grant && r.Header.Get("X-WSM-Step-Up") == "ok"
		}
		post := func(token string) int {
			t.Helper()
			req, _ := http.NewRequest(http.MethodPost, dash.URL+"/v1/projects/shop/sandboxes/main/recreate", nil)
			if token != "" {
				req.Header.Set("X-WSM-Step-Up", token)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
		grant = RecreateScope("sbx-other")
		if code := post("ok"); code != http.StatusForbidden {
			t.Fatalf("dashboard recreate with a step-up for another sandbox: %d", code)
		}
		if !list().Drift {
			t.Fatal("a refused recreate changed the sandbox")
		}
		grant = RecreateScope(sb.ID)
		if code := post("ok"); code != http.StatusNoContent {
			t.Fatalf("dashboard recreate with step-up: %d", code)
		}
		if got := list(); got.Drift || got.Status != "running" {
			t.Fatalf("after recreate: %+v", got)
		}
		ev, err := s.Audit.List(ctx, 0, 100, "")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range ev {
			if r.Tool == "sandbox.recreate" {
				n++
				if r.Actor != "dashboard" || r.Result != audit.ResultOK || strings.Contains(r.ArgsJSON, "token") {
					t.Errorf("recreate audit event: %+v", r)
				}
			}
		}
		if n != 1 {
			t.Errorf("%d recreate audit events", n)
		}
		// The CLI needs no step-up.
		if err := c.RecreateSandbox(ctx, "shop", "main"); err != nil {
			t.Fatal(err)
		}
	}

}
