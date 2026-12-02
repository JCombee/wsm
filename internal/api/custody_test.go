package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/custody"
	"github.com/JCombee/wsm/internal/db"
)

func TestCustodyRoutes(t *testing.T) {
	ctx := context.Background()
	c, _, s := newTestAPIWith(t, func(s *Server) {
		s.Custody = &custody.Service{Store: s.Manager.Store, Secrets: s.Manager.Secrets, Limits: custody.DefaultLimits}
	})
	id, _ := db.NewID()
	sealed, err := s.Manager.Secrets.Seal([]byte("key"), []byte(id))
	if err != nil {
		t.Fatal(err)
	}
	p := db.Project{ID: id, Slug: "app", Name: "app", ImageSource: db.ImageSourceRegistry, ImageRef: "img", CPUMillis: 1000,
		MemBytes: 1 << 30, PidsLimit: 100, RepoURL: "ssh://git@example.invalid/x.git", BaseBranch: "main",
		DeployKeyPub: "ssh-ed25519 AAAA", DeployKeySealed: sealed}
	if err := s.Manager.Store.CreateProject(ctx, &p, func(uid int) string { return fmt.Sprint("wsm-p-", uid) }); err != nil {
		t.Fatal(err)
	}
	cu, err := c.Custody(ctx, "app")
	if err != nil || cu.SigningKey != "" || !cu.Default || len(cu.Sensitive) == 0 {
		t.Fatalf("custody before setup: %+v %v", cu, err)
	}
	cu, err = c.SetCustody(ctx, "app", SetCustodyRequest{CommitterName: "Owner", CommitterEmail: "owner@example.invalid"})
	if err != nil || !strings.HasPrefix(cu.SigningKey, "ssh-ed25519 ") || cu.CommitterEmail != "owner@example.invalid" {
		t.Fatalf("set custody: %+v %v", cu, err)
	}
	key := cu.SigningKey
	cu, err = c.SetCustody(ctx, "app", SetCustodyRequest{CommitterName: "Owner", CommitterEmail: "o@example.invalid",
		Sensitive: []string{"deploy/**"}})
	if err != nil || cu.SigningKey != key || cu.Default || strings.Join(cu.Sensitive, ",") != "deploy/**" {
		t.Fatalf("second set: %+v %v", cu, err)
	}
	if _, err := c.SetCustody(ctx, "app", SetCustodyRequest{CommitterName: "a<b", CommitterEmail: "x@y"}); err == nil {
		t.Fatal("bad committer accepted")
	}
	if _, err := c.SetCustody(ctx, "app", SetCustodyRequest{CommitterName: "a", CommitterEmail: "x@y", Sensitive: []string{}}); err != nil {
		// An empty JSON list is dropped by omitempty and keeps the list.
		t.Fatalf("empty list: %v", err)
	}
	if cu, _ := c.Custody(ctx, "app"); strings.Join(cu.Sensitive, ",") != "deploy/**" {
		t.Fatalf("list after an empty request: %v", cu.Sensitive)
	}
	if _, err := c.SetCustody(ctx, "app", SetCustodyRequest{CommitterName: "Owner", CommitterEmail: "o@example.invalid"}); err != nil {
		t.Fatal(err)
	}
	if list, err := c.Pushes(ctx, "app"); err != nil || len(list) != 0 {
		t.Fatalf("pushes: %v %v", list, err)
	}
	if _, err := c.ApprovePush(ctx, "app", "pr-000000000001"); err == nil || !strings.Contains(err.Error(), "no such push request") {
		t.Fatalf("approve unknown: %v", err)
	}
	if _, err := c.RequestPushChanges(ctx, "app", "pr-000000000001", "x"); err == nil {
		t.Fatal("changes on unknown request")
	}

	// The dashboard needs step-up (ADR 0030). The fake checks the scope
	// the API computes; it grants only what grant holds.
	var grant string
	var asked []string
	s.StepUp = func(r *http.Request, scope string) bool {
		asked = append(asked, scope)
		return scope == grant && r.Header.Get("X-WSM-Step-Up") == "ok"
	}
	dash := httptest.NewServer(s.DashboardHandler())
	t.Cleanup(dash.Close)
	do := func(method, path, body, token string) int {
		t.Helper()
		req, _ := http.NewRequest(method, dash.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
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
	// An unknown request is unknown before any step-up.
	if code := do(http.MethodPost, "/v1/projects/app/pushes/pr-000000000001/approve", "", "ok"); code != http.StatusNotFound {
		t.Fatalf("dashboard approve of an unknown request: %d", code)
	}
	sb := &db.Sandbox{ProjectID: p.ID, Slug: "main"}
	if err := s.Manager.Store.CreateSandbox(ctx, sb, func(string) string { return "pod" }); err != nil {
		t.Fatal(err)
	}
	pr := db.PushRequest{ID: "pr-0000000000aa", ProjectID: p.ID, SandboxID: sb.ID, SandboxSlug: "main", Branch: "main",
		Repo: ".", RemoteBranch: "agent/main", SignedTip: strings.Repeat("ab", 20)}
	if err := s.Manager.Store.StartPushRequest(ctx, &pr); err != nil {
		t.Fatal(err)
	}
	pr.State = db.PushReview
	if err := s.Manager.Store.UpdatePushRequest(ctx, &pr, db.PushRunning); err != nil {
		t.Fatal(err)
	}
	approve := "/v1/projects/app/pushes/" + pr.ID + "/approve"
	grant = ApproveScope(p.ID, pr.ID, strings.Repeat("cd", 20)) // another tip
	for _, token := range []string{"", "ok"} {
		if code := do(http.MethodPost, approve, "", token); code != http.StatusForbidden {
			t.Fatalf("dashboard approve with token %q for another tip: %d", token, code)
		}
	}
	if want := ApproveScope(p.ID, pr.ID, pr.SignedTip); asked[len(asked)-1] != want {
		t.Fatalf("approve asked for scope %q, want %q", asked[len(asked)-1], want)
	}
	if got, _ := s.Manager.Store.PushRequestByID(ctx, pr.ID); got.State != db.PushReview {
		t.Fatalf("request left review: %s", got.State)
	}

	// A custody change needs step-up for its exact body.
	body := `{"committer_name":"x","committer_email":"x@y","default_sensitive":true}`
	if code := do(http.MethodPut, "/v1/projects/app/custody", body, "ok"); code != http.StatusForbidden {
		t.Fatalf("dashboard custody change without a grant: %d", code)
	}
	grant = CustodyScope(p.ID, []byte(body))
	if code := do(http.MethodPut, "/v1/projects/app/custody", body+" ", "ok"); code != http.StatusForbidden {
		t.Fatalf("dashboard custody change with another body: %d", code)
	}
	if got, _ := c.Custody(ctx, "app"); got.Default || got.CommitterEmail != "o@example.invalid" {
		t.Fatalf("custody changed from the dashboard: %+v", got)
	}
	if code := do(http.MethodPut, "/v1/projects/app/custody", body, "ok"); code != http.StatusOK {
		t.Fatalf("dashboard custody change with step-up: %d", code)
	}
	if got, _ := c.Custody(ctx, "app"); !got.Default || got.CommitterEmail != "x@y" {
		t.Fatalf("custody after a stepped-up change: %+v", got)
	}

	// Without a step-up checker the dashboard can do neither.
	s.StepUp = nil
	if code := do(http.MethodPost, approve, "", "ok"); code != http.StatusForbidden {
		t.Fatalf("dashboard approve without a checker: %d", code)
	}
	if code := do(http.MethodPut, "/v1/projects/app/custody", body, "ok"); code != http.StatusForbidden {
		t.Fatalf("dashboard custody change without a checker: %d", code)
	}
}

func TestCustodyRoutesWithoutCustody(t *testing.T) {
	c, _ := newTestAPI(t)
	if _, err := c.Pushes(context.Background(), "app"); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("pushes without custody: %v", err)
	}
}
