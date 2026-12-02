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

	// The dashboard cannot approve without step-up.
	dash := httptest.NewServer(s.DashboardHandler())
	t.Cleanup(dash.Close)
	resp, err := http.Post(dash.URL+"/v1/projects/app/pushes/pr-000000000001/approve", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("dashboard approve: %d", resp.StatusCode)
	}
	// Nor change the custody setup, which could empty the sensitive paths.
	put, _ := http.NewRequest(http.MethodPut, dash.URL+"/v1/projects/app/custody",
		strings.NewReader(`{"committer_name":"x","committer_email":"x@y","default_sensitive":true}`))
	put.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(put)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("dashboard custody change: %d", resp.StatusCode)
	}
	if got, _ := c.Custody(ctx, "app"); got.Default || got.CommitterEmail != "o@example.invalid" {
		t.Fatalf("custody changed from the dashboard: %+v", got)
	}
}

func TestCustodyRoutesWithoutCustody(t *testing.T) {
	c, _ := newTestAPI(t)
	if _, err := c.Pushes(context.Background(), "app"); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("pushes without custody: %v", err)
	}
}
