package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/admintoken"
)

func TestAdminTokenRoutes(t *testing.T) {
	ctx := context.Background()
	c, _, s := newTestAPIWith(t, nil)

	created, err := c.CreateAdminToken(ctx, CreateAdminTokenRequest{Name: "laptop", ExpiresIn: "24h"})
	if err != nil {
		t.Fatal(err)
	}
	if !admintoken.ValidToken(created.Token) || created.Name != "laptop" || !created.Active || created.ExpiresAt == nil {
		t.Errorf("created = %+v", created)
	}

	list, err := c.AdminTokens(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "laptop" {
		t.Fatalf("AdminTokens = %+v, %v", list, err)
	}

	// The list never carries the value or the hash.
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/admin-tokens", nil))
	body := rec.Body.String()
	if strings.Contains(body, created.Token) || strings.Contains(body, admintoken.Hash(created.Token)) {
		t.Errorf("list leaks the token or its hash: %s", body)
	}

	// The stored row matches the value that was shown once.
	if _, err := s.Manager.Store.AdminTokenByHash(ctx, admintoken.Hash(created.Token)); err != nil {
		t.Errorf("lookup by hash: %v", err)
	}

	for _, tc := range []struct {
		name string
		req  CreateAdminTokenRequest
		want string
	}{
		{"duplicate", CreateAdminTokenRequest{Name: "laptop"}, "already exists"},
		{"bad name", CreateAdminTokenRequest{Name: "Bad Name"}, "token name"},
		{"bad duration", CreateAdminTokenRequest{Name: "x", ExpiresIn: "soon"}, "expires_in"},
		{"negative duration", CreateAdminTokenRequest{Name: "x", ExpiresIn: "-1h"}, "expires_in"},
		{"huge duration", CreateAdminTokenRequest{Name: "x", ExpiresIn: "999999h"}, "expires_in"},
	} {
		if _, err := c.CreateAdminToken(ctx, tc.req); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}

	if err := c.RevokeAdminToken(ctx, "laptop"); err != nil {
		t.Fatal(err)
	}
	list, _ = c.AdminTokens(ctx)
	if len(list) != 1 || list[0].Active || list[0].RevokedAt == nil {
		t.Errorf("after revoke: %+v", list)
	}
	if err := c.RevokeAdminToken(ctx, "nope"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("revoke unknown: %v", err)
	}
}

// TestAdminTokenRoutesRefuseTheDashboard: the dashboard's routes answer 403
// for every admin-token route (ADR 0033).
func TestAdminTokenRoutesRefuseTheDashboard(t *testing.T) {
	_, _, s := newTestAPIWith(t, nil)
	h := s.DashboardHandler()
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/admin-tokens", `{"name":"laptop"}`},
		{http.MethodGet, "/v1/admin-tokens", ""},
		{http.MethodDelete, "/v1/admin-tokens/laptop", ""},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s via the dashboard: %d, want 403", tc.method, tc.path, rec.Code)
		}
	}
	tokens, err := s.Manager.Store.AdminTokens(context.Background())
	if err != nil || len(tokens) != 0 {
		t.Errorf("the dashboard made a token: %v, %v", tokens, err)
	}
}

// TestLocalClient: the in-process client reaches the CLI handler.
func TestLocalClient(t *testing.T) {
	_, _, s := newTestAPIWith(t, nil)
	c, stop := s.NewLocalClient()
	ctx := context.Background()
	if _, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "app", Image: "localhost/wsm-test:latest"}); err != nil {
		t.Fatal(err)
	}
	ps, err := c.Projects(ctx)
	if err != nil || len(ps) != 1 {
		t.Fatalf("Projects = %+v, %v", ps, err)
	}
	if _, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "app", Image: "img"}); err == nil ||
		!strings.Contains(err.Error(), "already exists") {
		t.Errorf("duplicate: %v", err)
	}
	stop()
	if _, err := c.Projects(ctx); err == nil {
		t.Error("a stopped local client still answers")
	}
}
