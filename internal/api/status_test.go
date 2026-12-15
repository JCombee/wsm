package api

import (
	"context"
	"strings"
	"testing"
)

func TestStatusRoutes(t *testing.T) {
	ctx := context.Background()
	c, _, _ := newTestAPIWith(t, func(s *Server) {
		s.Version = "v1.2.3"
		s.Host = HostInfo{DashboardHost: "dash.example.com", BoardDomain: "board.example.org", AdminMCPHost: "mcp.example.com"}
	})
	st, err := c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "v1.2.3" || st.DashboardHost != "dash.example.com" || st.BoardDomain != "board.example.org" ||
		st.PreviewDomain != "" || st.Passkeys != 0 {
		t.Errorf("Status = %+v", st)
	}
	// Status counts the active admin tokens and shows no more than that.
	if st.AdminMCPHost != "mcp.example.com" || st.AdminTokens != 0 {
		t.Errorf("admin MCP in Status = %q, %d", st.AdminMCPHost, st.AdminTokens)
	}
	if _, err := c.CreateAdminToken(ctx, CreateAdminTokenRequest{Name: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateAdminToken(ctx, CreateAdminTokenRequest{Name: "b"}); err != nil {
		t.Fatal(err)
	}
	if err := c.RevokeAdminToken(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if st, err = c.Status(ctx); err != nil || st.AdminTokens != 1 {
		t.Errorf("AdminTokens = %d, %v; want 1", st.AdminTokens, err)
	}

	if _, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "app", Image: "localhost/wsm-test:latest"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateSandbox(ctx, "app", "main"); err != nil {
		t.Fatal(err)
	}
	ps, err := c.ProjectStatus(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	// okLibpod answers every exists call with 204.
	want := ProjectStatus{Image: "localhost/wsm-test:latest", ImagePresent: true, Sandboxes: 1, MaxSandboxes: ps.MaxSandboxes}
	if ps != want || ps.MaxSandboxes <= 0 {
		t.Errorf("ProjectStatus = %+v, want %+v", ps, want)
	}
	if _, err := c.ProjectStatus(ctx, "none"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("status of missing project: %v", err)
	}
}
