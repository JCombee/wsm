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
		s.Host = HostInfo{DashboardHost: "dash.example.com", BoardDomain: "board.example.org"}
	})
	st, err := c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "v1.2.3" || st.DashboardHost != "dash.example.com" || st.BoardDomain != "board.example.org" ||
		st.PreviewDomain != "" || st.Passkeys != 0 {
		t.Errorf("Status = %+v", st)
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
