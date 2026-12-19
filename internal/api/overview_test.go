package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/helper"
	"github.com/JCombee/wsm/internal/podman"
	"github.com/JCombee/wsm/internal/podman/podmantest"
	"github.com/JCombee/wsm/internal/sandbox"
)

// overviewLibpod answers the pod and container inspections the overview
// makes, and everything else like okLibpod.
func overviewLibpod(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/json") && strings.Contains(p, "/pods/"):
		name := p[strings.Index(p, "/pods/")+len("/pods/") : len(p)-len("/json")]
		if strings.HasSuffix(name, "gone") {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"message":"no such pod","response":404}`)
			return
		}
		fmt.Fprintf(w, `{"Name":%q,"State":"Running","Containers":[{"Name":%q,"State":"running"}]}`, name, name+"-work")
	case strings.HasSuffix(p, "/json") && strings.Contains(p, "/containers/"):
		io.WriteString(w, `{"State":{"Status":"running","ExitCode":0,"StartedAt":"2026-12-19T10:00:00Z"}}`)
	default:
		okLibpod(w, r)
	}
}

func TestOverview(t *testing.T) {
	ctx := context.Background()
	var statusErr error
	c, url, s := newTestAPIWith(t, func(s *Server) {
		lp := podmantest.New(t, http.HandlerFunc(overviewLibpod))
		s.Manager.Podman = func(int) *podman.Client { return lp.Client() }
		s.ControlRoomStatus = func(_ context.Context, crUID int) ([]helper.UnitStatus, error) {
			if statusErr != nil {
				return nil, statusErr
			}
			return []helper.UnitStatus{{Name: "wsm-cr-pod.service", ActiveState: "active", SubState: "running", Result: "success"}}, nil
		}
	})
	for _, slug := range []string{"shop", "blog"} {
		if _, err := c.CreateProject(ctx, CreateProjectRequest{Slug: slug, Image: "localhost/wsm-test:latest"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.CreateSandbox(ctx, "shop", "main"); err != nil {
		t.Fatal(err)
	}
	if err := c.StartSandbox(ctx, "shop", "main"); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Manager.Store.ProjectBySlug(ctx, "blog")
	if err := s.Manager.Store.CreateControlRoom(ctx, &db.ControlRoom{ProjectID: p.ID}, func(uid int) string { return fmt.Sprint("wsm-cr-", uid) }); err != nil {
		t.Fatal(err)
	}

	get := func() Overview {
		t.Helper()
		resp, err := http.Get(url + "/v1/overview")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var ov Overview
		if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("overview: %d %v", resp.StatusCode, err)
		}
		return ov
	}
	find := func(ov Overview, slug string) OverviewProject {
		for _, p := range ov.Projects {
			if p.Slug == slug {
				return p
			}
		}
		t.Fatalf("no project %s in %+v", slug, ov)
		return OverviewProject{}
	}

	ov := get()
	if len(ov.Projects) != 2 {
		t.Fatalf("%d projects", len(ov.Projects))
	}
	shop := find(ov, "shop")
	if !shop.Image.Present || shop.Image.ID == "" || shop.SandboxCount != 1 || shop.MaxSandboxes != db.DefaultMaxSandboxes || shop.ControlRoom != nil {
		t.Errorf("shop: %+v", shop)
	}
	if len(shop.Sandboxes) != 1 {
		t.Fatalf("shop sandboxes: %+v", shop.Sandboxes)
	}
	sb := shop.Sandboxes[0]
	if sb.Status != "running" || sb.Pod.State != "running" || len(sb.Pod.Containers) != 1 || sb.Pod.Containers[0].State != "running" ||
		sb.Pod.Containers[0].StartedAt == nil || sb.Drift || sb.Pod.Unavailable != "" {
		t.Errorf("sandbox: %+v", sb)
	}
	blog := find(ov, "blog")
	if blog.ControlRoom == nil || len(blog.ControlRoom.Units) != 1 || blog.ControlRoom.Unavailable != "" {
		t.Errorf("blog control room: %+v", blog.ControlRoom)
	}

	// A helper that fails makes only the control room unavailable.
	statusErr = errors.New("systemctl: Failed to connect to bus")
	ov = get()
	blog, shop = find(ov, "blog"), find(ov, "shop")
	if blog.ControlRoom == nil || blog.ControlRoom.Unavailable == "" || len(blog.ControlRoom.Units) != 0 {
		t.Errorf("blog control room with a failing helper: %+v", blog.ControlRoom)
	}
	if len(shop.Sandboxes) != 1 || shop.Sandboxes[0].Pod.State != "running" || !shop.Image.Present {
		t.Errorf("the rest of the answer is not complete: %+v", shop)
	}

	// A pod Podman does not have is "missing", and drift shows.
	u, err := s.Manager.Store.SandboxBySlug(ctx, mustProjectID(t, s, "shop"), "main")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Manager.Store.DB.Exec(`UPDATE sandboxes SET pod_name = ? WHERE id = ?`, u.PodName+"gone", u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Manager.Store.DB.Exec(`UPDATE sandboxes SET spec_hash = NULL, spec_parts = NULL WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	sb = find(get(), "shop").Sandboxes[0]
	if sb.Pod.State != "missing" || !sb.Drift || strings.Join(sb.DriftReasons, ",") != sandbox.DriftUnknown {
		t.Errorf("sandbox without a pod: %+v", sb)
	}
}

func mustProjectID(t *testing.T, s *Server, slug string) string {
	t.Helper()
	p, err := s.Manager.Store.ProjectBySlug(context.Background(), slug)
	if err != nil {
		t.Fatal(err)
	}
	return p.ID
}

// TestOverviewPodmanDown: when Podman does not answer, the project still
// comes back; only its pods and image are unavailable.
func TestOverviewPodmanDown(t *testing.T) {
	ctx := context.Background()
	down := false
	c, url, _ := newTestAPIWith(t, func(s *Server) {
		lp := podmantest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if down {
				w.WriteHeader(http.StatusInternalServerError)
				io.WriteString(w, `{"message":"boom"}`)
				return
			}
			overviewLibpod(w, r)
		}))
		s.Manager.Podman = func(int) *podman.Client { return lp.Client() }
	})
	if _, err := c.CreateProject(ctx, CreateProjectRequest{Slug: "shop", Image: "localhost/wsm-test:latest"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateSandbox(ctx, "shop", "main"); err != nil {
		t.Fatal(err)
	}
	down = true
	resp, err := http.Get(url + "/v1/overview")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var ov Overview
	if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil || len(ov.Projects) != 1 {
		t.Fatalf("overview: %v %+v", err, ov)
	}
	p := ov.Projects[0]
	if p.Image.Unavailable == "" || len(p.Sandboxes) != 1 || p.Sandboxes[0].Pod.State != "unavailable" ||
		p.Sandboxes[0].Pod.Unavailable == "" || p.Sandboxes[0].Drift || p.Sandboxes[0].Status != "created" {
		t.Errorf("project with Podman down: %+v", p)
	}
}
