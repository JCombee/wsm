package sandbox

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/db"
)

func driftOf(t *testing.T, m *Manager, project, slug string) []string {
	t.Helper()
	ctx := context.Background()
	p, sb, err := m.Lookup(ctx, project, slug)
	if err != nil {
		t.Fatal(err)
	}
	d, err := m.SandboxDrift(ctx, p, []db.Sandbox{sb})
	if err != nil {
		t.Fatal(err)
	}
	return d[sb.ID]
}

func updateOf(p db.Project) ProjectUpdate {
	return ProjectUpdate{Name: p.Name, ImageRef: p.ImageRef, Containerfile: p.Containerfile, CPUMillis: p.CPUMillis,
		MemBytes: p.MemBytes, PidsLimit: p.PidsLimit, AppPort: p.AppPort, MaxSandboxes: p.MaxSandboxes,
		RepoURL: p.RepoURL, BaseBranch: p.BaseBranch}
}

func TestDriftAndRecreate(t *testing.T) {
	ctx := context.Background()
	m, _, lp := newManager(t)
	p, err := m.CreateProject(ctx, ProjectSpec{Slug: "app", ImageRef: "localhost/wsm-test:latest"}, userName)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := m.CreateSandbox(ctx, "app", "main")
	if err != nil {
		t.Fatal(err)
	}
	if sb, err = m.Store.SandboxByID(ctx, sb.ID); err != nil || sb.SpecHash == "" || sb.ImageID != fakeImageID {
		t.Fatalf("spec after create: %+v %v", sb, err)
	}
	if d := driftOf(t, m, "app", "main"); d != nil {
		t.Fatalf("drift of a new sandbox: %v", d)
	}
	if err := m.StartSandbox(ctx, "app", "main"); err != nil {
		t.Fatal(err)
	}
	oldHash := sb.MCPTokenHash

	// A lower limit gives drift with the reason limits.
	u := updateOf(p)
	u.MemBytes = 1 << 30
	if _, err := m.UpdateProject(ctx, "app", u); err != nil {
		t.Fatal(err)
	}
	if d := driftOf(t, m, "app", "main"); !slices.Equal(d, []string{DriftLimits}) {
		t.Fatalf("drift after a limit change: %v", d)
	}
	p, _ = m.Store.ProjectBySlug(ctx, "app")
	u = updateOf(p)
	u.AppPort = 3000
	if _, err := m.UpdateProject(ctx, "app", u); err != nil {
		t.Fatal(err)
	}
	if d := driftOf(t, m, "app", "main"); !slices.Equal(d, []string{DriftLimits, DriftAppPort}) {
		t.Fatalf("drift after an app port change: %v", d)
	}

	lp.mu.Lock()
	lp.requests = nil
	lp.mu.Unlock()
	if err := m.RecreateSandbox(ctx, "app", "main"); err != nil {
		t.Fatal(err)
	}
	got, _ := m.Store.SandboxByID(ctx, sb.ID)
	switch {
	case got.MCPTokenHash == "" || got.MCPTokenHash == oldHash:
		t.Errorf("token hash %q after recreate, was %q", got.MCPTokenHash, oldHash)
	case got.Status != db.StatusRunning:
		t.Errorf("status %s after recreating a running sandbox", got.Status)
	case got.HostPort == 0:
		t.Error("no host port after the app port went from 0 to 3000")
	case got.SeededAt != nil:
		t.Errorf("recreate seeded the sandbox: %v", got.SeededAt)
	}
	if d := driftOf(t, m, "app", "main"); d != nil {
		t.Errorf("drift after recreate: %v", d)
	}
	// Volumes stay; the pod is removed and made again, then started.
	lp.mu.Lock()
	reqs := strings.Join(lp.requests, "\n")
	vols := []string{CodeVolume(sb.ID), HomeVolume(p.ID)}
	for _, v := range vols {
		if !lp.volumes[v] {
			t.Errorf("volume %s is gone", v)
		}
	}
	pm, _ := lp.bodies["pod"]["portmappings"].([]any)
	lp.mu.Unlock()
	if strings.Contains(reqs, "DELETE /volumes") {
		t.Errorf("recreate removed a volume:\n%s", reqs)
	}
	for _, want := range []string{"/stop", "DELETE /pods/", "POST /pods/create", "POST /containers/create", "/start"} {
		if !strings.Contains(reqs, want) {
			t.Errorf("recreate did not call %s:\n%s", want, reqs)
		}
	}
	if len(pm) != 1 {
		t.Errorf("pod port mappings %v", pm)
	}

	// The preview going away frees the host port.
	p, _ = m.Store.ProjectBySlug(ctx, "app")
	u = updateOf(p)
	u.AppPort = 0
	if _, err := m.UpdateProject(ctx, "app", u); err != nil {
		t.Fatal(err)
	}
	if err := m.RecreateSandbox(ctx, "app", "main"); err != nil {
		t.Fatal(err)
	}
	if got, _ = m.Store.SandboxByID(ctx, sb.ID); got.HostPort != 0 || driftOf(t, m, "app", "main") != nil {
		t.Errorf("after the preview went away: host port %d, drift %v", got.HostPort, driftOf(t, m, "app", "main"))
	}

	// A stopped sandbox stays stopped.
	if err := m.StopSandbox(ctx, "app", "main"); err != nil {
		t.Fatal(err)
	}
	if err := m.RecreateSandbox(ctx, "app", "main"); err != nil {
		t.Fatal(err)
	}
	if got, _ = m.Store.SandboxByID(ctx, sb.ID); got.Status != db.StatusStopped {
		t.Errorf("status %s after recreating a stopped sandbox", got.Status)
	}
}

func TestRecreateFailureAndUnknownDrift(t *testing.T) {
	ctx := context.Background()
	m, _, lp := newManager(t)
	p, _ := m.CreateProject(ctx, ProjectSpec{Slug: "app", ImageRef: "img"}, userName)
	sb, err := m.CreateSandbox(ctx, "app", "main")
	if err != nil {
		t.Fatal(err)
	}

	// A sandbox from before the migration has no spec: unknown drift.
	if err := m.Store.SetSandboxSpec(ctx, sb.ID, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if d := driftOf(t, m, "app", "main"); !slices.Equal(d, []string{DriftUnknown}) {
		t.Fatalf("drift without a spec: %v", d)
	}

	// A failing create leaves the sandbox failed, with its volumes; the next
	// recreate finishes the job.
	lp.mu.Lock()
	lp.failCreate = true
	lp.mu.Unlock()
	if err := m.RecreateSandbox(ctx, "app", "main"); err == nil {
		t.Fatal("recreate succeeded with a failing container create")
	}
	got, _ := m.Store.SandboxByID(ctx, sb.ID)
	lp.mu.Lock()
	haveVolumes := lp.volumes[CodeVolume(sb.ID)] && lp.volumes[HomeVolume(p.ID)]
	lp.failCreate = false
	lp.mu.Unlock()
	if got.Status != db.StatusFailed || !haveVolumes {
		t.Fatalf("after a failed recreate: status %s, volumes %v", got.Status, haveVolumes)
	}
	if err := m.RecreateSandbox(ctx, "app", "main"); err != nil {
		t.Fatal(err)
	}
	if d := driftOf(t, m, "app", "main"); d != nil {
		t.Errorf("drift after the second recreate: %v", d)
	}
	if got, _ = m.Store.SandboxByID(ctx, sb.ID); got.Status == db.StatusFailed {
		t.Error("sandbox is still failed")
	}

	// A missing image is drift too.
	lp.mu.Lock()
	lp.anyImage = false
	lp.mu.Unlock()
	if d := driftOf(t, m, "app", "main"); !slices.Equal(d, []string{DriftImage}) {
		t.Errorf("drift without the image: %v", d)
	}
}
