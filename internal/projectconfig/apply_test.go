package projectconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/gitmgr"
	"github.com/JCombee/wsm/internal/sandbox"
	"github.com/JCombee/wsm/internal/secret"
)

type nopUsers struct{}

func (nopUsers) CreateProjectUser(context.Context, int) error { return nil }
func (nopUsers) DeleteProjectUser(context.Context, int) error { return nil }

type fakeMirrors struct{ removed []string }

func (m *fakeMirrors) Update(context.Context, gitmgr.Repo) error               { return nil }
func (m *fakeMirrors) Bundle(context.Context, string, string, io.Writer) error { return nil }
func (m *fakeMirrors) Remove(id string) error                                  { m.removed = append(m.removed, id); return nil }

type fixture struct {
	svc     *Service
	mirrors *fakeMirrors
	p       db.Project
}

func newFixture(t *testing.T, spec sandbox.ProjectSpec) *fixture {
	t.Helper()
	sqlDB, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "wsm.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	box, err := secret.New(make([]byte, secret.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	mirrors := &fakeMirrors{}
	m := &sandbox.Manager{Store: db.NewStore(sqlDB), Users: nopUsers{}, Secrets: box, Mirrors: mirrors, Logf: t.Logf}
	p, err := m.CreateProject(context.Background(), spec, func(uid int) string { return fmt.Sprint("wsm-p-", uid) })
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{svc: &Service{Manager: m}, mirrors: mirrors, p: p}
}

func (f *fixture) get(t *testing.T) Current {
	t.Helper()
	c, err := f.svc.Get(context.Background(), f.p.Slug)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func paths(r Result) string { return strings.Join(Paths(r.Changes), ",") }

func TestApplyRoundTripAndChanges(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, sandbox.ProjectSpec{Slug: "shop", ImageRef: "docker.io/library/node:22"})
	cur := f.get(t)

	// The text Get gives applies as "no changes", with the same revision.
	res, err := f.svc.Apply(ctx, "shop", cur.YAML, cur.Revision, false)
	if err != nil || !res.NoChanges() || res.NewRevision != cur.Revision {
		t.Fatalf("round trip: %+v %v", res, err)
	}

	changed := strings.NewReplacer("memory: 2Gi", "memory: 4Gi", "app_port: 0", "app_port: 3000", "name: shop", "name: Shop").Replace(string(cur.YAML))
	if changed == string(cur.YAML) {
		t.Fatalf("test document did not change:\n%s", cur.YAML)
	}
	// A dry run changes nothing.
	res, err = f.svc.Apply(ctx, "shop", []byte(changed), cur.Revision, true)
	if err != nil || paths(res) != "app_port,limits.memory,name" || !res.DryRun {
		t.Fatalf("dry run: %+v %v", res, err)
	}
	if after := f.get(t); after.Revision != cur.Revision {
		t.Fatal("a dry run changed the project")
	}
	// A stale revision is refused.
	if _, err := f.svc.Apply(ctx, "shop", []byte(changed), "0000", false); !errors.Is(err, ErrStale) || !errors.Is(err, db.ErrConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	res, err = f.svc.Apply(ctx, "shop", []byte(changed), cur.Revision, false)
	if err != nil || res.NoChanges() || res.NewRevision == cur.Revision {
		t.Fatalf("apply: %+v %v", res, err)
	}
	p, _ := f.svc.Manager.Store.ProjectBySlug(ctx, "shop")
	if p.Name != "Shop" || p.AppPort != 3000 || p.MemBytes != 4<<30 {
		t.Errorf("project after apply: %+v", p)
	}
	// Applying it again changes nothing.
	if res, err = f.svc.Apply(ctx, "shop", []byte(changed), res.NewRevision, false); err != nil || !res.NoChanges() {
		t.Fatalf("second apply: %+v %v", res, err)
	}
}

func TestApplyRefusals(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, sandbox.ProjectSpec{Slug: "shop", ImageRef: "alpine"})
	cur := f.get(t)
	for name, tc := range map[string]struct{ text, want string }{
		"other project":   {strings.Replace(string(cur.YAML), "project: shop", "project: other", 1), "project: must be \"shop\""},
		"no control room": {string(cur.YAML) + "control_room:\n  env_deny: [A]\n", "control_room: this project has no control room"},
		"bad limit":       {strings.Replace(string(cur.YAML), "pids: 1024", "pids: 1", 1), "limits.pids"},
		"custody no repo": {string(cur.YAML) + "custody:\n  committer_name: A\n  committer_email: a@example.invalid\n", "custody: needs a repo"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := f.svc.Apply(ctx, "shop", []byte(tc.text), "", false); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Apply: %v; want %q", err, tc.want)
			}
			if f.get(t).Revision != cur.Revision {
				t.Error("a refused document changed the project")
			}
		})
	}
}

func TestApplyRepoRule(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, sandbox.ProjectSpec{Slug: "shop", ImageRef: "alpine"})
	cur := f.get(t)
	withRepo := string(cur.YAML) + "repo:\n  url: git@github.com:org/shop.git\n"
	if _, err := f.svc.Apply(ctx, "shop", []byte(withRepo), "", false); err != nil {
		t.Fatal(err)
	}
	p, _ := f.svc.Manager.Store.ProjectBySlug(ctx, "shop")
	if p.RepoURL != "git@github.com:org/shop.git" || p.BaseBranch != "main" || p.DeployKeyPub == "" {
		t.Fatalf("project after adding a repo: %+v", p)
	}
	key := p.DeployKeyPub
	if len(f.mirrors.removed) != 0 {
		t.Errorf("mirror removed for a project that had none: %v", f.mirrors.removed)
	}

	// A new URL keeps the deploy key and drops the mirror.
	other := strings.Replace(withRepo, "org/shop", "org/shop2", 1)
	if _, err := f.svc.Apply(ctx, "shop", []byte(other), "", false); err != nil {
		t.Fatal(err)
	}
	p, _ = f.svc.Manager.Store.ProjectBySlug(ctx, "shop")
	if p.DeployKeyPub != key || !strings.HasSuffix(p.RepoURL, "org/shop2.git") || len(f.mirrors.removed) != 1 || f.mirrors.removed[0] != p.ID {
		t.Fatalf("after a new URL: %+v, removed %v", p, f.mirrors.removed)
	}

	// With a sandbox the repository cannot change, and nothing does.
	sb := db.Sandbox{ProjectID: p.ID, Slug: "main", Status: db.StatusCreated, Origin: db.OriginCLI}
	if err := f.svc.Manager.Store.CreateSandbox(ctx, &sb, sandbox.PodName); err != nil {
		t.Fatal(err)
	}
	before := f.get(t)
	tooBig := strings.Replace(strings.Replace(other, "org/shop2", "org/shop3", 1), "pids: 1024", "pids: 2048", 1)
	_, err := f.svc.Apply(ctx, "shop", []byte(tooBig), "", false)
	if err == nil || !strings.Contains(err.Error(), "1 sandboxes and 0 open push requests") || !errors.Is(err, sandbox.ErrState) {
		t.Fatalf("repo change with a sandbox: %v", err)
	}
	if f.get(t).Revision != before.Revision {
		t.Error("a refused repo change still changed the project")
	}
	// Without a repo change the same document is fine.
	if _, err := f.svc.Apply(ctx, "shop", []byte(strings.Replace(other, "pids: 1024", "pids: 2048", 1)), "", false); err != nil {
		t.Fatal(err)
	}
	// Open push requests also block it.
	if err := f.svc.Manager.Store.DeleteSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Manager.Store.StartPushRequest(ctx, &db.PushRequest{ID: "pr-000000000001", ProjectID: p.ID, SandboxID: "x", SandboxSlug: "x",
		Branch: "agent/x", Repo: "r", RemoteBranch: "agent/x", Detail: "running"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Apply(ctx, "shop", []byte(tooBig), "", false); err == nil || !strings.Contains(err.Error(), "0 sandboxes and 1 open push requests") {
		t.Fatalf("repo change with an open push request: %v", err)
	}
	// Removing the repo needs the same, and drops the deploy key.
	f.svc.Manager.Store.DB.Exec(`DELETE FROM push_requests`)
	noRepo := strings.Join(strings.Split(strings.Replace(other, "repo:\n  url: git@github.com:org/shop2.git\n", "", 1), "\n"), "\n")
	noRepo = strings.Replace(noRepo, "pids: 1024", "pids: 2048", 1)
	if _, err := f.svc.Apply(ctx, "shop", []byte(noRepo), "", false); err != nil {
		t.Fatal(err)
	}
	if p, _ = f.svc.Manager.Store.ProjectBySlug(ctx, "shop"); p.HasRepo() || p.DeployKeyPub != "" {
		t.Errorf("repo not removed: %+v", p)
	}
}
