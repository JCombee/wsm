package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/JCombee/wsm/internal/cruid"
	"github.com/JCombee/wsm/internal/db"
)

type fakeCRUsers struct {
	mu         sync.Mutex
	calls      []string
	failCreate bool
}

func (f *fakeCRUsers) CreateControlRoomUser(_ context.Context, crUID, projectUID int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("create %d %d", crUID, projectUID))
	if f.failCreate {
		return errors.New("useradd failed")
	}
	return nil
}

func (f *fakeCRUsers) DeleteControlRoomUser(_ context.Context, crUID, projectUID int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("delete %d %d", crUID, projectUID))
	return nil
}

type fakeTenants struct {
	mu       sync.Mutex
	calls    []string
	failOpen bool
}

func (f *fakeTenants) Open(_ context.Context, p db.Project, cr db.ControlRoom) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("open %s %d", p.Slug, cr.LinuxUID))
	if f.failOpen {
		return errors.New("listen failed")
	}
	return nil
}

func (f *fakeTenants) Close(projectID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "close "+projectID)
	return nil
}

func crName(uid int) string { return fmt.Sprintf("wsm-cr-%d", uid) }

func newProjectFor(t *testing.T, m *Manager) db.Project {
	t.Helper()
	p, err := m.CreateProject(context.Background(), ProjectSpec{Slug: "app", ImageRef: "localhost/wsm-test:latest",
		CPUMillis: 1500, MemBytes: 512 << 20, PidsLimit: 256}, userName)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSandboxSpecCeiling(t *testing.T) {
	ctx := context.Background()
	m, _, lp := newManager(t)
	newProjectFor(t, m)
	tests := []struct {
		name string
		spec SandboxSpec
		want error
	}{
		{"cpu above", SandboxSpec{Slug: "a1", CPUMillis: 1501}, ErrCeiling},
		{"memory above", SandboxSpec{Slug: "a2", MemBytes: 512<<20 + 1}, ErrCeiling},
		{"pids above", SandboxSpec{Slug: "a3", PidsLimit: 257}, ErrCeiling},
		{"cpu below minimum", SandboxSpec{Slug: "a4", CPUMillis: MinCPUMillis - 1}, ErrInvalid},
		{"memory below minimum", SandboxSpec{Slug: "a5", MemBytes: MinMemBytes - 1}, ErrInvalid},
		{"pids negative", SandboxSpec{Slug: "a6", PidsLimit: -1}, ErrInvalid},
		{"unknown origin", SandboxSpec{Slug: "a7", Origin: "agent"}, ErrInvalid},
		{"bad slug", SandboxSpec{Slug: "A7"}, ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := m.CreateSandboxSpec(ctx, "app", tt.spec); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
	if sbs, _ := m.Sandboxes(ctx, "app"); len(sbs) != 0 {
		t.Fatalf("refused specs left %d sandboxes", len(sbs))
	}

	sb, err := m.CreateSandboxSpec(ctx, "app", SandboxSpec{Slug: "small", Origin: db.OriginTenant,
		CPUMillis: 500, MemBytes: 128 << 20, PidsLimit: 64})
	if err != nil {
		t.Fatal(err)
	}
	if sb.Origin != db.OriginTenant || sb.CPUMillis != 500 {
		t.Errorf("sandbox = %+v", sb)
	}
	res, _ := json.Marshal(lp.bodies["container"]["resource_limits"])
	if want := `{"cpu":{"period":100000,"quota":50000},"memory":{"limit":134217728},"pids":{"limit":64}}`; string(res) != want {
		t.Errorf("resource_limits = %s, want %s", res, want)
	}
	// Limits left at 0 are the project's.
	if _, err := m.CreateSandboxSpec(ctx, "app", SandboxSpec{Slug: "half", MemBytes: 256 << 20}); err != nil {
		t.Fatal(err)
	}
	res, _ = json.Marshal(lp.bodies["container"]["resource_limits"])
	if want := `{"cpu":{"period":100000,"quota":150000},"memory":{"limit":268435456},"pids":{"limit":256}}`; string(res) != want {
		t.Errorf("resource_limits = %s, want %s", res, want)
	}
}

func TestTenantMaxSandboxes(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	newProjectFor(t, m)
	if err := m.SetMaxSandboxes(ctx, "app", 2); err != nil {
		t.Fatal(err)
	}
	// The owner's sandbox counts.
	if _, err := m.CreateSandbox(ctx, "app", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateSandboxSpec(ctx, "app", SandboxSpec{Slug: "t1", Origin: db.OriginTenant}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateSandboxSpec(ctx, "app", SandboxSpec{Slug: "t2", Origin: db.OriginTenant}); !errors.Is(err, ErrCeiling) {
		t.Fatalf("third sandbox from the tenant: err = %v, want ErrCeiling", err)
	}
	// The owner is not held to the maximum.
	if _, err := m.CreateSandbox(ctx, "app", "owner2"); err != nil {
		t.Fatalf("owner above the maximum: %v", err)
	}
	if err := m.SetMaxSandboxes(ctx, "app", db.MaxMaxSandboxes+1); !errors.Is(err, ErrInvalid) {
		t.Errorf("SetMaxSandboxes above the bound: err = %v, want ErrInvalid", err)
	}
	if err := m.SetMaxSandboxes(ctx, "nope", 1); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("SetMaxSandboxes of a missing project: err = %v", err)
	}
}

func TestControlRoomLifecycle(t *testing.T) {
	ctx := context.Background()
	m, users, _ := newManager(t)
	crUsers, tenants := &fakeCRUsers{}, &fakeTenants{}
	m.ControlRoomUsers, m.Tenants = crUsers, tenants
	p := newProjectFor(t, m)

	cr, err := m.CreateControlRoom(ctx, "app", crName)
	if err != nil {
		t.Fatal(err)
	}
	if cr.LinuxUID != cruid.Min || cr.LinuxUser != crName(cruid.Min) {
		t.Errorf("control room = %+v", cr)
	}
	want := []string{fmt.Sprintf("create %d %d", cruid.Min, p.LinuxUID)}
	if !slices.Equal(crUsers.calls, want) {
		t.Errorf("helper calls = %q, want %q", crUsers.calls, want)
	}
	if want := []string{fmt.Sprintf("open app %d", cruid.Min)}; !slices.Equal(tenants.calls, want) {
		t.Errorf("tenant calls = %q, want %q", tenants.calls, want)
	}
	_, got, err := m.ControlRoom(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	sorted := slices.Sorted(slices.Values(DefaultEnvDeny))
	if !slices.Equal(got.EnvDeny, sorted) {
		t.Errorf("env_deny = %q, want the default %q", got.EnvDeny, sorted)
	}
	if _, err := m.CreateControlRoom(ctx, "app", crName); !errors.Is(err, db.ErrConflict) {
		t.Errorf("second control room: err = %v, want ErrConflict", err)
	}
	if len(crUsers.calls) != 1 {
		t.Errorf("a refused second control room called the helper: %q", crUsers.calls)
	}

	if err := m.SetEnvDeny(ctx, "app", []string{"ONLY_THIS"}); err != nil {
		t.Fatal(err)
	}
	if _, got, _ := m.ControlRoom(ctx, "app"); !slices.Equal(got.EnvDeny, []string{"ONLY_THIS"}) {
		t.Errorf("env_deny after set = %q", got.EnvDeny)
	}
	if err := m.SetEnvDeny(ctx, "app", []string{"BAD NAME"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("SetEnvDeny with a bad name: err = %v, want ErrInvalid", err)
	}

	if err := m.DeleteControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("delete %d %d", cruid.Min, p.LinuxUID); crUsers.calls[len(crUsers.calls)-1] != want {
		t.Errorf("last helper call = %q, want %q", crUsers.calls[len(crUsers.calls)-1], want)
	}
	if tenants.calls[len(tenants.calls)-1] != "close "+p.ID {
		t.Errorf("last tenant call = %q", tenants.calls[len(tenants.calls)-1])
	}
	if _, _, err := m.ControlRoom(ctx, "app"); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("after delete: err = %v, want ErrNotFound", err)
	}
	if err := m.DeleteControlRoom(ctx, "app"); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("second delete: err = %v, want ErrNotFound", err)
	}

	// Deleting the project removes its control room first.
	if _, err := m.CreateControlRoom(ctx, "app", crName); err != nil {
		t.Fatal(err)
	}
	crUsers.calls, tenants.calls = nil, nil
	if err := m.DeleteProject(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if len(crUsers.calls) != 1 || crUsers.calls[0] != fmt.Sprintf("delete %d %d", cruid.Min, p.LinuxUID) {
		t.Errorf("helper calls on project delete = %q", crUsers.calls)
	}
	if last := users.calls[len(users.calls)-1]; last != fmt.Sprintf("delete %d", p.LinuxUID) {
		t.Errorf("last project-user call = %q", last)
	}
}

func TestControlRoomSecrets(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	m.ControlRoomUsers, m.Tenants = &fakeCRUsers{}, &fakeTenants{}
	p := newProjectFor(t, m)
	if _, err := m.CreateControlRoom(ctx, "app", crName); err != nil {
		t.Fatal(err)
	}
	first, ok, err := m.ControlRoomSecrets(ctx, p.ID)
	if err != nil || !ok || first.Validate() != nil {
		t.Fatalf("secrets after create: ok %v, err %v", ok, err)
	}
	// A new control room of the project gets new secrets.
	if err := m.DeleteControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := m.ControlRoomSecrets(ctx, p.ID); ok || !errors.Is(err, db.ErrNotFound) {
		t.Errorf("secrets after delete: ok %v, err %v; want ErrNotFound", ok, err)
	}
	if _, err := m.CreateControlRoom(ctx, "app", crName); err != nil {
		t.Fatal(err)
	}
	second, ok, err := m.ControlRoomSecrets(ctx, p.ID)
	if err != nil || !ok || second == first {
		t.Errorf("secrets of the new control room: ok %v, err %v, same as before %v", ok, err, second == first)
	}
	// Without the key they cannot be read: the tenant API then fails
	// closed instead of skipping the filter.
	box := m.Secrets
	m.Secrets = nil
	if _, ok, err := m.ControlRoomSecrets(ctx, p.ID); ok || err == nil {
		t.Errorf("secrets without a key: ok %v, err %v; want an error", ok, err)
	}
	// A manager without a key makes no secrets.
	if err := m.DeleteControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateControlRoom(ctx, "app", crName); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := m.ControlRoomSecrets(ctx, p.ID); ok || err != nil {
		t.Errorf("secrets made without a key: ok %v, err %v; want none", ok, err)
	}
	m.Secrets = box
}

func TestControlRoomRollback(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name               string
		failUser, failOpen bool
	}{
		{"user fails", true, false},
		{"socket fails", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, _, _ := newManager(t)
			crUsers := &fakeCRUsers{failCreate: tt.failUser}
			tenants := &fakeTenants{failOpen: tt.failOpen}
			m.ControlRoomUsers, m.Tenants = crUsers, tenants
			p := newProjectFor(t, m)
			if _, err := m.CreateControlRoom(ctx, "app", crName); err == nil {
				t.Fatal("no error")
			}
			if _, _, err := m.ControlRoom(ctx, "app"); !errors.Is(err, db.ErrNotFound) {
				t.Errorf("row after rollback: err = %v, want ErrNotFound", err)
			}
			if last := crUsers.calls[len(crUsers.calls)-1]; last != fmt.Sprintf("delete %d %d", cruid.Min, p.LinuxUID) {
				t.Errorf("last helper call = %q, want the rollback delete", last)
			}
			if last := tenants.calls[len(tenants.calls)-1]; last != "close "+p.ID {
				t.Errorf("last tenant call = %q, want close", last)
			}
		})
	}
}

func TestControlRoomsNeedTheHelper(t *testing.T) {
	m, _, _ := newManager(t)
	newProjectFor(t, m)
	if _, err := m.CreateControlRoom(context.Background(), "app", crName); !errors.Is(err, ErrNoControlRooms) {
		t.Errorf("err = %v, want ErrNoControlRooms", err)
	}
}
