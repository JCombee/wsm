package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/JCombee/wsm/internal/cruid"
	"github.com/JCombee/wsm/internal/netpolicy"
)

func crUserName(uid int) string { return fmt.Sprintf("wsm-cr-%d", uid) }

// TestControlRoomUIDCheckMatchesRange keeps the CHECK constraint on
// control_rooms.linux_uid equal to the range in internal/cruid.
func TestControlRoomUIDCheckMatchesRange(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	tests := []struct {
		uid int
		ok  bool
	}{
		{cruid.Min - 1, false},
		{cruid.Min, true},
		{cruid.Max, true},
		{cruid.Max + 1, false},
	}
	for i, tt := range tests {
		p := newProject(fmt.Sprintf("p%d", i))
		if err := s.CreateProject(ctx, p, userName); err != nil {
			t.Fatal(err)
		}
		_, err := s.DB.Exec(`
			INSERT INTO control_rooms (project_id, linux_user, linux_uid, env_deny, created_at)
			VALUES (?, ?, ?, '[]', '2026-01-01T00:00:00.000000000Z')`,
			p.ID, crUserName(tt.uid), tt.uid)
		if (err == nil) != tt.ok {
			t.Errorf("insert uid %d: err = %v, want ok = %v", tt.uid, err, tt.ok)
		}
	}
}

func TestControlRoomLifecycle(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a, b := newProject("a"), newProject("b")
	for _, p := range []*Project{a, b} {
		if err := s.CreateProject(ctx, p, userName); err != nil {
			t.Fatal(err)
		}
	}
	crA := ControlRoom{ProjectID: a.ID, EnvDeny: []string{"Z_TOKEN", "A_TOKEN"}}
	if err := s.CreateControlRoom(ctx, &crA, crUserName); err != nil {
		t.Fatalf("CreateControlRoom: %v", err)
	}
	if crA.LinuxUID != cruid.Min || crA.LinuxUser != crUserName(cruid.Min) || crA.CreatedAt.IsZero() {
		t.Errorf("control room a = %+v", crA)
	}
	if err := s.CreateControlRoom(ctx, &ControlRoom{ProjectID: a.ID}, crUserName); !errors.Is(err, ErrConflict) {
		t.Errorf("second control room of a: err = %v, want ErrConflict", err)
	}
	crB := ControlRoom{ProjectID: b.ID}
	if err := s.CreateControlRoom(ctx, &crB, crUserName); err != nil {
		t.Fatalf("CreateControlRoom b: %v", err)
	}
	if crB.LinuxUID != cruid.Min+1 {
		t.Errorf("control room b uid = %d, want %d", crB.LinuxUID, cruid.Min+1)
	}
	if err := s.CreateControlRoom(ctx, &ControlRoom{ProjectID: "nosuchprojec"}, crUserName); err == nil {
		t.Error("control room of a missing project: no error")
	}

	got, err := s.ControlRoomByProject(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"A_TOKEN", "Z_TOKEN"}; !slices.Equal(got.EnvDeny, want) {
		t.Errorf("env_deny = %q, want %q (sorted)", got.EnvDeny, want)
	}
	got, err = s.ControlRoomByProject(ctx, b.ID)
	if err != nil || got.EnvDeny == nil || len(got.EnvDeny) != 0 {
		t.Errorf("control room b env_deny = %#v, err %v; want an empty list", got.EnvDeny, err)
	}

	if err := s.SetControlRoomEnvDeny(ctx, b.ID, []string{"GH_TOKEN"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ControlRoomByProject(ctx, b.ID); !slices.Equal(got.EnvDeny, []string{"GH_TOKEN"}) {
		t.Errorf("env_deny after set = %q", got.EnvDeny)
	}
	if err := s.SetControlRoomEnvDeny(ctx, b.ID, []string{"GH-TOKEN"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid name: err = %v, want ErrInvalid", err)
	}
	if err := s.SetControlRoomEnvDeny(ctx, "nosuchprojec", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("set on a missing control room: err = %v, want ErrNotFound", err)
	}

	all, err := s.ControlRooms(ctx)
	if err != nil || len(all) != 2 || all[0].ProjectID != a.ID || all[1].ProjectID != b.ID {
		t.Errorf("ControlRooms = %+v, %v", all, err)
	}

	// The project cannot go while its control room exists.
	if err := s.DeleteProject(ctx, a.ID); err == nil {
		t.Error("DeleteProject with a control room: no error")
	}
	if err := s.DeleteControlRoom(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ControlRoomByProject(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteControlRoom(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteProject(ctx, a.ID); err != nil {
		t.Errorf("DeleteProject after its control room: %v", err)
	}
	// The freed UID is handed out again.
	c := newProject("c")
	if err := s.CreateProject(ctx, c, userName); err != nil {
		t.Fatal(err)
	}
	crC := ControlRoom{ProjectID: c.ID}
	if err := s.CreateControlRoom(ctx, &crC, crUserName); err != nil || crC.LinuxUID != cruid.Min {
		t.Errorf("control room c uid = %d, err %v; want %d", crC.LinuxUID, err, cruid.Min)
	}
}

func TestValidEnvDeny(t *testing.T) {
	many := make([]string, MaxEnvDeny+1)
	for i := range many {
		many[i] = fmt.Sprintf("N%d", i)
	}
	tests := []struct {
		name  string
		names []string
		ok    bool
	}{
		{"empty", nil, true},
		{"usual", []string{"GH_TOKEN", "DATABASE_URL", "_x", "a1"}, true},
		{"dash", []string{"GH-TOKEN"}, false},
		{"digit first", []string{"1A"}, false},
		{"empty name", []string{""}, false},
		{"equals", []string{"A=B"}, false},
		{"repeated", []string{"A", "A"}, false},
		{"too long", []string{strings.Repeat("A", MaxEnvNameSize+1)}, false},
		{"longest", []string{strings.Repeat("A", MaxEnvNameSize)}, true},
		{"too many", many, false},
		{"most", many[:MaxEnvDeny], true},
	}
	for _, tt := range tests {
		err := ValidEnvDeny(tt.names)
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, want ok = %v", tt.name, err, tt.ok)
		}
		if err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, not ErrInvalid", tt.name, err)
		}
	}
}

func TestSandboxOriginAndLimits(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	p := newProject("app")
	if err := s.CreateProject(ctx, p, userName); err != nil {
		t.Fatal(err)
	}
	cli := &Sandbox{ProjectID: p.ID, Slug: "main"}
	if err := s.CreateSandbox(ctx, cli, podName); err != nil {
		t.Fatal(err)
	}
	ten := &Sandbox{ProjectID: p.ID, Slug: "tabcdefghij", Origin: OriginTenant,
		CPUMillis: 500, MemBytes: 256 << 20, PidsLimit: 128}
	if err := s.CreateSandbox(ctx, ten, podName); err != nil {
		t.Fatal(err)
	}
	got, err := s.SandboxByID(ctx, cli.ID)
	if err != nil || got.Origin != OriginCLI || got.CPUMillis != 0 || got.MemBytes != 0 || got.PidsLimit != 0 {
		t.Errorf("cli sandbox = %+v, %v", got, err)
	}
	got, err = s.SandboxByID(ctx, ten.ID)
	if err != nil || got.Origin != OriginTenant || got.CPUMillis != 500 || got.MemBytes != 256<<20 || got.PidsLimit != 128 {
		t.Errorf("tenant sandbox = %+v, %v", got, err)
	}
	for _, bad := range []*Sandbox{
		{ProjectID: p.ID, Slug: "x1", Origin: "agent"},
		{ProjectID: p.ID, Slug: "x2", CPUMillis: -1},
		{ProjectID: p.ID, Slug: "x3", MemBytes: -1},
		{ProjectID: p.ID, Slug: "x4", PidsLimit: -1},
	} {
		if err := s.CreateSandbox(ctx, bad, podName); !errors.Is(err, ErrInvalid) {
			t.Errorf("CreateSandbox(%+v): err = %v, want ErrInvalid", bad, err)
		}
	}
	if n, err := s.CountSandboxes(ctx, p.ID); err != nil || n != 2 {
		t.Errorf("CountSandboxes = %d, %v; want 2", n, err)
	}
	if n, err := s.CountSandboxes(ctx, "nosuchprojec"); err != nil || n != 0 {
		t.Errorf("CountSandboxes of a missing project = %d, %v; want 0", n, err)
	}
	// The database refuses an origin the code does not know.
	if _, err := s.DB.Exec(`UPDATE sandboxes SET origin = 'agent' WHERE id = ?`, cli.ID); err == nil {
		t.Error("origin 'agent' accepted by the database")
	}
}

func TestMaxSandboxes(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	p := newProject("app")
	if err := s.CreateProject(ctx, p, userName); err != nil {
		t.Fatal(err)
	}
	if p.MaxSandboxes != DefaultMaxSandboxes {
		t.Errorf("MaxSandboxes = %d, want the default %d", p.MaxSandboxes, DefaultMaxSandboxes)
	}
	got, _ := s.ProjectByID(ctx, p.ID)
	if got.MaxSandboxes != DefaultMaxSandboxes {
		t.Errorf("stored MaxSandboxes = %d", got.MaxSandboxes)
	}
	for _, n := range []int{0, 1, MaxMaxSandboxes} {
		if err := s.SetProjectMaxSandboxes(ctx, p.ID, n); err != nil {
			t.Errorf("SetProjectMaxSandboxes(%d): %v", n, err)
		}
		if got, _ := s.ProjectByID(ctx, p.ID); got.MaxSandboxes != n {
			t.Errorf("after set %d: %d", n, got.MaxSandboxes)
		}
	}
	for _, n := range []int{-1, MaxMaxSandboxes + 1} {
		if err := s.SetProjectMaxSandboxes(ctx, p.ID, n); !errors.Is(err, ErrInvalid) {
			t.Errorf("SetProjectMaxSandboxes(%d): err = %v, want ErrInvalid", n, err)
		}
	}
	if err := s.SetProjectMaxSandboxes(ctx, "nosuchprojec", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing project: err = %v, want ErrNotFound", err)
	}
	q := newProject("big")
	q.MaxSandboxes = MaxMaxSandboxes + 1
	if err := s.CreateProject(ctx, q, userName); !errors.Is(err, ErrInvalid) {
		t.Errorf("CreateProject with too many sandboxes: err = %v, want ErrInvalid", err)
	}
}

// TestMigration11 upgrades a database with a project and a sandbox from
// before the tenant API, then goes back down.
func TestMigration11(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "wsm.db")+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	migrateTo(t, sqlDB, 10)
	if _, err := sqlDB.Exec(`
		INSERT INTO projects (id, slug, name, linux_user, linux_uid, image_ref,
			cpu_limit, mem_limit, pids_limit, created_at)
		VALUES ('aaaaaaaaaaaa', 'old', 'old', 'wsm-p-50000', 50000, 'img', 1, 1, 1,
			'2026-01-01T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.Exec(`
		INSERT INTO sandboxes (id, project_id, slug, status, pod_name, created_at)
		VALUES ('bbbbbbbbbbbb', 'aaaaaaaaaaaa', 'main', 'created', 'sbx-bbbbbbbbbbbb',
			'2026-01-01T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	s := NewStore(sqlDB)
	p, err := s.ProjectByID(ctx, "aaaaaaaaaaaa")
	if err != nil || p.MaxSandboxes != DefaultMaxSandboxes {
		t.Errorf("old project = %+v, %v; want max_sandboxes %d", p, err, DefaultMaxSandboxes)
	}
	sb, err := s.SandboxByID(ctx, "bbbbbbbbbbbb")
	if err != nil || sb.Origin != OriginCLI || sb.CPUMillis != 0 {
		t.Errorf("old sandbox = %+v, %v; want origin cli and no limits", sb, err)
	}

	fsys, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	prov, err := goose.NewProvider(goose.DialectSQLite3, sqlDB, fsys, goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prov.DownTo(ctx, 10); err != nil {
		t.Fatalf("down to 10: %v", err)
	}
	var n int
	if err := sqlDB.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE name = 'control_rooms'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("control_rooms after down: n=%d err=%v", n, err)
	}
	if err := sqlDB.QueryRow(`SELECT count(*) FROM sandboxes`).Scan(&n); err != nil || n != 1 {
		t.Errorf("sandboxes after down: n=%d err=%v", n, err)
	}
}

func mustEgress(t *testing.T, rules ...string) []netpolicy.EgressRule {
	t.Helper()
	var out []netpolicy.EgressRule
	for _, r := range rules {
		e, err := netpolicy.ParseEgressRule(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func TestControlRoomEgress(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	p := newProject("eg")
	if err := s.CreateProject(ctx, p, userName); err != nil {
		t.Fatal(err)
	}
	cr := ControlRoom{ProjectID: p.ID}
	if err := s.CreateControlRoom(ctx, &cr, crUserName); err != nil {
		t.Fatal(err)
	}
	got, err := s.ControlRoomByProject(ctx, p.ID)
	if err != nil || got.Egress == nil || len(got.Egress) != 0 || got.EgressDNS {
		t.Fatalf("new control room egress = %v dns %v, err %v; want closed", got.Egress, got.EgressDNS, err)
	}

	rules := mustEgress(t, "198.51.100.7:443", "192.0.2.0/24:443", "192.0.2.0/24:80")
	if err := s.SetControlRoomEgress(ctx, p.ID, rules, true); err != nil {
		t.Fatal(err)
	}
	got, _ = s.ControlRoomByProject(ctx, p.ID)
	want := mustEgress(t, "192.0.2.0/24:80", "192.0.2.0/24:443", "198.51.100.7:443")
	if !slices.Equal(got.Egress, want) || !got.EgressDNS {
		t.Errorf("egress = %v dns %v; want %v (sorted) and dns", got.Egress, got.EgressDNS, want)
	}

	for _, bad := range [][]netpolicy.EgressRule{
		mustEgress(t, "127.0.0.1:443"),
		mustEgress(t, "192.0.2.1/24:443"),
		mustEgress(t, "192.0.2.0/24:443", "192.0.2.0/24:443"),
	} {
		if err := s.SetControlRoomEgress(ctx, p.ID, bad, false); !errors.Is(err, ErrInvalid) {
			t.Errorf("SetControlRoomEgress(%v): err = %v, want ErrInvalid", bad, err)
		}
	}
	if got, _ := s.ControlRoomByProject(ctx, p.ID); !slices.Equal(got.Egress, want) || !got.EgressDNS {
		t.Errorf("a refused change altered the egress: %v dns %v", got.Egress, got.EgressDNS)
	}
	if err := s.SetControlRoomEgress(ctx, p.ID, nil, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ControlRoomByProject(ctx, p.ID); len(got.Egress) != 0 || got.EgressDNS {
		t.Errorf("after closing: egress %v dns %v", got.Egress, got.EgressDNS)
	}
	if err := s.SetControlRoomEgress(ctx, "nosuchprojec", nil, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing control room: err = %v, want ErrNotFound", err)
	}

	// The table refuses what the store would never write.
	for _, raw := range []string{`{}`, `not json`, `null`} {
		if _, err := s.DB.Exec(`UPDATE control_rooms SET egress = ? WHERE project_id = ?`, raw, p.ID); err == nil {
			t.Errorf("egress %q accepted by the table", raw)
		}
	}
	if _, err := s.DB.Exec(`UPDATE control_rooms SET egress_dns = 2 WHERE project_id = ?`, p.ID); err == nil {
		t.Error("egress_dns 2 accepted by the table")
	}
	// A bad rule that slips into the table is caught on read.
	if _, err := s.DB.Exec(`UPDATE control_rooms SET egress = '[{"cidr":"127.0.0.0/8","port":1}]' WHERE project_id = ?`, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ControlRoomByProject(ctx, p.ID); err == nil {
		t.Error("a loopback rule in the table was read without error")
	}
}

func TestControlRoomSecrets(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	p := newProject("se")
	if err := s.CreateProject(ctx, p, userName); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ControlRoomSecrets(ctx, p.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("secrets without a control room: err = %v, want ErrNotFound", err)
	}
	if err := s.SetControlRoomSecrets(ctx, p.ID, []byte("sealed")); !errors.Is(err, ErrNotFound) {
		t.Errorf("set without a control room: err = %v, want ErrNotFound", err)
	}
	cr := ControlRoom{ProjectID: p.ID}
	if err := s.CreateControlRoom(ctx, &cr, crUserName); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ControlRoomSecrets(ctx, p.ID); err != nil || got != nil {
		t.Errorf("new control room secrets = %q, %v; want none", got, err)
	}
	if err := s.SetControlRoomSecrets(ctx, p.ID, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("set empty: err = %v, want ErrInvalid", err)
	}
	if err := s.SetControlRoomSecrets(ctx, p.ID, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetControlRoomSecrets(ctx, p.ID, []byte("second")); !errors.Is(err, ErrConflict) {
		t.Errorf("second set: err = %v, want ErrConflict", err)
	}
	if got, err := s.ControlRoomSecrets(ctx, p.ID); err != nil || string(got) != "first" {
		t.Errorf("secrets = %q, %v; want the first", got, err)
	}
}

func TestControlRoomImages(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	p := newProject("im")
	if err := s.CreateProject(ctx, p, userName); err != nil {
		t.Fatal(err)
	}
	cr := ControlRoom{ProjectID: p.ID}
	if err := s.CreateControlRoom(ctx, &cr, crUserName); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ControlRoomByProject(ctx, p.ID); got.ImageID != "" || got.S3ImageID != "" {
		t.Errorf("new control room images = %q, %q; want none", got.ImageID, got.S3ImageID)
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("0b", 32)
	if err := s.SetControlRoomImages(ctx, p.ID, a, b); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ControlRoomByProject(ctx, p.ID); got.ImageID != a || got.S3ImageID != b {
		t.Errorf("images = %q, %q", got.ImageID, got.S3ImageID)
	}
	for _, bad := range []string{"", strings.Repeat("A", 64), strings.Repeat("a", 63), "sha256:" + a, "localhost/x:1"} {
		if err := s.SetControlRoomImages(ctx, p.ID, bad, b); !errors.Is(err, ErrInvalid) {
			t.Errorf("image %q: err = %v, want ErrInvalid", bad, err)
		}
		if err := s.SetControlRoomImages(ctx, p.ID, a, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("s3 image %q: err = %v, want ErrInvalid", bad, err)
		}
	}
	if err := s.SetControlRoomImages(ctx, "nosuchprojec", a, b); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing control room: err = %v, want ErrNotFound", err)
	}
	// The table refuses what the store would never write.
	if _, err := s.DB.Exec(`UPDATE control_rooms SET image_id = ? WHERE project_id = ?`, strings.Repeat("g", 64), p.ID); err == nil {
		t.Error("a non-hex image ID was accepted by the table")
	}

	if got, _ := s.ControlRoomByProject(ctx, p.ID); got.PodEnabled {
		t.Error("a new control room's pod is enabled")
	}
	if err := s.SetControlRoomPodEnabled(ctx, p.ID, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ControlRoomByProject(ctx, p.ID); !got.PodEnabled {
		t.Error("pod not enabled after set")
	}
	if err := s.SetControlRoomPodEnabled(ctx, "nosuchprojec", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing control room: err = %v, want ErrNotFound", err)
	}
}

// TestMigration12 upgrades a database with a control room from P1, then
// goes back down.
func TestMigration12(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "wsm.db")+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	migrateTo(t, sqlDB, 11)
	if _, err := sqlDB.Exec(`
		INSERT INTO projects (id, slug, name, linux_user, linux_uid, image_ref,
			cpu_limit, mem_limit, pids_limit, created_at)
		VALUES ('aaaaaaaaaaaa', 'old', 'old', 'wsm-p-50000', 50000, 'img', 1, 1, 1,
			'2026-01-01T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.Exec(`
		INSERT INTO control_rooms (project_id, linux_user, linux_uid, env_deny, created_at)
		VALUES ('aaaaaaaaaaaa', 'wsm-cr-60600', 60600, '["GH_TOKEN"]', '2026-01-01T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	s := NewStore(sqlDB)
	cr, err := s.ControlRoomByProject(ctx, "aaaaaaaaaaaa")
	if err != nil || len(cr.Egress) != 0 || cr.EgressDNS || !slices.Equal(cr.EnvDeny, []string{"GH_TOKEN"}) {
		t.Errorf("old control room = %+v, %v; want closed egress and its env_deny", cr, err)
	}
	if sealed, err := s.ControlRoomSecrets(ctx, "aaaaaaaaaaaa"); err != nil || sealed != nil {
		t.Errorf("old control room secrets = %q, %v; want none", sealed, err)
	}

	fsys, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	prov, err := goose.NewProvider(goose.DialectSQLite3, sqlDB, fsys, goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prov.DownTo(ctx, 11); err != nil {
		t.Fatalf("down to 11: %v", err)
	}
	var n int
	if err := sqlDB.QueryRow(`SELECT count(*) FROM pragma_table_info('control_rooms') WHERE name IN ('secrets_enc', 'egress', 'egress_dns', 'image_id', 's3_image_id', 'pod_enabled')`).Scan(&n); err != nil || n != 0 {
		t.Errorf("columns after down: n=%d err=%v", n, err)
	}
	if err := sqlDB.QueryRow(`SELECT count(*) FROM control_rooms`).Scan(&n); err != nil || n != 1 {
		t.Errorf("control rooms after down: n=%d err=%v", n, err)
	}
}
