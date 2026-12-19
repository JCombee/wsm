package projectconfig

import (
	"errors"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/sandbox"
)

const valid = `version: 1
project: shop
name: Shop
image:
  ref: docker.io/library/node:22
limits:
  cpus: "2"
  memory: 4Gi
  pids: 1024
app_port: 3000
max_sandboxes: 5
repo:
  url: git@github.com:org/shop.git
  base_branch: main
custody:
  committer_name: Owner
  committer_email: owner@example.invalid
  sensitive: default
services:
  - block: mariadb
    tags: ["11.4"]
    profile: dev
control_room:
  env_deny: [B_VAR, A_VAR]
  egress:
    dns: true
    allow: ["10.0.0.0/24:443"]
`

// load parses, canonicalises and validates.
func load(t *testing.T, text string) (*Document, error) {
	t.Helper()
	d, err := Parse([]byte(text))
	if err != nil {
		return nil, err
	}
	d.Canonicalize()
	return d, d.Validate()
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name string
		text string
		want string
	}{
		{"unknown field", "version: 1\nproject: shop\nbogus: 1\n", "bogus: unknown field"},
		{"unknown nested field", "version: 1\nproject: shop\nlimits:\n  cpu: 2\n", "limits.cpu: unknown field"},
		{"duplicate key", "version: 1\nproject: shop\nlimits:\n  memory: 1Gi\n  memory: 2Gi\n", "limits.memory: duplicate key"},
		{"alias", "version: 1\nproject: shop\nname: &n Shop\nimage:\n  ref: *n\n", "name: anchors are not allowed"},
		{"alias only", "version: 1\nproject: shop\nname: Shop\nimage: &i\n  ref: a\nlimits: *i\n", "image: anchors are not allowed"},
		{"two documents", "version: 1\nproject: shop\n---\nversion: 1\n", "document: holds more than one"},
		{"too large", "version: 1\n# " + strings.Repeat("x", MaxInput), "input: is"},
		{"explicit tag", "version: 1\nproject: !custom shop\n", "project: explicit tags are not allowed"},
		{"wrong type", "version: 1\nproject: shop\nlimits:\n  pids: many\n", "limits.pids:"},
		{"empty", "", "document: is empty"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.text))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse: %v; want it to contain %q", err, tc.want)
			}
			if !errors.Is(err, sandbox.ErrInvalid) {
				t.Errorf("error is not ErrInvalid: %v", err)
			}
		})
	}
}

func TestValidateErrors(t *testing.T) {
	base := func(mut string) string {
		return strings.Replace(valid, mut[:strings.Index(mut, "=>")], strings.TrimSpace(mut[strings.Index(mut, "=>")+2:]), 1)
	}
	tests := []struct {
		name string
		text string
		want string
	}{
		{"image ref and containerfile", strings.Replace(valid, "  ref: docker.io/library/node:22\n", "  ref: docker.io/library/node:22\n  containerfile: |\n    FROM x\n", 1), "image: give a ref or a containerfile, not both"},
		{"no image", strings.Replace(valid, "  ref: docker.io/library/node:22\n", "  {}\n", 1), "image: give a ref"},
		{"custody without repo", strings.Replace(strings.Replace(valid, "repo:\n  url: git@github.com:org/shop.git\n  base_branch: main\n", "", 1), "x", "x", 1), "custody: needs a repo"},
		{"invalid limit memory", base("memory: 4Gi=>memory: 8Mi"), "limits.memory: must be at least 64Mi"},
		{"invalid limit cpus", base(`cpus: "2"=>cpus: lots`), "limits.cpus:"},
		{"invalid limit pids", base("pids: 1024=>pids: 3"), "limits.pids: must be 64 to 65536"},
		{"wrong project", base("project: shop=>project: Shop!"), "project:"},
		{"wrong version", base("version: 1=>version: 2"), "version: must be 1"},
		{"bad repo url", base("url: git@github.com:org/shop.git=>url: https://x/y"), "repo.url:"},
		{"unknown block", base("block: mariadb=>block: nosuch"), "services[0]:"},
		{"bad egress", base(`"10.0.0.0/24:443"=>"127.0.0.1:80"`), "control_room.egress.allow:"},
		{"bad env", base("[B_VAR, A_VAR]=>[B_VAR, B_VAR]"), "control_room.env_deny:"},
		{"bad sensitive", base("sensitive: default=>sensitive: [/etc]"), "custody.sensitive:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, tc.text)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("load: %v; want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	d, err := load(t, valid)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := load(t, string(out))
	if err != nil {
		t.Fatalf("canonical form does not load: %v\n%s", err, out)
	}
	out2, _ := Marshal(d2)
	if string(out) != string(out2) {
		t.Errorf("canonical form is not stable:\n%s\n%s", out, out2)
	}
	r1, _ := Revision(d)
	r2, _ := Revision(d2)
	if r1 != r2 || len(r1) != 64 {
		t.Errorf("revisions %q, %q", r1, r2)
	}
	if changes := Diff(d, d2); len(changes) != 0 {
		t.Errorf("diff of equal documents: %v", changes)
	}
	// Env names come out sorted.
	if !strings.Contains(string(out), "- A_VAR\n") {
		t.Errorf("canonical form:\n%s", out)
	}
}

func TestDefaultsAndSections(t *testing.T) {
	d, err := load(t, "version: 1\nproject: shop\nimage:\n  ref: alpine\nlimits:\n  cpus: 1.5\n  memory: 2147483648\n")
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "shop" || d.Limits.CPUs != "1500m" || d.Limits.Memory != "2Gi" || d.Limits.Pids != 1024 ||
		d.MaxSandboxes == nil || *d.MaxSandboxes != 5 {
		t.Errorf("defaults: %+v", d)
	}
	if d.Services != nil || d.Custody != nil || d.ControlRoom != nil || d.Repo != nil {
		t.Errorf("left-out sections are set: %+v", d)
	}
	d2, err := load(t, "version: 1\nproject: shop\nimage:\n  ref: alpine\nservices: []\n")
	if err != nil || d2.Services == nil {
		t.Errorf("services: [] must stay an empty list, not absent: %v %+v", err, d2)
	}
}

func TestDiff(t *testing.T) {
	cur, _ := load(t, valid)
	want, _ := load(t, strings.NewReplacer("memory: 4Gi", "memory: 8Gi", "block: mariadb", "block: redis", "tags: [\"11.4\"]", "tags: [\"8.10\"]").Replace(valid))
	got := Paths(Diff(cur, want))
	if strings.Join(got, ",") != "limits.memory,services.mariadb,services.redis" {
		t.Errorf("diff: %v", got)
	}
	left, _ := load(t, "version: 1\nproject: shop\nimage:\n  ref: docker.io/library/node:22\nlimits:\n  memory: 4Gi\napp_port: 3000\n")
	left.Repo, left.Name = cur.Repo, cur.Name
	if got := Diff(cur, left); len(got) != 0 {
		t.Errorf("left-out sections changed: %v", got)
	}
}

func TestLimits(t *testing.T) {
	for _, tc := range []struct {
		in string
		n  int64
	}{{"2", 2000}, {"1.5", 1500}, {"1500m", 1500}, {"0.25", 250}} {
		if n, err := ParseCPUs(tc.in); err != nil || n != tc.n {
			t.Errorf("ParseCPUs(%q) = %d, %v", tc.in, n, err)
		}
	}
	for _, in := range []string{"", "x", "-1", "1.2345", "2 "} {
		if _, err := ParseCPUs(in); err == nil {
			t.Errorf("ParseCPUs(%q) succeeded", in)
		}
	}
	for _, tc := range []struct {
		in string
		n  int64
	}{{"4Gi", 4 << 30}, {"512Mi", 512 << 20}, {"1024Ki", 1 << 20}, {"100", 100}} {
		if n, err := ParseMemory(tc.in); err != nil || n != tc.n {
			t.Errorf("ParseMemory(%q) = %d, %v", tc.in, n, err)
		}
	}
	if FormatMemory(1<<20) != "1Mi" || FormatMemory(1536<<20) != "1536Mi" || FormatMemory(100) != "100" {
		t.Error("FormatMemory")
	}
}
