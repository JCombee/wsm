package custody

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/gitmgr"
	"github.com/JCombee/wsm/internal/secret"
)

// gitT runs git for a test with a clean environment.
func gitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := gitE(dir, nil, args...)
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(out)
}

func gitE(dir string, stdin io.Reader, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=/dev/null", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	cmd.Stdin = stdin
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=agent", "GIT_AUTHOR_EMAIL=agent@example.invalid", "GIT_COMMITTER_NAME=agent",
		"GIT_COMMITTER_EMAIL=agent@example.invalid", "GIT_ALLOW_PROTOCOL=file", "TMPDIR=" + dir}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// dirSource stands in for the execs in a sandbox: it runs git on a local
// repository per sandbox ID, or hands out canned bundle bytes.
type dirSource struct {
	repos map[string]string
	raw   map[string][]byte
	dirs  []string
	// excludes records the exclude list of each bundle.
	excludes [][]string
}

func (d *dirSource) git(sbID string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"-C", d.repos[sbID]}, args...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME=/nonexistent"}
	return cmd
}

func (d *dirSource) Tip(ctx context.Context, p db.Project, sb db.Sandbox, dir, branch string) (string, error) {
	d.dirs = append(d.dirs, dir)
	if _, ok := d.raw[sb.ID]; ok {
		return oidA, nil // a commit the mirror does not have
	}
	out, err := d.git(sb.ID, "rev-parse", "--verify", "--quiet", "refs/heads/"+branch).Output()
	return strings.TrimSpace(string(out)), err
}

func (d *dirSource) Has(ctx context.Context, p db.Project, sb db.Sandbox, dir, oid string) (bool, error) {
	return d.git(sb.ID, "cat-file", "-e", oid+"^{commit}").Run() == nil, nil
}

func (d *dirSource) Bundle(ctx context.Context, p db.Project, sb db.Sandbox, dir, branch string, exclude []string, w io.Writer) error {
	d.excludes = append(d.excludes, exclude)
	if b, ok := d.raw[sb.ID]; ok {
		_, err := w.Write(b)
		return err
	}
	args := []string{"bundle", "create", "-", "refs/heads/" + branch}
	for _, e := range exclude {
		args = append(args, "^"+e)
	}
	cmd := d.git(sb.ID, args...)
	cmd.Stdout = w
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, stderr.String())
	}
	return nil
}

type fixture struct {
	t        *testing.T
	dir      string
	remote   string
	svc      *Service
	src      *dirSource
	store    *db.Store
	audit    *audit.Log
	p        db.Project
	sbA, sbB db.Sandbox
	repoA    string
	repoB    string
	signing  string
}

const testCommitter = "Owner <owner@example.invalid>"

func newFixture(t *testing.T, limits Limits) *fixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	ctx := context.Background()
	dir := t.TempDir()
	f := &fixture{t: t, dir: dir, remote: filepath.Join(dir, "remote.git")}
	gitT(t, dir, "init", "-q", "--bare", f.remote)
	seed := filepath.Join(dir, "seed")
	gitT(t, dir, "init", "-q", seed)
	if err := os.WriteFile(filepath.Join(seed, "README.md"), []byte("# app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitT(t, seed, "add", "README.md")
	gitT(t, seed, "commit", "-q", "-m", "Initial commit")
	gitT(t, seed, "push", "-q", f.remote, "main")
	f.repoA, f.repoB = filepath.Join(dir, "sbA"), filepath.Join(dir, "sbB")
	for _, sb := range []string{f.repoA, f.repoB} {
		gitT(t, dir, "clone", "-q", f.remote, sb)
		gitT(t, sb, "switch", "-q", "-c", "work")
	}

	sqlDB, err := db.Open(ctx, filepath.Join(dir, "wsm.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	f.store = db.NewStore(sqlDB)
	f.audit = audit.New(sqlDB)
	box, err := secret.New(make([]byte, secret.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.NewID()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal([]byte("not a real key"), []byte(id))
	if err != nil {
		t.Fatal(err)
	}
	f.p = db.Project{ID: id, Slug: "app", Name: "app", ImageSource: db.ImageSourceRegistry, ImageRef: "localhost/x:latest",
		CPUMillis: 1000, MemBytes: 1 << 30, PidsLimit: 100, RepoURL: "file://" + f.remote, BaseBranch: "main",
		DeployKeyPub: "ssh-ed25519 AAAA", DeployKeySealed: sealed}
	if err := f.store.CreateProject(ctx, &f.p, func(uid int) string { return fmt.Sprintf("wsm-p-%d", uid) }); err != nil {
		t.Fatal(err)
	}
	for _, sb := range []*db.Sandbox{&f.sbA, &f.sbB} {
		slug := "alpha"
		if sb == &f.sbB {
			slug = "beta"
		}
		*sb = db.Sandbox{ProjectID: f.p.ID, Slug: slug, Branch: "agent/" + slug}
		if err := f.store.CreateSandbox(ctx, sb, func(id string) string { return "sbx-" + id }); err != nil {
			t.Fatal(err)
		}
	}
	f.src = &dirSource{repos: map[string]string{f.sbA.ID: f.repoA, f.sbB.ID: f.repoB}, raw: map[string][]byte{}}
	mirrors, err := gitmgr.NewMirrors(filepath.Join(dir, "git"), dir, "/usr/bin/git")
	if err != nil {
		t.Fatal(err)
	}
	mirrors.AllowLocalRemotes()
	f.svc = &Service{Store: f.store, Secrets: box, Mirrors: mirrors, Source: f.src, Audit: f.audit, Limits: limits, Logf: t.Logf}
	f.signing, err = f.svc.Configure(ctx, f.p, Setup{CommitterName: "Owner", CommitterEmail: "owner@example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) mirror() string { return filepath.Join(f.dir, "git", f.p.ID+".git") }

func (f *fixture) commit(repo, file, content, msg string) string {
	f.t.Helper()
	full := filepath.Join(repo, file)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
	gitT(f.t, repo, "add", file)
	gitT(f.t, repo, "commit", "-q", "-m", msg)
	return gitT(f.t, repo, "rev-parse", "HEAD")
}

func (f *fixture) remoteRef(ref string) string {
	out, err := gitE(f.dir, nil, "--git-dir="+f.remote, "rev-parse", "--verify", "--quiet", ref)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func (f *fixture) push(sb db.Sandbox) db.PushRequest {
	f.t.Helper()
	req, err := f.svc.PushRequest(context.Background(), f.p, sb, "work", "")
	if err != nil {
		f.t.Fatalf("push request: %v", err)
	}
	return req
}

// verify checks a remote commit's signature with git's own verifier.
func (f *fixture) verify(oid string) string {
	f.t.Helper()
	allowed := filepath.Join(f.dir, "allowed_signers")
	if err := os.WriteFile(allowed, []byte(`owner@example.invalid namespaces="git" `+f.signing+"\n"), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return gitT(f.t, f.dir, "--git-dir="+f.remote, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowed,
		"log", "-1", "--format=%G?|%an <%ae>|%cn <%ce>|%T|%cd|%ad", oid)
}

func TestPushReSignsAndPushes(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	mainBefore := f.remoteRef("refs/heads/main")
	agentTip := f.commit(f.repoA, "src/app.txt", "hello\n", "Add app")
	agentTree := gitT(t, f.repoA, "rev-parse", "HEAD^{tree}")
	agentDates := gitT(t, f.repoA, "log", "-1", "--format=%cd|%ad")
	req := f.push(f.sbA)
	if req.State != db.PushPushed || req.Commits != 1 || req.AgentTip != agentTip || req.RemoteBranch != "agent/alpha" {
		t.Fatalf("request %+v", req)
	}
	got := f.remoteRef("refs/heads/agent/alpha")
	if got != req.SignedTip || got == agentTip {
		t.Fatalf("remote agent/alpha %s, signed %s, agent %s", got, req.SignedTip, agentTip)
	}
	want := "G|agent <agent@example.invalid>|" + testCommitter + "|" + agentTree + "|" + agentDates
	if v := f.verify(got); v != want {
		t.Fatalf("verify: %q, want %q", v, want)
	}
	allowed := filepath.Join(f.dir, "allowed_signers")
	gitT(t, f.dir, "--git-dir="+f.remote, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowed, "verify-commit", got)
	if p := gitT(t, f.dir, "--git-dir="+f.remote, "rev-parse", got+"^"); p != mainBefore {
		t.Fatalf("parent %s, want main %s", p, mainBefore)
	}
	if f.remoteRef("refs/heads/main") != mainBefore {
		t.Fatal("main moved")
	}
	// A thin bundle: the base branch's tip stayed out.
	if len(f.src.excludes) != 1 || len(f.src.excludes[0]) != 1 || f.src.excludes[0][0] != mainBefore {
		t.Fatalf("excludes %v", f.src.excludes)
	}
	if len(f.src.dirs) != 1 || f.src.dirs[0] != "/workspace" {
		t.Fatalf("dirs %v", f.src.dirs)
	}
	// No refs of the finished request stay in the mirror.
	if out, _ := gitE(f.dir, nil, "--git-dir="+f.mirror(), "for-each-ref", "refs/wsm/"); strings.TrimSpace(out) != "" {
		t.Fatalf("custody refs left: %s", out)
	}
	stored, err := f.store.PushRequestByID(context.Background(), req.ID)
	if err != nil || stored.State != db.PushPushed || stored.SignedTip != got {
		t.Fatalf("stored %+v %v", stored, err)
	}
	recs, err := f.audit.List(context.Background(), 0, 10, f.sbA.ID)
	if err != nil || len(recs) != 1 || recs[0].Tool != "push" || !strings.Contains(recs[0].ArgsJSON, `"state":"pushed"`) {
		t.Fatalf("audit %+v %v", recs, err)
	}
}

func TestPushFastForwardAndUpToDate(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	ctx := context.Background()
	f.commit(f.repoA, "a.txt", "1\n", "one")
	r1 := f.push(f.sbA)
	if r1.State != db.PushPushed {
		t.Fatalf("first: %+v", r1)
	}
	r2 := f.push(f.sbA)
	if r2.State != db.PushUpToDate || r2.SignedTip != r1.SignedTip || f.remoteRef("refs/heads/agent/alpha") != r1.SignedTip {
		t.Fatalf("second: %+v", r2)
	}
	f.commit(f.repoA, "b.txt", "2\n", "two")
	r3 := f.push(f.sbA)
	if r3.State != db.PushPushed || r3.Commits != 1 {
		t.Fatalf("third: %+v", r3)
	}
	// The last pushed work stayed out of the third bundle too.
	if last := f.src.excludes[len(f.src.excludes)-1]; len(last) != 2 || last[1] != r1.AgentTip {
		t.Fatalf("excludes %v", last)
	}
	if p := gitT(t, f.dir, "--git-dir="+f.remote, "rev-parse", r3.SignedTip+"^"); p != r1.SignedTip {
		t.Fatalf("parent %s, want %s", p, r1.SignedTip)
	}
	if s, err := f.svc.Status(ctx, f.sbA, ""); err != nil || s.ID != r3.ID {
		t.Fatalf("status latest: %v %v", s, err)
	}
	if _, err := f.svc.Status(ctx, f.sbB, r1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("status cross: %v", err)
	}
	if _, err := f.svc.Status(ctx, f.sbB, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("status of a sandbox without requests: %v", err)
	}
	if _, err := f.svc.Status(ctx, f.sbA, "pr-000000000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("status random: %v", err)
	}
}

func TestRewriteForcesOnlyAgentBranch(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	mainBefore := f.remoteRef("refs/heads/main")
	f.commit(f.repoA, "a.txt", "1\n", "one")
	r1 := f.push(f.sbA)
	gitT(t, f.repoA, "commit", "-q", "--amend", "-m", "one, amended")
	r2 := f.push(f.sbA)
	if r1.State != db.PushPushed || r2.State != db.PushPushed || r2.SignedTip == r1.SignedTip {
		t.Fatalf("r1 %+v r2 %+v", r1, r2)
	}
	if f.remoteRef("refs/heads/agent/alpha") != r2.SignedTip || f.remoteRef("refs/heads/main") != mainBefore {
		t.Fatal("remote refs wrong after a rewrite")
	}
}

func TestSensitiveNeedsReview(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	ctx := context.Background()
	f.commit(f.repoA, ".github/workflows/ci.yml", "on: push\n", "Add CI")
	r1 := f.push(f.sbA)
	if r1.State != db.PushReview || strings.Join(r1.Sensitive, ",") != ".github/workflows/ci.yml" {
		t.Fatalf("r1 %+v", r1)
	}
	if f.remoteRef("refs/heads/agent/alpha") != "" {
		t.Fatal("a sensitive change was pushed without review")
	}
	diff, _, err := f.svc.Diff(ctx, f.p, r1.ID, 1<<20)
	if err != nil || !strings.Contains(string(diff), "+on: push") || !strings.Contains(string(diff), ".github/workflows/ci.yml") {
		t.Fatalf("diff %q %v", diff, err)
	}
	if _, err := f.svc.RequestChanges(ctx, f.p, r1.ID, "Please drop the workflow\x1b[31m", "admin:test"); err != nil {
		t.Fatal(err)
	}
	s, _ := f.svc.Status(ctx, f.sbA, r1.ID)
	if s.State != db.PushChangesRequested || s.Comment != "Please drop the workflow?[31m" {
		t.Fatalf("status %+v", s)
	}
	if _, err := f.svc.Approve(ctx, f.p, r1.ID, "admin:test"); !errors.Is(err, ErrNotInReview) {
		t.Fatalf("approved a request that is not in review: %v", err)
	}
	f.commit(f.repoA, "src/x.txt", "x\n", "More")
	r2 := f.push(f.sbA)
	if r2.State != db.PushReview {
		t.Fatalf("r2 %+v", r2)
	}
	f.commit(f.repoA, "src/y.txt", "y\n", "Even more")
	r3 := f.push(f.sbA)
	if old, _ := f.svc.Status(ctx, f.sbA, r2.ID); old.State != db.PushSuperseded {
		t.Fatalf("r2 not superseded: %+v", old)
	}
	if _, err := f.svc.Approve(ctx, f.p, r2.ID, "admin:test"); err == nil {
		t.Fatal("approved a superseded request")
	}
	// Only r3's signed ref waits in the mirror.
	out, _ := gitE(f.dir, nil, "--git-dir="+f.mirror(), "for-each-ref", "--format=%(refname)", "refs/wsm/")
	if strings.TrimSpace(out) != "refs/wsm/signed/"+r3.ID {
		t.Fatalf("custody refs: %q", out)
	}
	// Another project cannot approve it.
	other := f.p
	other.ID = "otherproject"
	if _, err := f.svc.Approve(ctx, other, r3.ID, "admin:test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approve from another project: %v", err)
	}
	done, err := f.svc.Approve(ctx, f.p, r3.ID, "admin:test")
	if err != nil || done.State != db.PushPushed {
		t.Fatalf("approve: %v %+v", err, done)
	}
	if got := f.remoteRef("refs/heads/agent/alpha"); got != r3.SignedTip || !strings.HasPrefix(f.verify(got), "G|") {
		t.Fatal("approved push missing or unsigned")
	}
	if gitT(t, f.dir, "--git-dir="+f.remote, "cat-file", "-t", r3.SignedTip+":.github/workflows/ci.yml") != "blob" {
		t.Fatal("workflow file missing on the remote")
	}
	if _, err := f.svc.Approve(ctx, f.p, r3.ID, "admin:test"); !errors.Is(err, ErrNotInReview) {
		t.Fatalf("second approval: %v", err)
	}
}

func TestSubmoduleNeedsReview(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	gitT(t, f.repoA, "update-index", "--add", "--cacheinfo", "160000,"+oidA+",vendor/lib")
	gitT(t, f.repoA, "commit", "-q", "-m", "Add a gitlink")
	r := f.push(f.sbA)
	if r.State != db.PushReview || strings.Join(r.Sensitive, ",") != "vendor/lib" {
		t.Fatalf("%+v", r)
	}
}

func TestCustomSensitivePaths(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	ctx := context.Background()
	if _, err := f.svc.Configure(ctx, f.p, Setup{CommitterName: "Owner", CommitterEmail: "owner@example.invalid",
		Sensitive: []string{"secrets/**"}}); err != nil {
		t.Fatal(err)
	}
	c, _ := f.store.ProjectCustody(ctx, f.p.ID)
	if c.SigningKeyPub != f.signing {
		t.Fatal("configure replaced the signing key")
	}
	f.commit(f.repoA, "Makefile", "all:\n", "make")
	if r := f.push(f.sbA); r.State != db.PushPushed {
		t.Fatalf("Makefile with a custom list: %+v", r)
	}
	f.commit(f.repoA, "secrets/x", "x\n", "secret")
	if r := f.push(f.sbA); r.State != db.PushReview {
		t.Fatalf("secrets/x: %+v", r)
	}
	// Changing only the committer keeps the custom list.
	if _, err := f.svc.Configure(ctx, f.p, Setup{CommitterName: "Owner", CommitterEmail: "other@example.invalid"}); err != nil {
		t.Fatal(err)
	}
	if c, _ := f.store.ProjectCustody(ctx, f.p.ID); strings.Join(c.Sensitive, ",") != "secrets/**" {
		t.Fatalf("committer change dropped the list: %v", c.Sensitive)
	}
	if _, err := f.svc.Configure(ctx, f.p, Setup{CommitterName: "Owner", CommitterEmail: "owner@example.invalid", DefaultSensitive: true}); err != nil {
		t.Fatal(err)
	}
	if c, _ := f.store.ProjectCustody(ctx, f.p.ID); c.Sensitive != nil {
		t.Fatalf("default list not restored: %v", c.Sensitive)
	}
	for _, bad := range []Setup{
		{CommitterName: "a", CommitterEmail: "x@y", Sensitive: []string{}},
		{CommitterName: "a", CommitterEmail: "x@y", Sensitive: []string{"x"}, DefaultSensitive: true},
		{CommitterName: "a<b", CommitterEmail: "x@y"},
		{CommitterName: "a", CommitterEmail: "x y"},
		{CommitterName: "a", CommitterEmail: "x@y", Sensitive: []string{"../x"}},
	} {
		if _, err := f.svc.Configure(ctx, f.p, bad); !errors.Is(err, db.ErrInvalid) {
			t.Errorf("Configure(%+v) = %v", bad, err)
		}
	}
}

func TestNotConfigured(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	ctx := context.Background()
	if _, err := f.store.DB.Exec(`UPDATE projects SET committer_name = NULL, committer_email = NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.PushRequest(ctx, f.p, f.sbA, "work", ""); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("push without custody: %v", err)
	}
	noRepo := f.p
	noRepo.RepoURL = ""
	if _, err := f.svc.PushRequest(ctx, noRepo, f.sbA, "work", ""); !errors.Is(err, ErrNoRepo) {
		t.Fatalf("push without repo: %v", err)
	}
}

func TestHostileBundlesAreRefused(t *testing.T) {
	f := newFixture(t, Limits{MaxBundle: 64 << 10, MaxCommits: 3, ExecTimeout: time.Minute, RequestTimeout: time.Minute, MaxCodeBundle: 1 << 20})
	expectRefused := func(name, want string) {
		t.Helper()
		r := f.push(f.sbA)
		if r.State != db.PushRefused || !strings.Contains(r.Detail, want) {
			t.Fatalf("%s: %+v, want detail with %q", name, r, want)
		}
		if f.remoteRef("refs/heads/agent/alpha") != "" {
			t.Fatalf("%s: something was pushed", name)
		}
		if out, _ := gitE(f.dir, nil, "--git-dir="+f.mirror(), "for-each-ref", "refs/wsm/"); strings.TrimSpace(out) != "" {
			t.Fatalf("%s: custody refs left: %s", name, out)
		}
	}

	// A tree with a ".git" entry, which git's fsck forbids.
	evilBlob, _ := gitE(f.repoA, strings.NewReader("evil\n"), "hash-object", "-w", "--stdin")
	raw, _ := hex.DecodeString(strings.TrimSpace(evilBlob))
	treeData := append([]byte("100644 .git\x00"), raw...)
	tree, err := gitE(f.repoA, bytes.NewReader(treeData), "hash-object", "-t", "tree", "-w", "--stdin", "--literally")
	if err != nil {
		t.Fatal(tree)
	}
	parent := gitT(t, f.repoA, "rev-parse", "HEAD")
	c, err := gitE(f.repoA, strings.NewReader("evil\n"), "commit-tree", strings.TrimSpace(tree), "-p", parent)
	if err != nil {
		t.Fatal(c)
	}
	gitT(t, f.repoA, "update-ref", "refs/heads/work", strings.TrimSpace(c))
	expectRefused("dotgit tree", "object checks")
	if _, err := gitE(f.dir, nil, "--git-dir="+f.mirror(), "cat-file", "-e", strings.TrimSpace(c)); err == nil {
		t.Fatal("the refused commit reached the mirror")
	}

	// A commit with an unknown header passes fsck but not the parser.
	gitT(t, f.repoA, "reset", "-q", "--hard", parent)
	treeOK := gitT(t, f.repoA, "rev-parse", "HEAD^{tree}")
	obj := "tree " + treeOK + "\nparent " + parent + "\nauthor " + author + "\ncommitter " + author + "\nx-evil yes\n\nevil header\n"
	odd, err := gitE(f.repoA, strings.NewReader(obj), "hash-object", "-t", "commit", "-w", "--stdin", "--literally")
	if err != nil {
		t.Fatal(odd)
	}
	gitT(t, f.repoA, "update-ref", "refs/heads/work", strings.TrimSpace(odd))
	expectRefused("unknown header", "unknown or misplaced")

	// Too many commits.
	gitT(t, f.repoA, "reset", "-q", "--hard", parent)
	for i := 0; i < 4; i++ {
		f.commit(f.repoA, fmt.Sprintf("n%d.txt", i), "n\n", fmt.Sprintf("n%d", i))
	}
	expectRefused("too many commits", "more than 3 new commits")

	// A bundle over the limit.
	gitT(t, f.repoA, "reset", "-q", "--hard", parent)
	big := make([]byte, 200<<10)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	f.commit(f.repoA, "big.bin", string(big), "big")
	expectRefused("too large", "exceeds")

	// Canned bundles: garbage, another branch, a missing prerequisite.
	gitT(t, f.repoA, "reset", "-q", "--hard", parent)
	f.src.raw[f.sbA.ID] = []byte("not a bundle at all\n")
	expectRefused("garbage", "not a v2")
	var other bytes.Buffer
	gitT(t, f.repoB, "switch", "-q", "-c", "other")
	f.commit(f.repoB, "o.txt", "o\n", "other")
	cmd := exec.Command("git", "-C", f.repoB, "bundle", "create", "-", "refs/heads/other")
	cmd.Stdout = &other
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	f.src.raw[f.sbA.ID] = other.Bytes()
	expectRefused("other branch", "not refs/heads/work")
	f.src.raw[f.sbA.ID] = []byte("# v2 git bundle\n-" + oidB + " x\n" + oidA + " refs/heads/work\n\nPACK\x00\x00\x00\x02\x00\x00\x00\x00")
	expectRefused("prerequisite", "does not have")
	delete(f.src.raw, f.sbA.ID)

	// Bad arguments never reach the sandbox.
	before := len(f.src.dirs)
	for _, a := range [][2]string{{"../x", ""}, {"-x", ""}, {"work", "/etc"}, {"work", "../.."}, {"work", "a/../../b"}} {
		if _, err := f.svc.PushRequest(context.Background(), f.p, f.sbA, a[0], a[1]); err == nil {
			t.Fatalf("args %v accepted", a)
		}
	}
	if len(f.src.dirs) != before {
		t.Fatal("bad arguments reached the sandbox")
	}
	f.commit(f.repoA, "ok.txt", "ok\n", "ok")
	if r := f.push(f.sbA); r.State != db.PushPushed {
		t.Fatalf("clean request after refusals: %+v", r)
	}
}

func TestSandboxesStayApart(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	f.commit(f.repoA, "a.txt", "a\n", "a")
	f.commit(f.repoB, "b.txt", "b\n", "b")
	ra, rb := f.push(f.sbA), f.push(f.sbB)
	if ra.State != db.PushPushed || rb.State != db.PushPushed {
		t.Fatalf("ra %+v rb %+v", ra, rb)
	}
	if f.remoteRef("refs/heads/agent/alpha") != ra.SignedTip || f.remoteRef("refs/heads/agent/beta") != rb.SignedTip {
		t.Fatal("branches crossed")
	}
}

func TestBusySandbox(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	ctx := context.Background()
	running := db.PushRequest{ID: "pr-aaaaaaaaaaaa", ProjectID: f.p.ID, SandboxID: f.sbA.ID, SandboxSlug: "alpha",
		Branch: "work", RemoteBranch: "agent/alpha", Detail: "running"}
	if err := f.store.StartPushRequest(ctx, &running); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.PushRequest(ctx, f.p, f.sbA, "work", ""); !errors.Is(err, ErrBusy) {
		t.Fatalf("second running request: %v", err)
	}
	if n, err := f.store.FailRunningPushRequests(ctx); err != nil || n != 1 {
		t.Fatalf("fail running: %d %v", n, err)
	}
	f.commit(f.repoA, "a.txt", "a\n", "a")
	if r := f.push(f.sbA); r.State != db.PushPushed {
		t.Fatalf("after restart: %+v", r)
	}
}

func TestCodeBundle(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	ctx := context.Background()
	var buf bytes.Buffer
	if _, err := f.svc.CodeBundle(ctx, f.p, "main", &buf); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(f.dir, "base.bundle")
	if err := os.WriteFile(file, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	heads := gitT(t, f.dir, "bundle", "list-heads", file)
	if heads != f.remoteRef("refs/heads/main")+" refs/heads/main" {
		t.Fatalf("heads %q", heads)
	}
	if _, err := f.svc.CodeBundle(ctx, f.p, "nope", io.Discard); !errors.Is(err, ErrNoBranch) {
		t.Fatalf("missing branch: %v", err)
	}
	if _, err := f.svc.CodeBundle(ctx, f.p, "../x", io.Discard); err == nil {
		t.Fatal("bad branch accepted")
	}
	tmp, _ := filepath.Glob(filepath.Join(f.dir, "git", "code-*"))
	if len(tmp) != 0 {
		t.Fatalf("temporary directories left: %v", tmp)
	}
}
