package custody

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// dirSource stands in for the exec into a sandbox: it bundles a local
// repository per sandbox ID, or returns canned bytes.
type dirSource struct {
	repos map[string]string
	raw   map[string][]byte
	dirs  []string
}

func (d *dirSource) Bundle(ctx context.Context, id Identity, dir, branch string, w io.Writer) error {
	d.dirs = append(d.dirs, dir)
	if b, ok := d.raw[id.SandboxID]; ok {
		_, err := w.Write(b)
		return err
	}
	cmd := exec.CommandContext(ctx, "git", "-C", d.repos[id.SandboxID], "bundle", "create", "-", "refs/heads/"+branch)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME=/nonexistent"}
	cmd.Stdout = w
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, stderr.String())
	}
	return nil
}

type fixture struct {
	t      *testing.T
	dir    string
	remote string
	svc    *Service
	src    *dirSource
	audit  *Audit
	idA    Identity
	idB    Identity
	sbA    string
	sbB    string
	owner  Owner
}

func newFixture(t *testing.T, limits Limits) *fixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	f := &fixture{t: t, dir: dir, remote: filepath.Join(dir, "remote.git"), owner: Owner{Name: "S5 Owner", Email: "owner@s09.invalid"}}
	gitT(t, dir, "init", "-q", "--bare", f.remote)
	seed := filepath.Join(dir, "seed")
	gitT(t, dir, "init", "-q", seed)
	os.WriteFile(filepath.Join(seed, "README.md"), []byte("# s09\n"), 0o644)
	gitT(t, seed, "add", "README.md")
	gitT(t, seed, "commit", "-q", "-m", "Initial commit")
	gitT(t, seed, "push", "-q", f.remote, "main")
	// Two sandboxes, each a clone of main on its own work branch.
	f.sbA, f.sbB = filepath.Join(dir, "sbA"), filepath.Join(dir, "sbB")
	for _, sb := range []string{f.sbA, f.sbB} {
		gitT(t, dir, "clone", "-q", f.remote, sb)
		gitT(t, sb, "switch", "-q", "-c", "work")
	}
	f.idA = Identity{SandboxID: "sbxa", Slug: "alpha", Pod: "wsm-s07-alpha", Status: "running", Project: "s07", LinuxUser: "wsm-s07"}
	f.idB = Identity{SandboxID: "sbxb", Slug: "beta", Pod: "wsm-s07-beta", Status: "running", Project: "s07", LinuxUser: "wsm-s07"}
	f.src = &dirSource{repos: map[string]string{"sbxa": f.sbA, "sbxb": f.sbB}, raw: map[string][]byte{}}
	var err error
	f.audit, err = OpenAudit(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.audit.Close() })
	state := filepath.Join(dir, "state")
	os.Mkdir(state, 0o700)
	g := &Git{Bin: "/usr/bin/git", Home: dir, Protocols: "file", Timeout: time.Minute}
	f.svc, err = NewService(state, map[string]ProjectConfig{"s07": {RemoteURL: "file://" + f.remote, OwnerName: f.owner.Name, OwnerEmail: f.owner.Email}},
		g, f.src, f.audit, limits, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) commit(sb, file, content, msg string) string {
	f.t.Helper()
	full := filepath.Join(sb, file)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
	gitT(f.t, sb, "add", file)
	gitT(f.t, sb, "commit", "-q", "-m", msg)
	return gitT(f.t, sb, "rev-parse", "HEAD")
}

func (f *fixture) remoteRef(ref string) string {
	out, err := gitE(f.dir, nil, "--git-dir="+f.remote, "rev-parse", "--verify", "--quiet", ref)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func (f *fixture) push(id Identity) *Request {
	f.t.Helper()
	req, err := f.svc.PushRequest(context.Background(), id, "work", "")
	if err != nil {
		f.t.Fatalf("push request: %v", err)
	}
	return req
}

// verify checks a remote commit's signature with git's own verifier.
func (f *fixture) verify(oid string) string {
	f.t.Helper()
	allowed := filepath.Join(f.dir, "allowed_signers")
	os.WriteFile(allowed, []byte(f.svc.Project("s07").AllowedSigners()+"\n"), 0o600)
	return gitT(f.t, f.dir, "--git-dir="+f.remote, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowed,
		"log", "-1", "--format=%G?|%an <%ae>|%cn <%ce>|%T|%cd|%ad", oid)
}

func TestPushAutoSignsAndPushes(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	mainBefore := f.remoteRef("refs/heads/main")
	agentTip := f.commit(f.sbA, "src/app.txt", "hello\n", "Add app")
	agentTree := gitT(t, f.sbA, "rev-parse", "HEAD^{tree}")
	agentDates := gitT(t, f.sbA, "log", "-1", "--format=%cd|%ad")
	req := f.push(f.idA)
	if req.State != StatePushed || req.Commits != 1 || req.AgentTip != agentTip || req.Remote != "agent/alpha" {
		t.Fatalf("request %+v", req)
	}
	got := f.remoteRef("refs/heads/agent/alpha")
	if got != req.SignedTip || got == agentTip {
		t.Fatalf("remote agent/alpha %s, signed %s, agent %s", got, req.SignedTip, agentTip)
	}
	want := "G|agent <agent@example.invalid>|S5 Owner <owner@s09.invalid>|" + agentTree + "|" + agentDates
	if v := f.verify(got); v != want {
		t.Fatalf("verify: %q, want %q", v, want)
	}
	// A real verify-commit as well, and the parent is upstream main.
	allowed := filepath.Join(f.dir, "allowed_signers")
	gitT(t, f.dir, "--git-dir="+f.remote, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowed, "verify-commit", got)
	if p := gitT(t, f.dir, "--git-dir="+f.remote, "rev-parse", got+"^"); p != mainBefore {
		t.Fatalf("parent %s, want main %s", p, mainBefore)
	}
	if f.remoteRef("refs/heads/main") != mainBefore {
		t.Fatal("main moved")
	}
	if len(f.src.dirs) != 1 || f.src.dirs[0] != "/workspace" {
		t.Fatalf("bundle dirs %v", f.src.dirs)
	}
	mirror := f.svc.Project("s07").mirror
	if gitT(t, f.dir, "--git-dir="+mirror, "rev-parse", "refs/wsm/quarantine/"+req.ID) != agentTip {
		t.Fatal("no quarantine ref")
	}
	// The request file is private.
	st, err := os.Stat(filepath.Join(f.svc.Project("s07").dir, "requests", req.ID+".json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("request file: %v %v", err, st)
	}
}

func TestPushFastForwardAndUpToDate(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	f.commit(f.sbA, "a.txt", "1\n", "one")
	r1 := f.push(f.idA)
	if r1.State != StatePushed {
		t.Fatalf("first: %+v", r1)
	}
	r2 := f.push(f.idA)
	if r2.State != StateUpToDate || r2.SignedTip != r1.SignedTip || f.remoteRef("refs/heads/agent/alpha") != r1.SignedTip {
		t.Fatalf("second: %+v", r2)
	}
	f.commit(f.sbA, "b.txt", "2\n", "two")
	r3 := f.push(f.idA)
	if r3.State != StatePushed || r3.Commits != 1 {
		t.Fatalf("third: %+v", r3)
	}
	// Deterministic re-signing: the first signed commit is the parent.
	if p := gitT(t, f.dir, "--git-dir="+f.remote, "rev-parse", r3.SignedTip+"^"); p != r1.SignedTip {
		t.Fatalf("parent %s, want %s", p, r1.SignedTip)
	}
	// Status: latest by default, by ID, and not for another sandbox.
	if s, err := f.svc.Status(f.idA, ""); err != nil || s.ID != r3.ID {
		t.Fatalf("status latest: %v %v", s, err)
	}
	if _, err := f.svc.Status(f.idB, r1.ID); err != ErrNotFound {
		t.Fatalf("status cross: %v", err)
	}
	if _, err := f.svc.Status(f.idB, "pr-000000000000"); err != ErrNotFound {
		t.Fatalf("status random: %v", err)
	}
}

func TestRewriteForcesOnlyAgentBranch(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	mainBefore := f.remoteRef("refs/heads/main")
	f.commit(f.sbA, "a.txt", "1\n", "one")
	r1 := f.push(f.idA)
	gitT(t, f.sbA, "commit", "-q", "--amend", "-m", "one, amended")
	r2 := f.push(f.idA)
	if r1.State != StatePushed || r2.State != StatePushed || r2.SignedTip == r1.SignedTip {
		t.Fatalf("r1 %+v r2 %+v", r1, r2)
	}
	if f.remoteRef("refs/heads/agent/alpha") != r2.SignedTip || f.remoteRef("refs/heads/main") != mainBefore {
		t.Fatal("remote refs wrong after a rewrite")
	}
	// An agent branch whose history was rewritten upstream meanwhile: the
	// lease stops the push.
	gitT(t, f.sbB, "push", "-q", f.remote, "HEAD:refs/heads/agent/alpha", "--force")
	f.commit(f.sbA, "b.txt", "2\n", "two")
	// The mirror fetches first, so the lease holds the new value: a
	// request still succeeds and replaces the branch.
	r3 := f.push(f.idA)
	if r3.State != StatePushed {
		t.Fatalf("r3 %+v", r3)
	}
}

func TestSensitiveNeedsReview(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	f.commit(f.sbA, ".github/workflows/ci.yml", "on: push\n", "Add CI")
	r1 := f.push(f.idA)
	if r1.State != StateReview || strings.Join(r1.Sensitive, ",") != ".github/workflows/ci.yml" {
		t.Fatalf("r1 %+v", r1)
	}
	if f.remoteRef("refs/heads/agent/alpha") != "" {
		t.Fatal("a sensitive change was pushed without review")
	}
	if _, err := f.svc.RequestChanges(r1.ID, "Please drop the workflow\x1b[31m", "admin:test"); err != nil {
		t.Fatal(err)
	}
	s, _ := f.svc.Status(f.idA, r1.ID)
	if s.State != StateChangesRequested || s.Comment != "Please drop the workflow?[31m" {
		t.Fatalf("status %+v", s)
	}
	if _, err := f.svc.Approve(context.Background(), r1.ID, "admin:test"); err == nil {
		t.Fatal("approved a request that is not in review")
	}
	f.commit(f.sbA, "src/x.txt", "x\n", "More")
	r2 := f.push(f.idA)
	if r2.State != StateReview {
		t.Fatalf("r2 %+v", r2)
	}
	f.commit(f.sbA, "src/y.txt", "y\n", "Even more")
	r3 := f.push(f.idA)
	if old, _ := f.svc.Status(f.idA, r2.ID); old.State != StateSuperseded {
		t.Fatalf("r2 not superseded: %+v", old)
	}
	if _, err := f.svc.Approve(context.Background(), r2.ID, "admin:test"); err == nil {
		t.Fatal("approved a superseded request")
	}
	done, err := f.svc.Approve(context.Background(), r3.ID, "admin:test")
	if err != nil || done.State != StatePushed {
		t.Fatalf("approve: %v %+v", err, done)
	}
	if got := f.remoteRef("refs/heads/agent/alpha"); got != r3.SignedTip || !strings.HasPrefix(f.verify(got), "G|") {
		t.Fatal("approved push missing or unsigned")
	}
	if gitT(t, f.dir, "--git-dir="+f.remote, "cat-file", "-t", r3.SignedTip+":.github/workflows/ci.yml") != "blob" {
		t.Fatal("workflow file missing on the remote")
	}
}

func TestSubmoduleNeedsReview(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	// A gitlink without .gitmodules, written with update-index.
	gitT(t, f.sbA, "update-index", "--add", "--cacheinfo", "160000,"+oidA+",vendor/lib")
	gitT(t, f.sbA, "commit", "-q", "-m", "Add a gitlink")
	r := f.push(f.idA)
	if r.State != StateReview || strings.Join(r.Sensitive, ",") != "vendor/lib" {
		t.Fatalf("%+v", r)
	}
}

func TestHostileBundlesAreRefused(t *testing.T) {
	f := newFixture(t, Limits{MaxBundle: 64 << 10, MaxCommits: 3, ExecTimeout: time.Minute, RequestTimeout: time.Minute})
	mirror := func() string { return f.svc.Project("s07").mirror }
	quarantined := func(id string) bool {
		_, err := gitE(f.dir, nil, "--git-dir="+mirror(), "rev-parse", "--verify", "--quiet", "refs/wsm/quarantine/"+id)
		return err == nil
	}
	expectRefused := func(name, want string) {
		t.Helper()
		r := f.push(f.idA)
		if r.State != StateRefused || !strings.Contains(r.Detail, want) {
			t.Fatalf("%s: %+v, want detail with %q", name, r, want)
		}
		if f.remoteRef("refs/heads/agent/alpha") != "" {
			t.Fatalf("%s: something was pushed", name)
		}
		if strings.Contains(want, "object checks") && quarantined(r.ID) {
			t.Fatalf("%s: quarantine ref despite failed checks", name)
		}
	}

	// A tree with a ".git" entry, which git's fsck forbids.
	blob := gitT(t, f.sbA, "hash-object", "-w", "--stdin")
	_ = blob
	evilBlob, _ := gitE(f.sbA, strings.NewReader("evil\n"), "hash-object", "-w", "--stdin")
	raw, _ := hex.DecodeString(strings.TrimSpace(evilBlob))
	treeData := append([]byte("100644 .git\x00"), raw...)
	tree, err := gitE(f.sbA, bytes.NewReader(treeData), "hash-object", "-t", "tree", "-w", "--stdin", "--literally")
	if err != nil {
		t.Fatal(tree)
	}
	parent := gitT(t, f.sbA, "rev-parse", "HEAD")
	c, err := gitE(f.sbA, strings.NewReader("evil\n"), "commit-tree", strings.TrimSpace(tree), "-p", parent)
	if err != nil {
		t.Fatal(c)
	}
	gitT(t, f.sbA, "update-ref", "refs/heads/work", strings.TrimSpace(c))
	expectRefused("dotgit tree", "object checks")

	// A commit with an unknown header passes fsck but not the parser.
	gitT(t, f.sbA, "reset", "-q", "--hard", parent)
	treeOK := gitT(t, f.sbA, "rev-parse", "HEAD^{tree}")
	obj := "tree " + treeOK + "\nparent " + parent + "\nauthor " + author + "\ncommitter " + author + "\nx-evil yes\n\nevil header\n"
	odd, err := gitE(f.sbA, strings.NewReader(obj), "hash-object", "-t", "commit", "-w", "--stdin", "--literally")
	if err != nil {
		t.Fatal(odd)
	}
	gitT(t, f.sbA, "update-ref", "refs/heads/work", strings.TrimSpace(odd))
	expectRefused("unknown header", "unknown or misplaced")

	// Too many commits.
	gitT(t, f.sbA, "reset", "-q", "--hard", parent)
	for i := 0; i < 4; i++ {
		f.commit(f.sbA, fmt.Sprintf("n%d.txt", i), "n\n", fmt.Sprintf("n%d", i))
	}
	expectRefused("too many commits", "more than 3 new commits")

	// A bundle over the limit.
	gitT(t, f.sbA, "reset", "-q", "--hard", parent)
	big := make([]byte, 200<<10)
	rand.Read(big)
	f.commit(f.sbA, "big.bin", string(big), "big")
	expectRefused("too large", "exceeds")

	// Canned bundles: garbage, another branch, a missing prerequisite.
	gitT(t, f.sbA, "reset", "-q", "--hard", parent)
	f.src.raw["sbxa"] = []byte("not a bundle at all\n")
	expectRefused("garbage", "not a v2")
	var other bytes.Buffer
	gitT(t, f.sbB, "switch", "-q", "-c", "other")
	cmd := exec.Command("git", "-C", f.sbB, "bundle", "create", "-", "refs/heads/other")
	cmd.Stdout = &other
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	f.src.raw["sbxa"] = other.Bytes()
	expectRefused("other branch", "not refs/heads/work")
	f.src.raw["sbxa"] = []byte("# v2 git bundle\n-" + oidB + " x\n" + oidA + " refs/heads/work\n\nPACK\x00\x00\x00\x02\x00\x00\x00\x00")
	expectRefused("prerequisite", "does not have")
	delete(f.src.raw, "sbxa")

	// Bad arguments never reach the sandbox.
	before := len(f.src.dirs)
	for _, a := range [][2]string{{"../x", ""}, {"-x", ""}, {"work", "/etc"}, {"work", "../.."}, {"work", "a/../../b"}} {
		if _, err := f.svc.PushRequest(context.Background(), f.idA, a[0], a[1]); err == nil {
			t.Fatalf("args %v accepted", a)
		}
	}
	if len(f.src.dirs) != before {
		t.Fatal("bad arguments reached the sandbox")
	}
	// A clean request still works afterwards.
	f.commit(f.sbA, "ok.txt", "ok\n", "ok")
	if r := f.push(f.idA); r.State != StatePushed {
		t.Fatalf("clean request after refusals: %+v", r)
	}
}

func TestSandboxesStayApart(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	f.commit(f.sbA, "a.txt", "a\n", "a")
	f.commit(f.sbB, "b.txt", "b\n", "b")
	ra, rb := f.push(f.idA), f.push(f.idB)
	if ra.State != StatePushed || rb.State != StatePushed {
		t.Fatalf("ra %+v rb %+v", ra, rb)
	}
	if f.remoteRef("refs/heads/agent/alpha") != ra.SignedTip || f.remoteRef("refs/heads/agent/beta") != rb.SignedTip {
		t.Fatal("branches crossed")
	}
}

func TestCodeBundle(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	var buf bytes.Buffer
	if err := f.svc.CodeBundle(context.Background(), "s07", "main", &buf); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(f.dir, "base.bundle")
	os.WriteFile(file, buf.Bytes(), 0o600)
	heads := gitT(t, f.dir, "bundle", "list-heads", file)
	if heads != f.remoteRef("refs/heads/main")+" refs/heads/main" {
		t.Fatalf("heads %q", heads)
	}
	if err := f.svc.CodeBundle(context.Background(), "s07", "nope", io.Discard); err != ErrNoBranch {
		t.Fatalf("missing branch: %v", err)
	}
	if err := f.svc.CodeBundle(context.Background(), "other", "main", io.Discard); err != ErrNoProject {
		t.Fatalf("other project: %v", err)
	}
}

func tokenHash(tok string) string {
	s := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(s[:])
}

func TestMCPEndpoint(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	tokA, tokB := strings.Repeat("A", 43), strings.Repeat("b", 42)+"-"
	m := &MCP{Tokens: MapLookup{tokenHash(tokA): f.idA, tokenHash(tokB): f.idB}, Service: f.svc, Audit: f.audit}
	srv := httptest.NewServer(m)
	defer srv.Close()
	calls := 0
	post := func(tok, body string) (int, map[string]any) {
		t.Helper()
		calls++
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var v map[string]any
		json.NewDecoder(resp.Body).Decode(&v)
		return resp.StatusCode, v
	}
	toolCall := func(tok, name, args string) map[string]any {
		t.Helper()
		code, v := post(tok, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
		if code != 200 {
			t.Fatalf("tools/call %s: %d %v", name, code, v)
		}
		return v["result"].(map[string]any)
	}
	for _, tok := range []string{"", "short", strings.Repeat("Z", 43)} {
		if code, _ := post(tok, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code != 401 {
			t.Fatalf("token %q: %d", tok, code)
		}
	}
	if code, v := post(tokA, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`); code != 200 || v["result"] == nil {
		t.Fatalf("initialize: %d %v", code, v)
	}
	if code, _ := post(tokA, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != 202 {
		t.Fatalf("notification: %d", code)
	}
	_, v := post(tokA, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	names := []string{}
	for _, tl := range v["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tl.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "push_request,push_status" {
		t.Fatalf("tools %v", names)
	}
	for _, bad := range []string{`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, `{"jsonrpc":"2.0","id":1,"method":"ping"} {}`, `{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":{},"method":"ping"}`, `{"jsonrpc":"2.0","id":1,"method":"ping","extra":1}`} {
		if code, _ := post(tokA, bad); code != 400 {
			t.Fatalf("body %s: %d", bad, code)
		}
	}
	if r := toolCall(tokA, "push_request", `{"branch":"../x"}`); r["isError"] != true {
		t.Fatalf("bad branch: %v", r)
	}
	if r := toolCall(tokA, "push_request", `{"branch":"work","sandbox":"sbxb"}`); r["isError"] != true {
		t.Fatalf("extra argument: %v", r)
	}
	if r := toolCall(tokA, "service_enable", `{}`); r["isError"] != true {
		t.Fatalf("unknown tool: %v", r)
	}
	f.commit(f.sbA, "m.txt", "m\n", "via mcp")
	r := toolCall(tokA, "push_request", `{"branch":"work"}`)
	sc := r["structuredContent"].(map[string]any)
	if r["isError"] != false || sc["state"] != StatePushed || sc["remote_branch"] != "agent/alpha" {
		t.Fatalf("push_request: %v", r)
	}
	id := sc["request"].(string)
	if s := toolCall(tokA, "push_status", `{"request":"`+id+`"}`); s["structuredContent"].(map[string]any)["state"] != StatePushed {
		t.Fatalf("push_status own: %v", s)
	}
	other := toolCall(tokB, "push_status", `{"request":"`+id+`"}`)
	random := toolCall(tokB, "push_status", `{"request":"pr-0123456789ab"}`)
	if other["isError"] != true || fmt.Sprint(other["content"]) != fmt.Sprint(random["content"]) {
		t.Fatalf("cross status differs from random: %v vs %v", other, random)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+tokA)
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	calls++
	if resp.StatusCode != 405 {
		t.Fatalf("GET: %d", resp.StatusCode)
	}
	// Every HTTP request has exactly one mcp line; the chain holds; no token.
	data, _ := os.ReadFile(filepath.Join(f.dir, "audit.jsonl"))
	if strings.Contains(string(data), tokA) || strings.Contains(string(data), tokB) {
		t.Fatal("a token reached the audit")
	}
	n := strings.Count(string(data), `"kind":"mcp"`)
	if n != calls {
		t.Fatalf("%d mcp audit lines for %d requests", n, calls)
	}
	if !strings.Contains(string(data), `"actor":"mcp:unauthenticated"`) {
		t.Fatal("401s not audited")
	}
	file, _ := os.Open(filepath.Join(f.dir, "audit.jsonl"))
	defer file.Close()
	if _, _, err := VerifyAudit(file); err != nil {
		t.Fatal(err)
	}
}

func TestCodeHandlerChecksPeer(t *testing.T) {
	f := newFixture(t, DefaultLimits)
	sock := filepath.Join(t.TempDir(), "code.sock")
	run := func(allowed map[uint32]bool, query string) (int, []byte) {
		t.Helper()
		ln, err := net.Listen("unix", sock)
		if err != nil {
			if strings.Contains(err.Error(), "operation not permitted") {
				t.Skipf("unix sockets are not allowed here: %v", err)
			}
			t.Fatal(err)
		}
		srv := &http.Server{Handler: &CodeHandler{Service: f.svc, Audit: f.audit, Allowed: allowed}, ConnContext: WithPeer}
		go srv.Serve(ln)
		defer srv.Close()
		c := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}}
		resp, err := c.Get("http://custody/code/bundle?" + query)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	me := uint32(os.Getuid())
	if code, _ := run(map[uint32]bool{me + 1: true}, "project=s07&branch=main"); code != 403 {
		t.Fatalf("other uid: %d", code)
	}
	for _, q := range []string{"project=s07", "project=s07&branch=main&x=1", "project=s07&branch=..", "project=S07&branch=main", "project=s07&project=s07&branch=main"} {
		if code, _ := run(map[uint32]bool{me: true}, q); code != 400 {
			t.Fatalf("query %q: %d", q, code)
		}
	}
	if code, _ := run(map[uint32]bool{me: true}, "project=s99&branch=main"); code != 404 {
		t.Fatalf("unknown project: %d", code)
	}
	code, body := run(map[uint32]bool{me: true}, "project=s07&branch=main")
	if code != 200 || !bytes.HasPrefix(body, []byte("# v2 git bundle\n")) {
		t.Fatalf("bundle: %d %q", code, body[:min(len(body), 40)])
	}
}
