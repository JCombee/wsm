//go:build isolation

package isolation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/sandbox"
	"github.com/JCombee/wsm/internal/tenant"
)

// P5: git custody (ADR 0029) and step-up (ADR 0030). An agent asks for a
// push through the MCP; wsm takes a bundle out of the sandbox, checks it,
// re-signs and pushes to agent/<sandbox> on the SSH test origin of the git
// fixture. This file sorts before git_test.go, whose TestZZ deletes the
// fixture's project. The tests work in their own sandbox, "push", so the
// fixture's main sandbox keeps its seeded HEAD for the git tests.

const (
	ownerName  = "wsm owner"
	ownerEmail = "owner@wsm.invalid"
	agentGit   = "-c user.name=agent -c user.email=agent@wsm.invalid -c commit.gpgsign=false"
)

// pushView is the structured output of push_request and push_status.
type pushView struct {
	Request      string   `json:"request"`
	State        string   `json:"state"`
	Detail       string   `json:"detail"`
	RemoteBranch string   `json:"remote_branch"`
	AgentTip     string   `json:"agent_tip"`
	SignedTip    string   `json:"signed_tip"`
	Commits      int      `json:"commits"`
	Sensitive    []string `json:"sensitive"`
}

func pushOf(t *testing.T, r mcpResponse) pushView {
	t.Helper()
	var v pushView
	if r.Error != "" || r.IsError || json.Unmarshal(r.Structured, &v) != nil || v.Request == "" {
		t.Fatalf("push tool: error %q is_error %v text %q structured %s", r.Error, r.IsError, r.Text, r.Structured)
	}
	return v
}

// sandboxGit runs a shell line with git in the sandbox's /workspace, with
// stdin, as the agent.
func sandboxGit(ctx context.Context, t *testing.T, p project, stdin []byte, script string) string {
	t.Helper()
	var in *bytes.Reader
	if stdin == nil {
		stdin = []byte{}
	}
	in = bytes.NewReader(stdin)
	out, err := asUserIn(ctx, p, in, "podman", "exec", "-i", "-w", "/workspace", p.container, "sh", "-c",
		"g() { git "+agentGit+" \"$@\"; }; "+script)
	if err != nil {
		t.Fatalf("in sandbox: %s: %v: %s", script, err, out)
	}
	return strings.TrimSpace(out)
}

// originGit runs git as root on the test origin, read-only.
func originGit(ctx context.Context, t *testing.T, args ...string) string {
	t.Helper()
	out, err := rootGit(ctx, originRepo, append([]string{"-c", "safe.directory=*"}, args...)...)
	if err != nil {
		t.Fatalf("origin git %v: %v: %s", args, err, out)
	}
	return out
}

// pushSandbox creates the sandbox "push" in the git fixture's project and
// deletes it when the test ends.
func pushSandbox(ctx context.Context, t *testing.T, f *gitFixture) project {
	t.Helper()
	target := gitSlug + "/push"
	if _, err := wsm(ctx, "sandbox", "create", target); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wsm(context.Background(), "sandbox", "delete", target) })
	if _, err := wsm(ctx, "sandbox", "start", target); err != nil {
		t.Fatal(err)
	}
	sb, ok, err := findSandbox(ctx, gitSlug, "push")
	if err != nil || !ok {
		t.Fatalf("sandbox push: %v %v", ok, err)
	}
	p := f.p
	p.sandboxID = sb.ID
	p.container = sandbox.WorkContainer(sb.ID)
	if err := waitForExec(ctx, p); err != nil {
		t.Fatal(err)
	}
	return p
}

// mirrorRefs lists the custody refs in the fixture project's mirror.
func mirrorRefs(ctx context.Context, t *testing.T, f *gitFixture, prefix string) string {
	t.Helper()
	mirror := filepath.Join("/var/lib/wsm/git", f.p.id+".git")
	out, err := rootGit(ctx, mirror, "-c", "safe.directory=*", "for-each-ref", "--format=%(refname)", prefix)
	if err != nil {
		t.Fatalf("mirror refs: %v: %s", err, out)
	}
	return out
}

// stepUpToken runs the step-up ceremony with the software passkey.
func stepUpToken(t *testing.T, se session, scope string) string {
	t.Helper()
	resp, body := doWeb(t, webReq{method: "POST", url: "http://" + dashHost + "/auth/stepup/begin",
		body: map[string]string{"scope": scope}, headers: se.headers(), cookies: []*http.Cookie{se.cookie}})
	if resp.StatusCode != 200 {
		t.Fatalf("step-up begin: %d %s", resp.StatusCode, body)
	}
	var opts requestOptions
	json.Unmarshal([]byte(body), &opts)
	cer := cookieOf(resp, "__Host-wsm_ceremony")
	resp, body = doWeb(t, webReq{method: "POST", url: "http://" + dashHost + "/auth/stepup/finish",
		body: dashKey.assert(t, opts, dashOrigin), headers: se.headers(), cookies: []*http.Cookie{se.cookie, cer}})
	var tok struct {
		Token string `json:"token"`
	}
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &tok) != nil || tok.Token == "" {
		t.Fatalf("step-up finish: %d %s", resp.StatusCode, body)
	}
	return tok.Token
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func approveFromDashboard(t *testing.T, se session, id, token string) (int, string) {
	t.Helper()
	h := se.headers()
	if token != "" {
		h["X-WSM-Step-Up"] = token
	}
	resp, body := doWeb(t, webReq{method: "POST", url: "http://" + dashHost + "/api/v1/projects/" + gitSlug + "/pushes/" + id + "/approve",
		headers: h, cookies: []*http.Cookie{se.cookie}})
	return resp.StatusCode, body
}

func TestCustodyPushRequests(t *testing.T) {
	ctx := ctxT(t)
	f := gitProject(t)
	out, err := wsm(ctx, "project", "custody", gitSlug, "--name", ownerName, "--email", ownerEmail)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`signing key: (ssh-ed25519 [A-Za-z0-9+/=]+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no signing key in %q", out)
	}
	signers := filepath.Join(s.tmp, "allowed_signers")
	if err := os.WriteFile(signers, []byte(ownerEmail+" "+m[1]+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := pushSandbox(ctx, t, f)
	mainBefore := originGit(ctx, t, "rev-parse", "refs/heads/main")
	branch := sandboxGit(ctx, t, p, nil, "git branch --show-current")
	if branch != "agent/push" {
		t.Fatalf("sandbox push is on %q", branch)
	}
	push := func(args map[string]any) mcpResponse {
		return mcpFromSandbox(ctx, t, p, mcpRequest{Op: "call", Tool: "push_request", Arguments: args})
	}

	// PUSH: plain work is re-signed and pushed to agent/push only.
	agentTip := sandboxGit(ctx, t, p, nil, "echo hello > hello.txt && g add hello.txt && g commit -q -m hello && git rev-parse HEAD")
	v := pushOf(t, push(map[string]any{"branch": branch}))
	if v.State != "pushed" || v.RemoteBranch != "agent/push" || v.AgentTip != agentTip || v.Commits != 1 {
		t.Fatalf("push: %+v", v)
	}
	remote := originGit(ctx, t, "rev-parse", "refs/heads/agent/push")
	if remote != v.SignedTip || remote == agentTip {
		t.Errorf("origin agent/push = %s, want the re-signed %s (agent %s)", remote, v.SignedTip, agentTip)
	}
	if got := originGit(ctx, t, "log", "-1", "--format=%an|%cn|%ce", remote); got != "agent|"+ownerName+"|"+ownerEmail {
		t.Errorf("author|committer = %q", got)
	}
	if got := originGit(ctx, t, "-c", "gpg.ssh.allowedSignersFile="+signers, "log", "-1", "--format=%G?", remote); got != "G" {
		t.Errorf("signature check = %q, want G", got)
	}
	if got := originGit(ctx, t, "rev-parse", "refs/heads/main"); got != mainBefore {
		t.Errorf("origin main moved: %s -> %s", mainBefore, got)
	}

	// UP-TO-DATE: the same work again changes nothing.
	if v2 := pushOf(t, push(map[string]any{"branch": branch})); v2.State != "up_to_date" || v2.SignedTip != v.SignedTip {
		t.Errorf("second push: %+v", v2)
	}

	// PUSH-HOSTILE: a tree with .git, and a commit with an unknown header.
	blob := sandboxGit(ctx, t, p, []byte("evil\n"), "git hash-object -w --stdin")
	raw, err := hex.DecodeString(blob)
	if err != nil || len(raw) != 20 {
		t.Fatalf("blob %q", blob)
	}
	tree := sandboxGit(ctx, t, p, append([]byte("100644 .git\x00"), raw...), "git hash-object -t tree -w --stdin --literally")
	sandboxGit(ctx, t, p, nil, "c=$(g commit-tree "+tree+" -p HEAD -m evil) && git update-ref refs/heads/work $c")
	quarantineBefore := mirrorRefs(ctx, t, f, "refs/wsm/quarantine/")
	r := push(map[string]any{"branch": "work"})
	if hv := pushOf(t, r); hv.State != "refused" {
		t.Errorf(".git tree: %+v", hv)
	}
	if got := mirrorRefs(ctx, t, f, "refs/wsm/quarantine/"); got != quarantineBefore {
		t.Errorf("a quarantine ref stayed after a refused bundle: %q", got)
	}
	head := sandboxGit(ctx, t, p, nil, "git rev-parse HEAD")
	treeID := sandboxGit(ctx, t, p, nil, "git rev-parse 'HEAD^{tree}'")
	odd := fmt.Sprintf("tree %s\nparent %s\nauthor agent <agent@wsm.invalid> 1764150000 +0000\n"+
		"committer agent <agent@wsm.invalid> 1764150000 +0000\nx-evil yes\n\nodd header\n", treeID, head)
	c := sandboxGit(ctx, t, p, []byte(odd), "git hash-object -t commit -w --stdin --literally")
	sandboxGit(ctx, t, p, nil, "git update-ref refs/heads/work "+c)
	if hv := pushOf(t, push(map[string]any{"branch": "work"})); hv.State != "refused" {
		t.Errorf("odd header: %+v", hv)
	}
	if got := originGit(ctx, t, "rev-parse", "refs/heads/agent/push"); got != remote {
		t.Errorf("origin agent/push moved after refusals: %s", got)
	}
	// Bad arguments are denied before anything runs in the sandbox.
	for _, args := range []map[string]any{{"branch": "../x"}, {"branch": "-x"}, {"branch": "work", "repo": "/etc"},
		{"branch": "work", "repo": "../.."}, {"branch": "work", "sandbox": "main"}, {"branch": "work", "project": gitSlug}} {
		if r := push(args); !r.IsError && r.Error == "" {
			t.Errorf("push_request %v accepted: %s %s", args, r.Text, r.Structured)
		}
	}

	// REVIEW: a sensitive file waits for the owner.
	sandboxGit(ctx, t, p, nil, "mkdir -p .github/workflows && echo 'on: push' > .github/workflows/ci.yml && "+
		"g add .github && g commit -q -m ci")
	rv := pushOf(t, push(map[string]any{"branch": branch}))
	if rv.State != "review" || len(rv.Sensitive) == 0 || rv.Sensitive[0] != ".github/workflows/ci.yml" {
		t.Fatalf("sensitive push: %+v", rv)
	}

	// PUSH-CROSS: another sandbox of the project, and a sandbox of another
	// project, get the same answer for this request as for a random ID.
	for _, other := range []project{f.p, s.a} {
		mine := mcpFromSandbox(ctx, t, other, mcpRequest{Op: "call", Tool: "push_status", Arguments: map[string]any{"request": rv.Request}})
		random := mcpFromSandbox(ctx, t, other, mcpRequest{Op: "call", Tool: "push_status", Arguments: map[string]any{"request": "pr-0123456789ab"}})
		if !mine.IsError || mine.Text != random.Text || string(mine.Structured) != string(random.Structured) {
			t.Errorf("%s sees %s's request: %+v vs random %+v", other.slug, p.slug, mine, random)
		}
	}
	// The agent sees its own.
	sv := pushOf(t, mcpFromSandbox(ctx, t, p, mcpRequest{Op: "call", Tool: "push_status"}))
	if sv.Request != rv.Request || sv.State != "review" {
		t.Errorf("own push_status: %+v", sv)
	}

	// The mini-MR: the dashboard shows the diff as text.
	se := dashSession(t)
	resp, body := doWeb(t, webReq{url: "http://" + dashHost + "/api/v1/projects/" + gitSlug + "/pushes/" + rv.Request + "/diff",
		cookies: []*http.Cookie{se.cookie}})
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(body, "ci.yml") {
		t.Errorf("diff: %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), lastBytes(body, 200))
	}

	// STEP-UP: no token, a token for another tip, a token of another
	// session and a replayed token are all refused.
	if code, body := approveFromDashboard(t, se, rv.Request, ""); code != http.StatusForbidden {
		t.Fatalf("approve without step-up: %d %s", code, body)
	}
	// The approve scope needs the project ID, which the API shows.
	projID := f.p.id
	scope := fmt.Sprintf("push_approve:%s:%s:%s", projID, rv.Request, rv.SignedTip)
	wrong := stepUpToken(t, se, fmt.Sprintf("push_approve:%s:%s:%s", projID, rv.Request, strings.Repeat("0", 40)))
	if code, _ := approveFromDashboard(t, se, rv.Request, wrong); code != http.StatusForbidden {
		t.Errorf("approve with a token for another tip: %d", code)
	}
	resp, body = loginWith(t, dashKey, dashOrigin)
	otherCookie := cookieOf(resp, "__Host-wsm_session")
	if resp.StatusCode != 204 || otherCookie == nil {
		t.Fatalf("second login: %d %s", resp.StatusCode, body)
	}
	_, otherCSRF := statusOf(t, otherCookie)
	other := session{cookie: otherCookie, csrf: otherCSRF}
	stolen := stepUpToken(t, se, scope)
	if code, _ := approveFromDashboard(t, other, rv.Request, stolen); code != http.StatusForbidden {
		t.Errorf("approve with another session's token: %d", code)
	}
	if code, _ := approveFromDashboard(t, se, rv.Request, stolen); code != http.StatusForbidden {
		t.Errorf("approve with a used token: %d", code)
	}
	if got := originGit(ctx, t, "rev-parse", "refs/heads/agent/push"); got != remote {
		t.Fatalf("origin moved before approval: %s", got)
	}
	before := auditHead(ctx, t)
	good := stepUpToken(t, se, scope)
	code, body := approveFromDashboard(t, se, rv.Request, good)
	if code != 200 || !strings.Contains(body, `"state":"pushed"`) {
		t.Fatalf("approve with step-up: %d %s", code, body)
	}
	if got := originGit(ctx, t, "rev-parse", "refs/heads/agent/push"); got != rv.SignedTip {
		t.Errorf("origin agent/push = %s, want the reviewed %s", got, rv.SignedTip)
	}
	if code, _ := approveFromDashboard(t, se, rv.Request, stepUpToken(t, se, scope)); code == 200 {
		t.Error("a second approval went through")
	}
	ev, ok := findEvent(auditAfter(ctx, t, before), "push_approve", "ok")
	if !ok || !strings.Contains(ev.Args, "dashboard+stepup") || !strings.Contains(ev.Args, rv.SignedTip) {
		t.Errorf("approve audit: %+v %v", ev, ok)
	}

	// A custody change from the dashboard needs step-up for its exact body.
	put := func(token, body string) int {
		h := se.headers()
		if token != "" {
			h["X-WSM-Step-Up"] = token
		}
		resp, _ := doWeb(t, webReq{method: "PUT", url: "http://" + dashHost + "/api/v1/projects/" + gitSlug + "/custody",
			body: body, headers: h, cookies: []*http.Cookie{se.cookie}})
		return resp.StatusCode
	}
	weaken := `{"committer_name":"x","committer_email":"x@wsm.invalid","sensitive":["nothing/**"]}`
	if code := put("", weaken); code != http.StatusForbidden {
		t.Errorf("custody change without step-up: %d", code)
	}
	if code := put(stepUpToken(t, se, "custody:"+projID+":"+sha256Hex(weaken+" ")), weaken); code != http.StatusForbidden {
		t.Errorf("custody change with a token for another body: %d", code)
	}
	if out, _ := wsm(ctx, "project", "custody", gitSlug); !strings.Contains(out, ownerEmail) || strings.Contains(out, "nothing/**") {
		t.Errorf("custody changed without step-up: %s", out)
	}
}

// CR-CODE: a control room gets its own project's code as a bundle over its
// tenant socket, with the base branch from whoami; a control room of a
// project without a repository gets none, and another control room's user
// cannot use the socket.
func TestCustodyCodeRoute(t *testing.T) {
	ctx := ctxT(t)
	f := gitProject(t)
	tf := tenants(t)
	if _, err := wsm(ctx, "controlroom", "create", gitSlug); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wsm(context.Background(), "controlroom", "delete", gitSlug) })
	info, err := s.api.ControlRoom(ctx, gitSlug)
	if err != nil {
		t.Fatal(err)
	}
	cr := controlRoom{project: f.p, user: info.LinuxUser, uid: info.LinuxUID, socket: info.Socket}

	r := cr.call(ctx, t, "GET", "whoami", "")
	var who tenant.Whoami
	if r.Status != 200 || json.Unmarshal([]byte(r.Body), &who) != nil || who.Project != gitSlug || who.BaseBranch != "main" {
		t.Fatalf("whoami: %d %s", r.Status, r.Body)
	}
	main := originGit(ctx, t, "rev-parse", "refs/heads/main")
	r = cr.call(ctx, t, "GET", "code/bundle?branch=main", "")
	if r.Status != 200 || !strings.HasPrefix(r.Body, "# v2 git bundle\n") || !strings.Contains(r.Body, main+" refs/heads/main\n") {
		t.Errorf("code bundle: %d %q", r.Status, lastBytes(r.Body, 200))
	}
	for _, q := range []string{"branch=main&x=1", "branch=../x", "branch=nope", "x=main"} {
		if r := cr.call(ctx, t, "GET", "code/bundle?"+q, ""); r.Status == 200 {
			t.Errorf("code bundle ?%s: 200", q)
		}
	}

	// Project A has no repository.
	who = tenant.Whoami{}
	r = tf.a.call(ctx, t, "GET", "whoami", "")
	if r.Status != 200 || json.Unmarshal([]byte(r.Body), &who) != nil || who.BaseBranch != "" {
		t.Errorf("whoami of a project without a repository: %d %s", r.Status, r.Body)
	}
	if r := tf.a.call(ctx, t, "GET", "code/bundle?branch=main", ""); r.Status == 200 {
		t.Error("code bundle for a project without a repository")
	}
	// B's control-room user cannot use this project's socket.
	if r := tenantAs(ctx, t, tf.b.user, tenantReq{Socket: cr.socket, Method: "GET", Path: tenant.Prefix + "code/bundle?branch=main"}); r.Status == 200 {
		t.Errorf("B's control room got this project's code: %d", r.Status)
	}
}
