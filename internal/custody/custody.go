// Package custody is wsm's git custody (ADR 0029, plan-paperclip §6.4).
// It hands a project's control room the code as a bundle from the mirror,
// and turns an agent's push request into a push: it takes a bundle out of
// the sandbox, checks it as untrusted input, re-signs the agent's new
// commits with the project's signing key and pushes them to
// agent/<sandbox>, or holds them for the owner's review when they touch
// sensitive paths.
//
// git runs on the host only in the project's mirror, never in a directory
// an agent controls (CLAUDE.md invariant 3). In the sandbox it runs as the
// agent's user. Everything that comes out of a sandbox is untrusted input
// (invariant 8). The signing key and the deploy key never leave the
// manager (invariant 15).
package custody

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/gitmgr"
	"github.com/JCombee/wsm/internal/secret"
)

// BranchPrefix is where agent work goes on the remote: agent/<sandbox>.
const BranchPrefix = "agent/"

// WorkspaceDir is the sandbox's code directory.
const WorkspaceDir = "/workspace"

// Limits bound what a sandbox can make the manager do.
type Limits struct {
	// MaxBundle caps a bundle from a sandbox.
	MaxBundle int64
	// MaxCommits caps the new commits of one request.
	MaxCommits int
	// ExecTimeout bounds the execs in the sandbox.
	ExecTimeout time.Duration
	// RequestTimeout bounds a whole request, and an approval.
	RequestTimeout time.Duration
	// MaxCodeBundle caps a code bundle for the control room.
	MaxCodeBundle int64
}

// DefaultLimits are spike 09's limits.
var DefaultLimits = Limits{
	MaxBundle:      8 << 20,
	MaxCommits:     1000,
	ExecTimeout:    5 * time.Minute,
	RequestTimeout: 5 * time.Minute,
	MaxCodeBundle:  512 << 20,
}

// Source runs git inside a sandbox, as the agent's user, never on the host
// (invariant 3). Its output is untrusted.
type Source interface {
	// Tip returns what refs/heads/<branch> of the repository in dir
	// points at. It need not be a valid object id; the caller checks.
	Tip(ctx context.Context, p db.Project, sb db.Sandbox, dir, branch string) (string, error)
	// Has reports whether the repository in dir has a commit.
	Has(ctx context.Context, p db.Project, sb db.Sandbox, dir, oid string) (bool, error)
	// Bundle writes a bundle of refs/heads/<branch> without the history
	// of exclude to w. A write error from w must end the exec.
	Bundle(ctx context.Context, p db.Project, sb db.Sandbox, dir, branch string, exclude []string, w io.Writer) error
}

// Auditor stores audit events; *audit.Log is one.
type Auditor interface {
	Append(ctx context.Context, e audit.Event) (audit.Record, error)
}

// Service is the git custody.
type Service struct {
	Store   *db.Store
	Secrets *secret.Box
	Mirrors *gitmgr.Mirrors
	Source  Source
	Audit   Auditor
	Limits  Limits
	Logf    func(format string, args ...any)
}

func (s *Service) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Errors the callers map to answers.
var (
	ErrNoRepo        = errors.New("this project has no git repository")
	ErrNotConfigured = errors.New("git custody is not set up for this project; the owner sets the committer with 'wsm project custody'")
	ErrNoBranch      = errors.New("no such branch")
	ErrBusy          = errors.New("a push request of this sandbox is still running")
	ErrNotFound      = errors.New("no such push request")
	ErrNotInReview   = errors.New("the push request does not wait for review")
)

// refusal is a decision about the agent's input, not a failure of wsm.
type refusal struct{ msg string }

func (r refusal) Error() string { return r.msg }

func refuse(format string, args ...any) error { return refusal{fmt.Sprintf(format, args...)} }

func newRequestID() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "pr-" + hex.EncodeToString(b[:]), nil
}

// project is what one request needs to know about its project, with the
// keys opened. close clears them.
type project struct {
	db.Project
	repo   gitmgr.Repo
	signer *Key
	owner  Owner
	policy Policy
}

func (pr *project) close() {
	clear(pr.repo.Key)
	if pr.signer != nil {
		pr.signer.Clear()
	}
}

// open loads a project's custody and opens its keys.
func (s *Service) open(ctx context.Context, p db.Project) (*project, error) {
	if !p.HasRepo() {
		return nil, ErrNoRepo
	}
	c, err := s.Store.ProjectCustody(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	pr := &project{Project: p, owner: Owner{Name: c.CommitterName, Email: c.CommitterEmail},
		policy: Policy{Patterns: DefaultSensitive}}
	if c.Sensitive != nil {
		pr.policy.Patterns = c.Sensitive
	}
	if err := pr.owner.Check(); err != nil {
		return nil, err
	}
	if err := pr.policy.Check(); err != nil {
		return nil, err
	}
	sealed, err := s.Store.DeployKeySealed(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	key, err := s.Secrets.Open(sealed, []byte(p.ID))
	if err != nil {
		return nil, fmt.Errorf("deploy key of project %s: %w", p.Slug, err)
	}
	pr.repo = gitmgr.Repo{ProjectID: p.ID, URL: p.RepoURL, Key: key}
	seed, err := s.Secrets.Open(c.SigningKeySealed, signingAD(p.ID))
	if err != nil {
		pr.close()
		return nil, fmt.Errorf("signing key of project %s: %w", p.Slug, err)
	}
	pr.signer, err = NewKeyFromSeed(seed)
	clear(seed)
	if err != nil {
		pr.close()
		return nil, err
	}
	if pr.signer.AuthorizedKey() != c.SigningKeyPub {
		pr.close()
		return nil, fmt.Errorf("signing key of project %s does not match its public key", p.Slug)
	}
	return pr, nil
}

// signingAD binds a sealed signing key to its project, apart from the
// deploy key, which is bound to the bare project ID.
func signingAD(projectID string) []byte { return []byte("signing:" + projectID) }

// Setup is the owner's custody setup of a project.
type Setup struct {
	CommitterName  string
	CommitterEmail string
	// Sensitive replaces the project's sensitive paths when it is not
	// nil; it must then hold at least one pattern. Nil keeps them.
	Sensitive []string
	// DefaultSensitive goes back to DefaultSensitive; it excludes
	// Sensitive.
	DefaultSensitive bool
}

// Configure stores a project's committer and sensitive paths, and makes
// its signing key the first time. It returns the public signing key, for
// the owner's forge account.
func (s *Service) Configure(ctx context.Context, p db.Project, set Setup) (string, error) {
	if !p.HasRepo() {
		return "", ErrNoRepo
	}
	owner := Owner{Name: set.CommitterName, Email: set.CommitterEmail}
	if err := owner.Check(); err != nil {
		return "", fmt.Errorf("%w: %v", db.ErrInvalid, err)
	}
	if set.Sensitive != nil {
		// An empty list would leave only gitlinks for review.
		if len(set.Sensitive) == 0 || len(set.Sensitive) > 200 {
			return "", fmt.Errorf("%w: give 1-200 sensitive patterns, or go back to the default list", db.ErrInvalid)
		}
		if set.DefaultSensitive {
			return "", fmt.Errorf("%w: sensitive patterns and the default list exclude each other", db.ErrInvalid)
		}
		if err := (Policy{Patterns: set.Sensitive}).Check(); err != nil {
			return "", fmt.Errorf("%w: %v", db.ErrInvalid, err)
		}
	}
	cur, err := s.Store.ProjectCustody(ctx, p.ID)
	if err != nil {
		return "", err
	}
	c := db.Custody{CommitterName: owner.Name, CommitterEmail: owner.Email, Sensitive: set.Sensitive}
	switch {
	case set.DefaultSensitive:
		c.Sensitive = nil
	case set.Sensitive == nil:
		c.Sensitive = cur.Sensitive
	}
	if cur.SigningKeyPub == "" {
		k, seed, err := NewKey()
		if err != nil {
			return "", err
		}
		c.SigningKeyPub = k.AuthorizedKey()
		k.Clear()
		c.SigningKeySealed, err = s.Secrets.Seal(seed, signingAD(p.ID))
		clear(seed)
		if err != nil {
			return "", err
		}
	}
	if err := s.Store.SetProjectCustody(ctx, p.ID, c); err != nil {
		return "", err
	}
	got, err := s.Store.ProjectCustody(ctx, p.ID)
	if err != nil {
		return "", err
	}
	s.auditAdmin(ctx, "custody_set", "", map[string]string{"project": p.Slug, "committer_email": owner.Email}, audit.ResultOK, "")
	return got.SigningKeyPub, nil
}

// PushRequest handles an agent's push request synchronously: bundle out of
// the sandbox, quarantine, re-sign, policy, push or review. An error means
// the request was not taken (bad arguments, busy, no custody); every taken
// request comes back in its final state, or in review.
func (s *Service) PushRequest(ctx context.Context, p db.Project, sb db.Sandbox, branch, repo string) (db.PushRequest, error) {
	var req db.PushRequest
	if err := gitmgr.ValidBranch(branch); err != nil {
		return req, refuse("%v", err)
	}
	if err := ValidRepoDir(repo); err != nil {
		return req, refuse("%v", err)
	}
	if sb.ProjectID != p.ID {
		return req, errors.New("sandbox of another project")
	}
	pr, err := s.open(ctx, p)
	if err != nil {
		return req, err
	}
	defer pr.close()
	id, err := newRequestID()
	if err != nil {
		return req, err
	}
	req = db.PushRequest{ID: id, ProjectID: p.ID, SandboxID: sb.ID, SandboxSlug: sb.Slug, Branch: branch, Repo: repo,
		RemoteBranch: BranchPrefix + sb.Slug, Detail: "running"}
	if gitmgr.ValidBranch(req.RemoteBranch) != nil {
		return req, fmt.Errorf("sandbox slug %q gives no valid branch", sb.Slug)
	}
	if err := s.Store.StartPushRequest(ctx, &req); err != nil {
		if errors.Is(err, db.ErrConflict) {
			return req, ErrBusy
		}
		return req, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.Limits.RequestTimeout)
	defer cancel()
	var state, detail string
	err = s.Mirrors.With(ctx, p.ID, func(tx *gitmgr.Tx) error {
		state, detail = s.process(ctx, tx, pr, sb, &req)
		s.cleanRefs(context.WithoutCancel(ctx), tx, &req, state)
		return nil
	})
	if err != nil {
		state, detail = db.PushFailed, err.Error()
	}
	s.finish(context.WithoutCancel(ctx), &req, state, detail, db.PushRunning)
	return req, nil
}

// finish stores a request's outcome and audits it.
func (s *Service) finish(ctx context.Context, req *db.PushRequest, state, detail, from string) {
	req.State, req.Detail = state, clip(gitmgr.Sanitize(detail), 2000)
	req.Millis = time.Since(req.CreatedAt).Milliseconds()
	if err := s.Store.UpdatePushRequest(ctx, req, from); err != nil {
		s.logf("push request %s: %v", req.ID, err)
	}
	result := audit.ResultOK
	switch state {
	case db.PushRefused:
		result = audit.ResultDenied
	case db.PushFailed:
		result = audit.ResultError
	}
	args := map[string]string{"request": req.ID, "branch": req.Branch, "repo": req.Repo, "remote": req.RemoteBranch,
		"state": state, "agent_tip": req.AgentTip, "signed_tip": req.SignedTip, "commits": strconv.Itoa(req.Commits),
		"bundle_bytes": strconv.FormatInt(req.BundleBytes, 10), "sensitive": strings.Join(req.Sensitive, ",")}
	s.audit(ctx, audit.Event{Actor: "custody", SandboxID: req.SandboxID, Tool: "push", Result: result, Detail: clip(req.Detail, 300)}, args)
}

func (s *Service) audit(ctx context.Context, e audit.Event, args map[string]string) {
	if s.Audit == nil {
		return
	}
	if args != nil {
		b, err := json.Marshal(args)
		if err == nil {
			e.Args = b
		}
	}
	if _, err := s.Audit.Append(ctx, e); err != nil {
		s.logf("audit %s: %v", e.Tool, err)
	}
}

func (s *Service) auditAdmin(ctx context.Context, tool, sandboxID string, args map[string]string, result, detail string) {
	s.audit(ctx, audit.Event{Actor: "admin", SandboxID: sandboxID, Tool: tool, Result: result, Detail: detail}, args)
}

// process runs one push request with the mirror's lock held and returns
// its state and detail.
func (s *Service) process(ctx context.Context, tx *gitmgr.Tx, pr *project, sb db.Sandbox, req *db.PushRequest) (string, string) {
	fail := func(err error) (string, string) {
		var r refusal
		if errors.As(err, &r) {
			return db.PushRefused, r.msg
		}
		return db.PushFailed, err.Error()
	}
	if err := tx.Update(ctx, pr.repo); err != nil {
		return fail(fmt.Errorf("mirror update: %w", err))
	}
	dir := WorkspaceDir
	if req.Repo != "" {
		dir += "/" + req.Repo
	}
	ectx, cancel := context.WithTimeout(ctx, s.Limits.ExecTimeout)
	defer cancel()
	tip, err := s.Source.Tip(ectx, pr.Project, sb, dir, req.Branch)
	if err != nil {
		return fail(refuse("reading %s in the sandbox failed: %s", req.Branch, gitmgr.Sanitize(clip(err.Error(), 600))))
	}
	if !oidPattern.MatchString(tip) {
		return fail(refuse("the sandbox gave no commit for %s", req.Branch))
	}
	if !hasCommit(ctx, tx, tip) {
		tip, err = s.takeBundle(ctx, tx, pr, sb, req, dir)
		if err != nil {
			return fail(err)
		}
	}
	req.AgentTip = tip
	signed, err := s.resign(ctx, tx, pr, tip)
	if err != nil {
		return fail(err)
	}
	req.SignedTip = signed
	if err := tx.Git(ctx, gitmgr.Cmd{Args: []string{"update-ref", "refs/wsm/signed/" + req.ID, signed}}); err != nil {
		return fail(err)
	}
	current, _ := revParse(ctx, tx, "refs/heads/"+req.RemoteBranch)
	newCommits, err := s.revList(ctx, tx, signed)
	if err != nil {
		return fail(err)
	}
	req.Commits = len(newCommits)
	if signed == current {
		return db.PushUpToDate, req.RemoteBranch + " already has these commits"
	}
	changes, err := changes(ctx, tx, newCommits)
	if err != nil {
		return fail(err)
	}
	v := pr.policy.Classify(changes)
	req.Paths, req.Sensitive, req.Symlinks = v.Paths, v.Sensitive, v.Symlinks
	if len(v.Sensitive) > 0 {
		return db.PushReview, fmt.Sprintf("%d sensitive path(s) need the owner's approval in wsm", len(v.Sensitive))
	}
	if err := push(ctx, tx, pr, signed, req.RemoteBranch, current); err != nil {
		return fail(err)
	}
	return db.PushPushed, fmt.Sprintf("pushed %d re-signed commit(s) to %s", req.Commits, req.RemoteBranch)
}

// takeBundle takes the branch out of the sandbox as a bundle and brings its
// objects into the mirror. History the sandbox shares with the mirror (the
// base branch's tip, the sandbox's last pushed work) stays out of the
// bundle, so a big repository costs little.
func (s *Service) takeBundle(ctx context.Context, tx *gitmgr.Tx, pr *project, sb db.Sandbox, req *db.PushRequest, dir string) (string, error) {
	var candidates []string
	if base, err := revParse(ctx, tx, "refs/heads/"+pr.BaseBranch); err == nil {
		candidates = append(candidates, base)
	}
	if last, err := s.Store.LatestPushedTip(ctx, sb.ID); err == nil && oidPattern.MatchString(last) {
		candidates = append(candidates, last)
	}
	ectx, cancel := context.WithTimeout(ctx, s.Limits.ExecTimeout)
	defer cancel()
	var exclude []string
	for _, c := range candidates {
		if slicesContains(exclude, c) || !hasCommit(ctx, tx, c) {
			continue
		}
		if ok, err := s.Source.Has(ectx, pr.Project, sb, dir, c); err == nil && ok {
			exclude = append(exclude, c)
		}
	}
	tmp, err := tx.TempDir("incoming-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	file := filepath.Join(tmp, "bundle")
	size, sum, err := s.fetchBundle(ectx, pr, sb, req, dir, exclude, file)
	req.BundleBytes, req.BundleSHA256 = size, sum
	if err != nil {
		return "", err
	}
	return s.intake(ctx, tx, file, req.Branch, req.ID)
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// fetchBundle streams the sandbox's bundle into a 0600 file, at most
// MaxBundle bytes, and returns its size and sha256.
func (s *Service) fetchBundle(ctx context.Context, pr *project, sb db.Sandbox, req *db.PushRequest, dir string, exclude []string, file string) (int64, string, error) {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	lw := &limitedWriter{w: io.MultiWriter(f, h), max: s.Limits.MaxBundle}
	err = s.Source.Bundle(ctx, pr.Project, sb, dir, req.Branch, exclude, lw)
	sum := hex.EncodeToString(h.Sum(nil))
	// The source may report the cut-off stream as its own error (git's
	// pack-objects dies on the closed pipe), so the writer decides.
	if lw.over || errors.Is(err, ErrTooLarge) {
		return lw.n, sum, refuse("the bundle exceeds %d bytes", s.Limits.MaxBundle)
	}
	if err != nil {
		return lw.n, sum, refuse("taking the bundle out of the sandbox failed: %s", gitmgr.Sanitize(clip(err.Error(), 600)))
	}
	return lw.n, sum, f.Sync()
}

// intake checks a bundle and moves its objects into the mirror under
// refs/wsm/quarantine/<request>. The pack goes through index-pack --strict
// in a temporary object directory, with the mirror as alternate: git's
// fsck checks run on every object, and nothing reaches the mirror unless
// all of them pass. It never relies on git fetch from a bundle, which ran
// no fsck in git 2.43 (spike 09).
func (s *Service) intake(ctx context.Context, tx *gitmgr.Tx, file, branch, reqID string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h, err := ParseBundleHeader(bufio.NewReaderSize(f, maxHeaderLine+16))
	if err != nil {
		return "", refuse("bundle: %v", err)
	}
	if h.Refs[0].Name != "refs/heads/"+branch {
		return "", refuse("bundle carries %s, not refs/heads/%s", gitmgr.Sanitize(h.Refs[0].Name), branch)
	}
	for _, oid := range h.Prereqs {
		if !hasCommit(ctx, tx, oid) {
			return "", refuse("bundle needs commit %s, which the mirror does not have", oid)
		}
	}
	tmp, err := tx.TempDir("quarantine-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	if err := os.Mkdir(filepath.Join(tmp, "pack"), 0o700); err != nil {
		return "", err
	}
	if _, err := f.Seek(h.Size, io.SeekStart); err != nil {
		return "", err
	}
	objects := filepath.Join(tx.Dir(), "objects")
	env := []string{"GIT_OBJECT_DIRECTORY=" + tmp, "GIT_ALTERNATE_OBJECT_DIRECTORIES=" + objects}
	err = tx.Git(ctx, gitmgr.Cmd{Env: env, Stdin: f, Stdout: io.Discard,
		Args: []string{"index-pack", "--stdin", "--strict", "--fix-thin", "--max-input-size=" + strconv.FormatInt(s.Limits.MaxBundle, 10)}})
	if err != nil {
		return "", refuse("the bundle failed git's object checks: %s", clip(err.Error(), 600))
	}
	tip := h.Refs[0].OID
	out, err := tx.Output(ctx, gitmgr.Cmd{Env: env, Args: []string{"cat-file", "-t", tip}}, 64)
	if err != nil || strings.TrimSpace(string(out)) != "commit" {
		return "", refuse("the bundle's ref does not point at a commit")
	}
	if err := migrateObjects(tmp, objects); err != nil {
		return "", fmt.Errorf("move objects into the mirror: %w", err)
	}
	if err := tx.Git(ctx, gitmgr.Cmd{Args: []string{"update-ref", "refs/wsm/quarantine/" + reqID, tip}}); err != nil {
		return "", err
	}
	return tip, nil
}

// migrateObjects moves packs and loose objects from a quarantine object
// directory into the mirror's, each .idx after its pack, like git's
// tmp_objdir_migrate. Leftovers named tmp_* are skipped.
func migrateObjects(from, to string) error {
	packs, err := os.ReadDir(filepath.Join(from, "pack"))
	if err != nil {
		return err
	}
	rank := func(name string) int {
		switch filepath.Ext(name) {
		case ".pack":
			return 0
		case ".rev":
			return 1
		case ".idx":
			return 3
		}
		return 2
	}
	names := []string{}
	for _, e := range packs {
		if e.Type().IsRegular() && strings.HasPrefix(e.Name(), "pack-") {
			names = append(names, e.Name())
		}
	}
	sort.SliceStable(names, func(i, j int) bool { return rank(names[i]) < rank(names[j]) })
	if err := os.MkdirAll(filepath.Join(to, "pack"), 0o755); err != nil {
		return err
	}
	for _, n := range names {
		if err := moveNew(filepath.Join(from, "pack", n), filepath.Join(to, "pack", n)); err != nil {
			return err
		}
	}
	dirs, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, d := range dirs {
		if !d.IsDir() || len(d.Name()) != 2 {
			continue
		}
		files, err := os.ReadDir(filepath.Join(from, d.Name()))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(to, d.Name()), 0o755); err != nil {
			return err
		}
		for _, f := range files {
			if err := moveNew(filepath.Join(from, d.Name(), f.Name()), filepath.Join(to, d.Name(), f.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func moveNew(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return os.Remove(from)
	}
	return os.Rename(from, to)
}

func hasCommit(ctx context.Context, tx *gitmgr.Tx, oid string) bool {
	if !oidPattern.MatchString(oid) {
		return false
	}
	return tx.Git(ctx, gitmgr.Cmd{Args: []string{"cat-file", "-e", oid + "^{commit}"}}) == nil
}

func revParse(ctx context.Context, tx *gitmgr.Tx, ref string) (string, error) {
	out, err := tx.Output(ctx, gitmgr.Cmd{Args: []string{"rev-parse", "--verify", "--quiet", ref + "^{commit}"}}, 128)
	if err != nil {
		return "", err
	}
	oid := strings.TrimSpace(string(out))
	if !oidPattern.MatchString(oid) {
		return "", errors.New("rev-parse: unexpected output")
	}
	return oid, nil
}

// revList lists the commits reachable from tip that are not on the
// remote's branches or tags, parents first.
func (s *Service) revList(ctx context.Context, tx *gitmgr.Tx, tip string) ([]string, error) {
	max := s.Limits.MaxCommits
	out, err := tx.Output(ctx, gitmgr.Cmd{Args: []string{"rev-list", "--reverse", "--topo-order", tip, "--not", "--branches", "--tags"}}, (max+1)*41)
	if err != nil {
		if errors.Is(err, gitmgr.ErrOutputTooLarge) {
			return nil, refuse("more than %d new commits", max)
		}
		return nil, err
	}
	var commits []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l == "" {
			continue
		}
		if !oidPattern.MatchString(l) {
			return nil, errors.New("rev-list: unexpected output")
		}
		commits = append(commits, l)
	}
	if len(commits) > max {
		return nil, refuse("more than %d new commits", max)
	}
	return commits, nil
}

// resign rewrites every commit of the agent that is not upstream: the owner
// becomes the committer and signs it, the author and dates stay. ed25519
// signatures are deterministic, so a commit re-signed twice gives the same
// object, and a later push of the same work is a fast-forward.
func (s *Service) resign(ctx context.Context, tx *gitmgr.Tx, pr *project, tip string) (string, error) {
	commits, err := s.revList(ctx, tx, tip)
	if err != nil {
		return "", err
	}
	if len(commits) == 0 {
		return tip, nil
	}
	raws, err := catCommits(ctx, tx, commits)
	if err != nil {
		return "", err
	}
	mapped := map[string]string{}
	for _, c := range commits {
		parsed, err := ParseCommit(raws[c])
		if err != nil {
			return "", refuse("commit %s: %v", c, err)
		}
		parents := make([]string, len(parsed.Parents))
		for i, par := range parsed.Parents {
			if m, ok := mapped[par]; ok {
				par = m
			}
			parents[i] = par
		}
		payload := parsed.Rewrite(parents, pr.owner)
		obj, err := AddSignature(payload, pr.signer.SignSSHSIG(sigNamespace, payload))
		if err != nil {
			return "", err
		}
		out, err := tx.Output(ctx, gitmgr.Cmd{Stdin: strings.NewReader(string(obj)),
			Args: []string{"hash-object", "-t", "commit", "-w", "--stdin"}}, 128)
		if err != nil {
			return "", fmt.Errorf("write re-signed commit: %w", err)
		}
		oid := strings.TrimSpace(string(out))
		if oid != objectID("commit", obj) {
			return "", errors.New("write re-signed commit: git computed another object id")
		}
		mapped[c] = oid
	}
	return mapped[tip], nil
}

// objectID is git's SHA-1 object id of a loose object.
func objectID(kind string, data []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "%s %d\x00", kind, len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// maxCommitObject caps one commit object from a sandbox.
const maxCommitObject = 1 << 20

// catCommits reads raw commit objects with one git cat-file --batch.
func catCommits(ctx context.Context, tx *gitmgr.Tx, commits []string) (map[string][]byte, error) {
	pr, pw := io.Pipe()
	errc := make(chan error, 1)
	go func() {
		err := tx.Git(ctx, gitmgr.Cmd{Stdin: strings.NewReader(strings.Join(commits, "\n") + "\n"), Stdout: pw,
			Args: []string{"cat-file", "--batch"}})
		pw.CloseWithError(err)
		errc <- err
	}()
	br := bufio.NewReader(pr)
	out := map[string][]byte{}
	var readErr error
	for range commits {
		line, err := br.ReadString('\n')
		if err != nil {
			readErr = fmt.Errorf("cat-file: %w", err)
			break
		}
		f := strings.Fields(line)
		if len(f) != 3 || !oidPattern.MatchString(f[0]) || f[1] != "commit" {
			readErr = refuse("object %s is not a commit", gitmgr.Sanitize(clip(strings.TrimSpace(line), 60)))
			break
		}
		n, err := strconv.Atoi(f[2])
		if err != nil || n < 0 || n > maxCommitObject {
			readErr = refuse("commit %s is larger than %d bytes", f[0], maxCommitObject)
			break
		}
		buf := make([]byte, n+1)
		if _, err := io.ReadFull(br, buf); err != nil || buf[n] != '\n' {
			readErr = errors.New("cat-file: short object")
			break
		}
		out[f[0]] = buf[:n]
	}
	_, _ = io.Copy(io.Discard, br)
	if err := <-errc; err != nil && readErr == nil {
		readErr = err
	}
	if readErr != nil {
		return nil, readErr
	}
	return out, nil
}

// changes lists what the new commits change, against every parent.
func changes(ctx context.Context, tx *gitmgr.Tx, commits []string) ([]Change, error) {
	var all []Change
	for _, c := range commits {
		out, err := tx.Output(ctx, gitmgr.Cmd{Args: []string{"diff-tree", "-r", "-z", "--raw", "--no-commit-id", "--no-renames", "-m", "--root", c}}, 16<<20)
		if err != nil {
			return nil, err
		}
		ch, err := ParseRawDiff(out)
		if err != nil {
			return nil, err
		}
		all = append(all, ch...)
	}
	return all, nil
}

// push sends the re-signed tip to agent/<sandbox>, and only there. The
// lease makes the push fail if the branch moved since the mirror's fetch.
func push(ctx context.Context, tx *gitmgr.Tx, pr *project, signed, remote, current string) error {
	if !strings.HasPrefix(remote, BranchPrefix) || gitmgr.ValidBranch(remote) != nil {
		return fmt.Errorf("refusing to push to %q", remote)
	}
	ref := "refs/heads/" + remote
	if err := tx.Push(ctx, pr.repo, signed, ref, current); err != nil {
		return err
	}
	return tx.Git(ctx, gitmgr.Cmd{Args: []string{"update-ref", ref, signed}})
}

// cleanRefs drops the request's quarantine ref, and its signed ref unless
// it waits for review, and the signed refs of earlier requests that no
// longer wait. The objects stay until a gc.
func (s *Service) cleanRefs(ctx context.Context, tx *gitmgr.Tx, req *db.PushRequest, state string) {
	del := []string{"refs/wsm/quarantine/" + req.ID}
	if state != db.PushReview {
		del = append(del, "refs/wsm/signed/"+req.ID)
	}
	out, err := tx.Output(ctx, gitmgr.Cmd{Args: []string{"for-each-ref", "--format=%(refname)", "refs/wsm/"}}, 1<<20)
	if err == nil {
		for _, ref := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			id := ref[strings.LastIndexByte(ref, '/')+1:]
			if !requestPattern.MatchString(id) || id == req.ID {
				continue
			}
			if strings.HasPrefix(ref, "refs/wsm/quarantine/") {
				del = append(del, ref)
				continue
			}
			old, err := s.Store.PushRequestByID(ctx, id)
			if errors.Is(err, db.ErrNotFound) || (err == nil && old.State != db.PushReview) {
				del = append(del, ref)
			}
		}
	}
	for _, ref := range del {
		if err := tx.Git(ctx, gitmgr.Cmd{Args: []string{"update-ref", "-d", ref}}); err != nil {
			s.logf("push request %s: drop %s: %v", req.ID, ref, err)
		}
	}
}

// Status returns a push request of a sandbox: the given one, or the
// latest. Another sandbox's request is as unknown as a random ID.
func (s *Service) Status(ctx context.Context, sb db.Sandbox, reqID string) (db.PushRequest, error) {
	if reqID == "" {
		r, err := s.Store.LatestPushRequest(ctx, sb.ID)
		if errors.Is(err, db.ErrNotFound) {
			return r, ErrNotFound
		}
		return r, err
	}
	if !requestPattern.MatchString(reqID) {
		return db.PushRequest{}, ErrNotFound
	}
	r, err := s.Store.PushRequestByID(ctx, reqID)
	if errors.Is(err, db.ErrNotFound) || (err == nil && r.SandboxID != sb.ID) {
		return db.PushRequest{}, ErrNotFound
	}
	return r, err
}

// reviewable returns a request of project p that waits for review.
func (s *Service) reviewable(ctx context.Context, p db.Project, reqID string) (db.PushRequest, error) {
	if !requestPattern.MatchString(reqID) {
		return db.PushRequest{}, ErrNotFound
	}
	req, err := s.Store.PushRequestByID(ctx, reqID)
	if errors.Is(err, db.ErrNotFound) || (err == nil && req.ProjectID != p.ID) {
		return req, ErrNotFound
	}
	if err != nil {
		return req, err
	}
	if req.State != db.PushReview {
		return req, fmt.Errorf("%w: it is %s", ErrNotInReview, req.State)
	}
	return req, nil
}

// Reviewable returns a request of project p that waits for review, or
// ErrNotFound or ErrNotInReview.
func (s *Service) Reviewable(ctx context.Context, p db.Project, reqID string) (db.PushRequest, error) {
	return s.reviewable(ctx, p, reqID)
}

// Approve pushes a request that waits for review, exactly the re-signed
// object the owner saw. The caller has checked the owner (the admin
// socket, or the dashboard with step-up).
func (s *Service) Approve(ctx context.Context, p db.Project, reqID, actor string) (db.PushRequest, error) {
	req, err := s.reviewable(ctx, p, reqID)
	if err != nil {
		return req, err
	}
	pr, err := s.open(ctx, p)
	if err != nil {
		return req, err
	}
	defer pr.close()
	// Claim the request: running keeps a new request of the sandbox out
	// until the push is done, and a second approval fails here.
	req.State, req.Detail = db.PushRunning, "approved; pushing"
	if err := s.Store.UpdatePushRequest(ctx, &req, db.PushReview); err != nil {
		return req, fmt.Errorf("%w: %v", ErrNotInReview, err)
	}
	ctx, cancel := context.WithTimeout(ctx, s.Limits.RequestTimeout)
	defer cancel()
	state, detail := db.PushPushed, ""
	err = s.Mirrors.With(ctx, p.ID, func(tx *gitmgr.Tx) error {
		if err := tx.Update(ctx, pr.repo); err != nil {
			return fmt.Errorf("mirror update: %w", err)
		}
		signed, err := revParse(ctx, tx, "refs/wsm/signed/"+req.ID)
		if err != nil || signed != req.SignedTip {
			return errors.New("the re-signed commits of this request are gone or moved")
		}
		current, _ := revParse(ctx, tx, "refs/heads/"+req.RemoteBranch)
		if current == signed {
			state = db.PushUpToDate
		} else if err := push(ctx, tx, pr, signed, req.RemoteBranch, current); err != nil {
			return err
		}
		s.cleanRefs(context.WithoutCancel(ctx), tx, &req, state)
		return nil
	})
	if err != nil {
		state, detail = db.PushFailed, err.Error()
	} else {
		detail = fmt.Sprintf("approved by the owner; pushed %d re-signed commit(s) to %s", req.Commits, req.RemoteBranch)
	}
	s.finish(context.WithoutCancel(ctx), &req, state, detail, db.PushRunning)
	s.auditAdmin(context.WithoutCancel(ctx), "push_approve", req.SandboxID,
		map[string]string{"request": req.ID, "actor": actor, "signed_tip": req.SignedTip}, audit.ResultOK, state)
	return req, nil
}

// MaxComment caps the owner's comment on a review.
const MaxComment = 2000

// RequestChanges sends a review back to the agent with a comment, which
// push_status shows.
func (s *Service) RequestChanges(ctx context.Context, p db.Project, reqID, comment, actor string) (db.PushRequest, error) {
	req, err := s.reviewable(ctx, p, reqID)
	if err != nil {
		return req, err
	}
	req.Comment = clip(gitmgr.Sanitize(comment), MaxComment)
	req.State, req.Detail = db.PushChangesRequested, "the owner asked for changes"
	if err := s.Store.UpdatePushRequest(ctx, &req, db.PushReview); err != nil {
		return req, fmt.Errorf("%w: %v", ErrNotInReview, err)
	}
	_ = s.Mirrors.With(ctx, p.ID, func(tx *gitmgr.Tx) error {
		s.cleanRefs(ctx, tx, &req, req.State)
		return nil
	})
	s.auditAdmin(ctx, "push_changes", req.SandboxID, map[string]string{"request": req.ID, "actor": actor}, audit.ResultOK, "")
	return req, nil
}

// List returns a project's push requests, newest first.
func (s *Service) List(ctx context.Context, p db.Project, limit int) ([]db.PushRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return s.Store.PushRequests(ctx, p.ID, limit)
}

// Diff writes what a request in review changes, as text: the stat and the
// patch of the re-signed commits against the remote, at most max bytes.
// The content comes from a sandbox; callers show it as text only
// (CLAUDE.md invariant 11).
func (s *Service) Diff(ctx context.Context, p db.Project, reqID string, max int) ([]byte, bool, error) {
	req, err := s.reviewable(ctx, p, reqID)
	if err != nil {
		return nil, false, err
	}
	var out []byte
	truncated := false
	err = s.Mirrors.With(ctx, p.ID, func(tx *gitmgr.Tx) error {
		signed, err := revParse(ctx, tx, "refs/wsm/signed/"+req.ID)
		if err != nil || signed != req.SignedTip {
			return errors.New("the re-signed commits of this request are gone or moved")
		}
		b, err := tx.Output(ctx, gitmgr.Cmd{Args: []string{"log", "--no-color", "--no-ext-diff", "--no-textconv",
			"--stat", "--patch", "--format=commit %H%nAuthor: %an <%ae>%nDate:   %ad%n%n%w(0,4,4)%B", signed, "--not", "--branches", "--tags"}}, max)
		if errors.Is(err, gitmgr.ErrOutputTooLarge) {
			truncated = true
			b, err = tx.Output(ctx, gitmgr.Cmd{Args: []string{"log", "--no-color", "--stat", "--format=commit %H%n%n%w(0,4,4)%s",
				signed, "--not", "--branches", "--tags"}}, max)
		}
		out = b
		return err
	})
	return out, truncated, err
}

// CodeBundle updates the mirror and writes a bundle of one branch to w: the
// code for a project's control room (plan §6.4, "Code erin"). The bundle
// is made into a temporary file with the mirror's lock held and streamed
// afterwards, so a slow reader does not hold the lock.
func (s *Service) CodeBundle(ctx context.Context, p db.Project, branch string, w io.Writer) (int64, error) {
	if !p.HasRepo() {
		return 0, ErrNoRepo
	}
	if err := gitmgr.ValidBranch(branch); err != nil {
		return 0, err
	}
	sealed, err := s.Store.DeployKeySealed(ctx, p.ID)
	if err != nil {
		return 0, err
	}
	key, err := s.Secrets.Open(sealed, []byte(p.ID))
	if err != nil {
		return 0, fmt.Errorf("deploy key of project %s: %w", p.Slug, err)
	}
	defer clear(key)
	var tmp string
	err = s.Mirrors.With(ctx, p.ID, func(tx *gitmgr.Tx) error {
		if err := tx.Update(ctx, gitmgr.Repo{ProjectID: p.ID, URL: p.RepoURL, Key: key}); err != nil {
			return fmt.Errorf("mirror update: %w", err)
		}
		if _, err := revParse(ctx, tx, "refs/heads/"+branch); err != nil {
			return ErrNoBranch
		}
		dir, err := tx.TempDir("code-")
		if err != nil {
			return err
		}
		tmp = dir
		f, err := os.OpenFile(filepath.Join(dir, "bundle"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		lw := &limitedWriter{w: f, max: s.Limits.MaxCodeBundle}
		err = tx.Git(ctx, gitmgr.Cmd{Stdout: lw, Args: []string{"bundle", "create", "--quiet", "-", "refs/heads/" + branch}})
		if lw.over {
			return ErrTooLarge
		}
		return err
	})
	if tmp != "" {
		defer os.RemoveAll(tmp)
	}
	if err != nil {
		return 0, err
	}
	f, err := os.Open(filepath.Join(tmp, "bundle"))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return io.Copy(w, f)
}

// Refusal tells the MCP that the agent can act on the message.
func (r refusal) Refusal() bool { return true }

// agentError turns the errors an agent can act on into refusals; others
// stay internal errors.
func agentError(err error) error {
	var r refusal
	switch {
	case err == nil || errors.As(err, &r):
		return err
	case errors.Is(err, ErrNoRepo), errors.Is(err, ErrNotConfigured), errors.Is(err, ErrBusy), errors.Is(err, ErrNotFound):
		return refusal{err.Error()}
	}
	return err
}

// sandbox loads a sandbox and its project by the sandbox's ID, which comes
// from its MCP token.
func (s *Service) sandbox(ctx context.Context, sandboxID string) (db.Project, db.Sandbox, error) {
	sb, err := s.Store.SandboxByID(ctx, sandboxID)
	if err != nil {
		return db.Project{}, sb, err
	}
	p, err := s.Store.ProjectByID(ctx, sb.ProjectID)
	return p, sb, err
}

// PushRequestForSandbox is PushRequest for the MCP tool push_request.
func (s *Service) PushRequestForSandbox(ctx context.Context, sandboxID, branch, repo string) (db.PushRequest, error) {
	p, sb, err := s.sandbox(ctx, sandboxID)
	if err != nil {
		return db.PushRequest{}, err
	}
	r, err := s.PushRequest(ctx, p, sb, branch, repo)
	return r, agentError(err)
}

// PushStatusForSandbox is Status for the MCP tool push_status.
func (s *Service) PushStatusForSandbox(ctx context.Context, sandboxID, requestID string) (db.PushRequest, error) {
	_, sb, err := s.sandbox(ctx, sandboxID)
	if err != nil {
		return db.PushRequest{}, err
	}
	r, err := s.Status(ctx, sb, requestID)
	return r, agentError(err)
}

// CodeBundleForProject is CodeBundle for the tenant API, which knows the
// project only by ID.
func (s *Service) CodeBundleForProject(ctx context.Context, projectID, branch string, w io.Writer) (int64, error) {
	p, err := s.Store.ProjectByID(ctx, projectID)
	if err != nil {
		return 0, err
	}
	return s.CodeBundle(ctx, p, branch, w)
}
