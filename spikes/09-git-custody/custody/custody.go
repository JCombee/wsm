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
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Request states. A push request ends in one of the final states, or waits
// for the owner in review.
const (
	StateRunning          = "running"
	StatePushed           = "pushed"
	StateUpToDate         = "up_to_date"
	StateReview           = "review"
	StateChangesRequested = "changes_requested"
	StateSuperseded       = "superseded"
	StateRefused          = "refused"
	StateFailed           = "failed"
)

// BranchPrefix is where agent work goes on the remote: agent/<sandbox>.
const BranchPrefix = "agent/"

// ProjectConfig is one project's custody setup.
type ProjectConfig struct {
	RemoteURL  string `json:"remote_url"`
	OwnerName  string `json:"owner_name"`
	OwnerEmail string `json:"owner_email"`
	// Sensitive replaces DefaultSensitive when it is set.
	Sensitive []string `json:"sensitive,omitempty"`
}

// Limits bound what a sandbox can make the manager do.
type Limits struct {
	MaxBundle      int64
	MaxCommits     int
	ExecTimeout    time.Duration
	RequestTimeout time.Duration
}

// DefaultLimits are the spike's limits (aangenomen in the brief).
var DefaultLimits = Limits{MaxBundle: 8 << 20, MaxCommits: 1000, ExecTimeout: 5 * time.Minute, RequestTimeout: 5 * time.Minute}

// Identity is a sandbox as wsm's database knows it. It comes only from the
// sandbox's MCP token (CLAUDE.md invariant 2).
type Identity struct {
	SandboxID string `json:"id"`
	Slug      string `json:"slug"`
	Pod       string `json:"pod_name"`
	Status    string `json:"status"`
	Project   string `json:"project"`
	LinuxUser string `json:"linux_user"`
}

var (
	sandboxIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	podPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	linuxUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	requestPattern   = regexp.MustCompile(`^pr-[0-9a-f]{12}$`)
)

// Check refuses identities with values that could not have come from wsm.
func (id Identity) Check() error {
	if !sandboxIDPattern.MatchString(id.SandboxID) || !slugPattern.MatchString(id.Slug) ||
		!podPattern.MatchString(id.Pod) || !slugPattern.MatchString(id.Project) || !linuxUserPattern.MatchString(id.LinuxUser) {
		return errors.New("identity has unexpected values")
	}
	return nil
}

// BundleSource takes a bundle out of a sandbox. It runs git inside the
// sandbox, as the agent's user, never on the host (invariant 3).
type BundleSource interface {
	Bundle(ctx context.Context, id Identity, dir, branch string, w io.Writer) error
}

// Request is one push request. Agents see a View of it.
type Request struct {
	ID        string    `json:"id"`
	SandboxID string    `json:"sandbox_id"`
	Slug      string    `json:"slug"`
	Project   string    `json:"project"`
	Branch    string    `json:"branch"`
	Repo      string    `json:"repo"`
	State     string    `json:"state"`
	Detail    string    `json:"detail"`
	Bundle    int64     `json:"bundle_bytes"`
	BundleSHA string    `json:"bundle_sha256,omitempty"`
	AgentTip  string    `json:"agent_tip,omitempty"`
	SignedTip string    `json:"signed_tip,omitempty"`
	Commits   int       `json:"commits"`
	Paths     int       `json:"paths"`
	Sensitive []string  `json:"sensitive,omitempty"`
	Symlinks  int       `json:"symlinks"`
	Remote    string    `json:"remote_branch"`
	Comment   string    `json:"comment,omitempty"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
	Millis    int64     `json:"millis"`
}

// View is what push_request and push_status return to the agent.
type View struct {
	Request   string   `json:"request"`
	State     string   `json:"state"`
	Detail    string   `json:"detail"`
	Branch    string   `json:"branch"`
	Remote    string   `json:"remote_branch"`
	AgentTip  string   `json:"agent_tip,omitempty"`
	SignedTip string   `json:"signed_tip,omitempty"`
	Commits   int      `json:"commits"`
	Sensitive []string `json:"sensitive,omitempty"`
	Comment   string   `json:"comment,omitempty"`
}

func (r *Request) View() View {
	return View{Request: r.ID, State: r.State, Detail: r.Detail, Branch: r.Branch, Remote: r.Remote,
		AgentTip: r.AgentTip, SignedTip: r.SignedTip, Commits: r.Commits, Sensitive: r.Sensitive, Comment: r.Comment}
}

// Project is one project's custody state: mirror, keys and requests.
type Project struct {
	Slug   string
	cfg    ProjectConfig
	owner  Owner
	policy Policy
	dir    string
	mirror string
	deploy *Key
	signer *Key
	// mu serializes everything that changes the mirror.
	mu sync.Mutex
}

// Service is the custody stand-in for the wsm core.
type Service struct {
	git      *Git
	source   BundleSource
	audit    *Audit
	log      *log.Logger
	limits   Limits
	projects map[string]*Project
	now      func() time.Time

	mu       sync.Mutex
	requests map[string]*Request
	running  map[string]bool
}

// NewService prepares each project's state directory and keys. The mirror
// is cloned on first use.
func NewService(stateDir string, projects map[string]ProjectConfig, g *Git, source BundleSource, audit *Audit, limits Limits, logger *log.Logger) (*Service, error) {
	if !safePath.MatchString(stateDir) {
		return nil, fmt.Errorf("unsafe state directory %q", stateDir)
	}
	s := &Service{git: g, source: source, audit: audit, log: logger, limits: limits, projects: map[string]*Project{},
		now: time.Now, requests: map[string]*Request{}, running: map[string]bool{}}
	for slug, cfg := range projects {
		if !slugPattern.MatchString(slug) {
			return nil, fmt.Errorf("project %q: invalid slug", slug)
		}
		if err := ValidRepoURL(cfg.RemoteURL); err != nil && !strings.HasPrefix(cfg.RemoteURL, "file:///") {
			return nil, fmt.Errorf("project %s: %w", slug, err)
		}
		owner := Owner{Name: cfg.OwnerName, Email: cfg.OwnerEmail}
		if err := owner.Check(); err != nil {
			return nil, fmt.Errorf("project %s: %w", slug, err)
		}
		pol := Policy{Patterns: DefaultSensitive}
		if len(cfg.Sensitive) > 0 {
			pol.Patterns = cfg.Sensitive
		}
		if err := pol.Check(); err != nil {
			return nil, fmt.Errorf("project %s: %w", slug, err)
		}
		dir := filepath.Join(stateDir, slug)
		for _, d := range []string{dir, filepath.Join(dir, "requests")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				return nil, err
			}
			if err := os.Chmod(d, 0o700); err != nil {
				return nil, err
			}
		}
		stale, _ := filepath.Glob(filepath.Join(dir, "key-*"))
		tmp, _ := filepath.Glob(filepath.Join(dir, "quarantine-*"))
		inc, _ := filepath.Glob(filepath.Join(dir, "incoming-*"))
		for _, d := range append(append(stale, tmp...), inc...) {
			os.RemoveAll(d)
		}
		deploy, err := LoadOrCreateKey(filepath.Join(dir, "deploy.seed"))
		if err != nil {
			return nil, err
		}
		signer, err := LoadOrCreateKey(filepath.Join(dir, "signing.seed"))
		if err != nil {
			return nil, err
		}
		p := &Project{Slug: slug, cfg: cfg, owner: owner, policy: pol, dir: dir, mirror: filepath.Join(dir, "mirror.git"), deploy: deploy, signer: signer}
		s.projects[slug] = p
		if err := s.loadRequests(p); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Project returns a project's custody state, or nil.
func (s *Service) Project(slug string) *Project { return s.projects[slug] }

// Keys returns the public keys: the deploy key for the remote's
// authorized_keys and the signing key for allowed_signers.
func (p *Project) Keys() (deploy, signing string) {
	return p.deploy.AuthorizedKey(), p.signer.AuthorizedKey()
}

// AllowedSigners is the allowed_signers line for git verify-commit.
func (p *Project) AllowedSigners() string {
	return p.owner.Email + ` namespaces="git" ` + p.signer.AuthorizedKey()
}

// WriteFingerprints writes the private keys' distinctive pieces to a 0600
// file for the credential scans on the host.
func (p *Project) WriteFingerprints() (string, error) {
	path := filepath.Join(p.dir, "fingerprints")
	data := strings.Join(append(p.deploy.Fingerprints(), p.signer.Fingerprints()...), "\n") + "\n"
	return path, os.WriteFile(path, []byte(data), 0o600)
}

// withKey writes the deploy key to a 0600 file in a fresh 0700 directory,
// calls fn with the ssh command and removes the key afterwards.
func (p *Project) withKey(fn func(ssh string) error) error {
	dir, err := os.MkdirTemp(p.dir, "key-")
	if err != nil {
		return fmt.Errorf("key directory: %w", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	keyFile := filepath.Join(dir, "id")
	if err := os.WriteFile(keyFile, p.deploy.OpenSSHPrivate("wsm-custody"), 0o600); err != nil {
		return fmt.Errorf("key file: %w", err)
	}
	known := filepath.Join(p.dir, "known_hosts")
	for _, f := range []string{keyFile, known} {
		if !safePath.MatchString(f) {
			return fmt.Errorf("unsafe path %q for ssh", f)
		}
	}
	return fn("ssh -F /dev/null -i " + keyFile + " -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=30" +
		" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=" + known)
}

// Update brings the mirror up to date with the remote's branches and tags.
// The first time it creates the mirror next to its final path and renames
// it, so a failed fetch leaves no half mirror. Refs under refs/wsm/ are
// custody's own and survive the prune.
func (s *Service) update(ctx context.Context, p *Project) error {
	return p.withKey(func(ssh string) error {
		target := p.mirror
		fresh := false
		if _, err := os.Stat(p.mirror); errors.Is(err, os.ErrNotExist) {
			target, fresh = p.mirror+".new", true
			os.RemoveAll(target)
			if err := s.git.Run(ctx, Cmd{Args: []string{"init", "--quiet", "--bare", "--", target}}); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		err := s.git.Run(ctx, Cmd{GitDir: target, SSH: ssh, Args: []string{"fetch", "--prune", "--quiet", "--no-tags",
			"--", p.cfg.RemoteURL, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"}})
		if err != nil {
			if fresh {
				os.RemoveAll(target)
			}
			return err
		}
		if fresh {
			return os.Rename(target, p.mirror)
		}
		return nil
	})
}

// UpdateMirror fetches the remote into the mirror and returns its branch
// and tag heads, for the owner's checks.
func (s *Service) UpdateMirror(ctx context.Context, project string) (map[string]string, error) {
	p := s.projects[project]
	if p == nil {
		return nil, ErrNoProject
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := s.update(ctx, p); err != nil {
		return nil, fmt.Errorf("mirror update: %w", err)
	}
	out, err := s.git.Output(ctx, Cmd{GitDir: p.mirror, Args: []string{"for-each-ref", "--format=%(objectname) %(refname)", "refs/heads/", "refs/tags/"}}, 1<<20)
	if err != nil {
		return nil, err
	}
	refs := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if oid, name, ok := strings.Cut(l, " "); ok && oidPattern.MatchString(oid) {
			refs[name] = oid
		}
	}
	return refs, nil
}

// CodeBundle updates the mirror and writes a bundle of one branch to w: the
// code for a project's control room (plan §6.4, "Code erin").
func (s *Service) CodeBundle(ctx context.Context, project, branch string, w io.Writer) error {
	p := s.projects[project]
	if p == nil {
		return ErrNoProject
	}
	if err := ValidBranch(branch); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := s.update(ctx, p); err != nil {
		return fmt.Errorf("mirror update: %w", err)
	}
	if _, err := s.revParse(ctx, p, "refs/heads/"+branch); err != nil {
		return ErrNoBranch
	}
	return s.git.Run(ctx, Cmd{GitDir: p.mirror, Stdout: w, Args: []string{"bundle", "create", "--quiet", "-", "refs/heads/" + branch}})
}

// Errors the callers map to answers.
var (
	ErrNoProject = errors.New("this project has no git custody")
	ErrNoBranch  = errors.New("no such branch")
	ErrBusy      = errors.New("a push request of this sandbox is still running")
	ErrNotFound  = errors.New("no such push request")
)

// refusal is a decision about the agent's input, not a failure of wsm.
type refusal struct{ msg string }

func (r refusal) Error() string { return r.msg }

func refuse(format string, args ...any) error { return refusal{fmt.Sprintf(format, args...)} }

func (s *Service) revParse(ctx context.Context, p *Project, ref string) (string, error) {
	out, err := s.git.Output(ctx, Cmd{GitDir: p.mirror, Args: []string{"rev-parse", "--verify", "--quiet", ref + "^{commit}"}}, 128)
	if err != nil {
		return "", err
	}
	oid := strings.TrimSpace(string(out))
	if !oidPattern.MatchString(oid) {
		return "", errors.New("rev-parse: unexpected output")
	}
	return oid, nil
}

func newRequestID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "pr-" + hex.EncodeToString(b[:])
}

// PushRequest handles an agent's push request synchronously: bundle out of
// the sandbox, quarantine, re-sign, policy, push or review. An error means
// the request was not taken (bad arguments, busy); every taken request
// comes back with its final state.
func (s *Service) PushRequest(ctx context.Context, id Identity, branch, repo string) (*Request, error) {
	if err := id.Check(); err != nil {
		return nil, err
	}
	p := s.projects[id.Project]
	if p == nil {
		return nil, ErrNoProject
	}
	if err := ValidBranch(branch); err != nil {
		return nil, err
	}
	if err := ValidRepoDir(repo); err != nil {
		return nil, err
	}
	now := s.now()
	req := &Request{ID: newRequestID(), SandboxID: id.SandboxID, Slug: id.Slug, Project: id.Project, Branch: branch, Repo: repo,
		State: StateRunning, Remote: BranchPrefix + id.Slug, Created: now, Updated: now}
	s.mu.Lock()
	if s.running[id.SandboxID] {
		s.mu.Unlock()
		return nil, ErrBusy
	}
	s.running[id.SandboxID] = true
	for _, old := range s.requests {
		if old.SandboxID == id.SandboxID && (old.State == StateReview || old.State == StateChangesRequested) {
			old.State, old.Detail, old.Updated = StateSuperseded, "a newer push request replaced this one ("+req.ID+")", now
			s.save(p, old)
		}
	}
	s.requests[req.ID] = req
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.running, id.SandboxID)
		s.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(ctx, s.limits.RequestTimeout)
	defer cancel()
	p.mu.Lock()
	state, detail := s.process(ctx, p, id, req)
	p.mu.Unlock()
	s.finish(p, req, state, detail)
	return req, nil
}

func (s *Service) finish(p *Project, req *Request, state, detail string) {
	s.mu.Lock()
	req.State, req.Detail = state, detail
	req.Updated = s.now()
	req.Millis = req.Updated.Sub(req.Created).Milliseconds()
	s.save(p, req)
	snapshot := *req
	s.mu.Unlock()
	if s.audit != nil {
		if err := s.audit.Log(Event{Actor: "custody", Kind: "push", Sandbox: req.SandboxID, Project: req.Project, Request: req.ID,
			Decision: state, Detail: clip(detail, 300), Args: map[string]string{
				"branch": snapshot.Branch, "remote": snapshot.Remote, "agent_tip": snapshot.AgentTip, "signed_tip": snapshot.SignedTip,
				"commits": strconv.Itoa(snapshot.Commits), "bundle_bytes": strconv.FormatInt(snapshot.Bundle, 10),
				"sensitive": strings.Join(snapshot.Sensitive, ","), "millis": strconv.FormatInt(snapshot.Millis, 10)}}); err != nil {
			s.log.Printf("audit: %v", err)
		}
	}
}

// process runs one push request with the project's lock held and returns
// its state and detail.
func (s *Service) process(ctx context.Context, p *Project, id Identity, req *Request) (string, string) {
	fail := func(err error) (string, string) {
		var r refusal
		if errors.As(err, &r) {
			return StateRefused, r.msg
		}
		return StateFailed, err.Error()
	}
	if err := s.update(ctx, p); err != nil {
		return fail(fmt.Errorf("mirror update: %w", err))
	}
	file := filepath.Join(p.dir, "incoming-"+req.ID+".bundle")
	defer os.Remove(file)
	size, sum, err := s.fetchBundle(ctx, id, req, file)
	req.Bundle, req.BundleSHA = size, sum
	if err != nil {
		return fail(err)
	}
	tip, err := s.intake(ctx, p, file, req.Branch, req.ID)
	if err != nil {
		return fail(err)
	}
	req.AgentTip = tip
	signed, err := s.resign(ctx, p, tip)
	if err != nil {
		return fail(err)
	}
	req.SignedTip = signed
	if err := s.git.Run(ctx, Cmd{GitDir: p.mirror, Args: []string{"update-ref", "refs/wsm/signed/" + req.ID, signed}}); err != nil {
		return fail(err)
	}
	current, _ := s.revParse(ctx, p, "refs/heads/"+req.Remote)
	newCommits, err := s.revList(ctx, p, signed)
	if err != nil {
		return fail(err)
	}
	req.Commits = len(newCommits)
	if signed == current {
		return StateUpToDate, req.Remote + " already has these commits"
	}
	changes, err := s.changes(ctx, p, newCommits)
	if err != nil {
		return fail(err)
	}
	v := p.policy.Classify(changes)
	req.Paths, req.Sensitive, req.Symlinks = v.Paths, v.Sensitive, v.Symlinks
	if len(v.Sensitive) > 0 {
		return StateReview, fmt.Sprintf("%d sensitive path(s) need the owner's approval in wsm", len(v.Sensitive))
	}
	if err := s.push(ctx, p, signed, req.Remote, current); err != nil {
		return fail(err)
	}
	return StatePushed, fmt.Sprintf("pushed %d re-signed commit(s) to %s", req.Commits, req.Remote)
}

// fetchBundle streams the sandbox's bundle into a 0600 file, at most
// MaxBundle bytes, and returns its size and sha256.
func (s *Service) fetchBundle(ctx context.Context, id Identity, req *Request, file string) (int64, string, error) {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	lw := &limitedWriter{w: io.MultiWriter(f, h), max: s.limits.MaxBundle}
	ectx, cancel := context.WithTimeout(ctx, s.limits.ExecTimeout)
	defer cancel()
	dir := "/workspace"
	if req.Repo != "" {
		dir += "/" + req.Repo
	}
	err = s.source.Bundle(ectx, id, dir, req.Branch, lw)
	sum := hex.EncodeToString(h.Sum(nil))
	// The source may report the cut-off stream as its own error (git's
	// pack-objects dies on the closed pipe), so the writer decides.
	if lw.over || errors.Is(err, ErrTooLarge) {
		return lw.n, sum, refuse("the bundle exceeds %d bytes", s.limits.MaxBundle)
	}
	if err != nil {
		return lw.n, sum, refuse("taking the bundle out of the sandbox failed: %s", Sanitize(clip(err.Error(), 600)))
	}
	if err := f.Sync(); err != nil {
		return lw.n, sum, err
	}
	return lw.n, sum, nil
}

// intake checks a bundle and moves its objects into the mirror under
// refs/wsm/quarantine/<request>. The pack goes through index-pack --strict
// in a temporary object directory, with the mirror as alternate: git's
// fsck checks run on every object, and nothing reaches the mirror unless
// all of them pass. (git fetch from a bundle runs no fsck in git 2.43.)
func (s *Service) intake(ctx context.Context, p *Project, file, branch, reqID string) (string, error) {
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
		return "", refuse("bundle carries %s, not refs/heads/%s", Sanitize(h.Refs[0].Name), branch)
	}
	for _, oid := range h.Prereqs {
		if err := s.git.Run(ctx, Cmd{GitDir: p.mirror, Args: []string{"cat-file", "-e", oid + "^{commit}"}}); err != nil {
			return "", refuse("bundle needs commit %s, which the mirror does not have", oid)
		}
	}
	tmp, err := os.MkdirTemp(p.dir, "quarantine-")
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
	env := []string{"GIT_OBJECT_DIRECTORY=" + tmp, "GIT_ALTERNATE_OBJECT_DIRECTORIES=" + filepath.Join(p.mirror, "objects")}
	err = s.git.Run(ctx, Cmd{GitDir: p.mirror, Env: env, Stdin: f, Stdout: io.Discard,
		Args: []string{"index-pack", "--stdin", "--strict", "--fix-thin", "--max-input-size=" + strconv.FormatInt(s.limits.MaxBundle, 10)}})
	if err != nil {
		return "", refuse("the bundle failed git's object checks: %s", clip(err.Error(), 600))
	}
	tip := h.Refs[0].OID
	out, err := s.git.Output(ctx, Cmd{GitDir: p.mirror, Env: env, Args: []string{"cat-file", "-t", tip}}, 64)
	if err != nil || strings.TrimSpace(string(out)) != "commit" {
		return "", refuse("the bundle's ref does not point at a commit")
	}
	if err := migrateObjects(tmp, filepath.Join(p.mirror, "objects")); err != nil {
		return "", fmt.Errorf("move objects into the mirror: %w", err)
	}
	if err := s.git.Run(ctx, Cmd{GitDir: p.mirror, Args: []string{"update-ref", "refs/wsm/quarantine/" + reqID, tip}}); err != nil {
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

// revList lists the commits reachable from tip that are not on the
// remote's branches or tags, parents first.
func (s *Service) revList(ctx context.Context, p *Project, tip string) ([]string, error) {
	max := s.limits.MaxCommits
	out, err := s.git.Output(ctx, Cmd{GitDir: p.mirror, Args: []string{"rev-list", "--reverse", "--topo-order", tip, "--not", "--branches", "--tags"}}, (max+1)*41)
	if err != nil {
		if strings.Contains(err.Error(), "output exceeds") {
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
func (s *Service) resign(ctx context.Context, p *Project, tip string) (string, error) {
	commits, err := s.revList(ctx, p, tip)
	if err != nil {
		return "", err
	}
	if len(commits) == 0 {
		return tip, nil
	}
	raws, err := s.catCommits(ctx, p, commits)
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
		payload := parsed.Rewrite(parents, p.owner)
		obj, err := AddSignature(payload, p.signer.SignSSHSIG(sigNamespace, payload))
		if err != nil {
			return "", err
		}
		out, err := s.git.Output(ctx, Cmd{GitDir: p.mirror, Stdin: strings.NewReader(string(obj)),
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
func (s *Service) catCommits(ctx context.Context, p *Project, commits []string) (map[string][]byte, error) {
	pr, pw := io.Pipe()
	errc := make(chan error, 1)
	go func() {
		errc <- s.git.Run(ctx, Cmd{GitDir: p.mirror, Stdin: strings.NewReader(strings.Join(commits, "\n") + "\n"), Stdout: pw,
			Args: []string{"cat-file", "--batch"}})
		pw.Close()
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
			readErr = refuse("object %s is not a commit", Sanitize(clip(strings.TrimSpace(line), 60)))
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
	io.Copy(io.Discard, br)
	if err := <-errc; err != nil && readErr == nil {
		readErr = err
	}
	if readErr != nil {
		return nil, readErr
	}
	return out, nil
}

// changes lists what the new commits change, against every parent.
func (s *Service) changes(ctx context.Context, p *Project, commits []string) ([]Change, error) {
	var all []Change
	for _, c := range commits {
		out, err := s.git.Output(ctx, Cmd{GitDir: p.mirror, Args: []string{"diff-tree", "-r", "-z", "--raw", "--no-commit-id", "--no-renames", "-m", "--root", c}}, 16<<20)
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
func (s *Service) push(ctx context.Context, p *Project, signed, remote, current string) error {
	if !strings.HasPrefix(remote, BranchPrefix) || ValidBranch(remote) != nil {
		return fmt.Errorf("refusing to push to %q", remote)
	}
	ref := "refs/heads/" + remote
	err := p.withKey(func(ssh string) error {
		return s.git.Run(ctx, Cmd{GitDir: p.mirror, SSH: ssh, Args: []string{"push", "--quiet", "--force-with-lease=" + ref + ":" + current,
			"--", p.cfg.RemoteURL, signed + ":" + ref}})
	})
	if err != nil {
		return err
	}
	return s.git.Run(ctx, Cmd{GitDir: p.mirror, Args: []string{"update-ref", ref, signed}})
}

// Approve pushes a request that waits for review. It stands in for the
// owner's approval in the dashboard, with step-up, which is P5's.
func (s *Service) Approve(ctx context.Context, reqID, actor string) (*Request, error) {
	req, p, err := s.reviewable(reqID)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	state, detail := StatePushed, ""
	err = s.update(ctx, p)
	var current string
	if err == nil {
		current, _ = s.revParse(ctx, p, "refs/heads/"+req.Remote)
		var signed string
		signed, err = s.revParse(ctx, p, "refs/wsm/signed/"+req.ID)
		if err == nil && signed != req.SignedTip {
			err = errors.New("the signed ref moved")
		}
		if err == nil {
			err = s.push(ctx, p, req.SignedTip, req.Remote, current)
		}
	}
	p.mu.Unlock()
	if err != nil {
		state, detail = StateFailed, err.Error()
	} else {
		detail = fmt.Sprintf("approved by the owner; pushed %d re-signed commit(s) to %s", req.Commits, req.Remote)
	}
	s.finish(p, req, state, detail)
	s.adminEvent(actor, "approve", req, state)
	return req, nil
}

// RequestChanges sends a review back to the agent with a comment, which
// push_status shows.
func (s *Service) RequestChanges(reqID, comment, actor string) (*Request, error) {
	req, p, err := s.reviewable(reqID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	req.Comment = clip(Sanitize(comment), 2000)
	s.mu.Unlock()
	s.finish(p, req, StateChangesRequested, "the owner asked for changes")
	s.adminEvent(actor, "changes", req, StateChangesRequested)
	return req, nil
}

func (s *Service) adminEvent(actor, action string, req *Request, state string) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Log(Event{Actor: actor, Kind: "admin", Tool: action, Sandbox: req.SandboxID, Project: req.Project,
		Request: req.ID, Decision: state}); err != nil {
		s.log.Printf("audit: %v", err)
	}
}

func (s *Service) reviewable(reqID string) (*Request, *Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req := s.requests[reqID]
	if req == nil {
		return nil, nil, ErrNotFound
	}
	if req.State != StateReview {
		return nil, nil, fmt.Errorf("request %s is %s, not %s", req.ID, req.State, StateReview)
	}
	return req, s.projects[req.Project], nil
}

// Status returns a request of the caller's sandbox: the given one, or the
// latest. Another sandbox's request is as unknown as a random ID.
func (s *Service) Status(id Identity, reqID string) (*Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if reqID != "" {
		if !requestPattern.MatchString(reqID) {
			return nil, ErrNotFound
		}
		req := s.requests[reqID]
		if req == nil || req.SandboxID != id.SandboxID {
			return nil, ErrNotFound
		}
		c := *req
		return &c, nil
	}
	var latest *Request
	for _, r := range s.requests {
		if r.SandboxID == id.SandboxID && (latest == nil || r.Created.After(latest.Created)) {
			latest = r
		}
	}
	if latest == nil {
		return nil, ErrNotFound
	}
	c := *latest
	return &c, nil
}

// Requests lists all requests, newest first, for the admin socket.
func (s *Service) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Request, 0, len(s.requests))
	for _, r := range s.requests {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// save writes a request to its 0600 file. Callers hold s.mu.
func (s *Service) save(p *Project, r *Request) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err == nil {
		err = os.WriteFile(filepath.Join(p.dir, "requests", r.ID+".json"), data, 0o600)
	}
	if err != nil && s.log != nil {
		s.log.Printf("save request %s: %v", r.ID, err)
	}
}

func (s *Service) loadRequests(p *Project) error {
	files, _ := filepath.Glob(filepath.Join(p.dir, "requests", "pr-*.json"))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var r Request
		if err := json.Unmarshal(data, &r); err != nil || !requestPattern.MatchString(r.ID) {
			continue
		}
		if r.State == StateRunning {
			r.State, r.Detail = StateFailed, "custody restarted while this request ran"
		}
		s.requests[r.ID] = &r
	}
	return nil
}
