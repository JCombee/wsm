// Package sandbox manages the life cycle of projects and their sandboxes:
// the project user (through wsm-helper), and per sandbox a rootless pod
// with a hardened workspace container (plan section 3.4).
package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/JCombee/wsm/internal/auth"
	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/fsproto"
	"github.com/JCombee/wsm/internal/gitmgr"
	"github.com/JCombee/wsm/internal/mcptoken"
	"github.com/JCombee/wsm/internal/podman"
	"github.com/JCombee/wsm/internal/secret"
)

// The user and group the workspace runs as inside the container. The pod's
// keep-id user namespace maps them to the project user on the host.
const (
	ContainerUID = 1000
	ContainerGID = 1000
)

// Mount points in the workspace container.
const (
	WorkspaceDir = "/workspace"
	HomeDir      = "/home/agent"
)

// cpuPeriod is the CFS period for the CPU limit, in microseconds.
const cpuPeriod = 100000

// stopTimeout is how long a stopping container gets before it is killed.
const stopTimeout = 10 * time.Second

// imageTimeout bounds one image pull or build. The project user's Podman
// runs it, so it must not hold the manager forever.
const imageTimeout = 30 * time.Minute

// Limits for project settings.
const (
	MinCPUMillis = 100
	MaxCPUMillis = 64000
	MinMemBytes  = 64 << 20
	MaxMemBytes  = 256 << 30
	MinPids      = 64
	MaxPids      = 65536
)

// Defaults for project settings.
const (
	DefaultCPUMillis = 2000
	DefaultMemBytes  = 2 << 30
	DefaultPids      = 1024
)

var (
	slugPattern  = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$`)
	imagePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,254}$`)
)

// ErrInvalid marks invalid input from the API. It is db.ErrInvalid, so
// the store's own checks map to the same error.
var ErrInvalid = db.ErrInvalid

// ErrState marks an operation that the sandbox's state does not allow.
var ErrState = errors.New("not allowed in this state")

// ErrCeiling marks a request beyond the project's ceiling: limits above
// the project's, or a tenant sandbox beyond max_sandboxes (ADR 0020).
var ErrCeiling = errors.New("beyond the project's ceiling")

// PodName returns the pod name of a sandbox.
func PodName(sandboxID string) string { return "sbx-" + sandboxID }

// WorkContainer returns the name of a sandbox's workspace container.
func WorkContainer(sandboxID string) string { return "sbx-" + sandboxID + "-work" }

// CodeVolume returns the name of a sandbox's /workspace volume.
func CodeVolume(sandboxID string) string { return "sbx-" + sandboxID + "-code" }

// HomeVolume returns the name of a project's shared /home/agent volume.
func HomeVolume(projectID string) string { return "proj-" + projectID + "-home" }

// ProjectImage returns the image a project's sandboxes run. For a registry
// project that is its image reference. For a Containerfile project it is
// localhost/wsm-<project id>:<first 12 hex characters of the SHA-256 of the
// Containerfile>, so a changed Containerfile gets a new tag (ADR 0008).
func ProjectImage(p db.Project) string {
	if p.ImageSource != db.ImageSourceContainerfile {
		return p.ImageRef
	}
	sum := sha256.Sum256([]byte(p.Containerfile))
	return "localhost/wsm-" + p.ID + ":" + hex.EncodeToString(sum[:])[:12]
}

// UserAdmin creates and removes project users; wsm-helper does the work.
type UserAdmin interface {
	CreateProjectUser(ctx context.Context, uid int) error
	DeleteProjectUser(ctx context.Context, uid int) error
}

// Mirrors keeps the projects' git mirrors on the host (gitmgr.Mirrors).
type Mirrors interface {
	Update(ctx context.Context, r gitmgr.Repo) error
	Bundle(ctx context.Context, projectID, branch string, w io.Writer) error
	Remove(projectID string) error
}

// Manager runs project and sandbox operations. Operations that change
// state run one at a time.
type Manager struct {
	Store *db.Store
	Users UserAdmin
	// Podman returns a client for the Podman socket of a project UID.
	Podman func(uid int) *podman.Client
	// Secrets seals deploy keys at rest (ADR 0009). Projects with a
	// repository need it.
	Secrets *secret.Box
	// Mirrors holds the git mirrors of projects with a repository.
	Mirrors Mirrors
	// Grants revokes a sandbox's service grants when it is deleted
	// (CLAUDE.md invariant 7). Nil means there are none.
	Grants Grants
	// ControlRoomUsers creates and removes control-room users; nil means
	// projects cannot have a control room (ADR 0020).
	ControlRoomUsers ControlRoomUsers
	// ControlRoomPods runs the pods of control rooms and applies their
	// egress; nil means control rooms get no pod (ADR 0023).
	ControlRoomPods ControlRoomPods
	// Boards reaches the board of the control room with a UID; nil means
	// the real one on 127.0.0.1 (controlroom.Board).
	Boards func(uid int) ControlRoomBoard
	// BoardPoll is how often ProvisionControlRoom asks a board that is not
	// ready yet; zero means every 5 seconds.
	BoardPoll time.Duration
	// Tenants opens and closes the tenant sockets of control rooms; nil
	// means no tenant API.
	Tenants TenantSockets
	// Host holds host settings that end up in every sandbox.
	Host Host
	Logf func(format string, args ...any)

	mu sync.Mutex
}

// Host holds the host settings sandboxes depend on.
type Host struct {
	// PreviewDomain is the domain of preview hosts (ADR 0017); empty
	// means no previews and no WSM_PREVIEW_URL.
	PreviewDomain string
	// HelperDir is the host directory with wsm-fs, mounted read-only at
	// fsproto.Dir; empty means no file helper.
	HelperDir string
	// BoardDomain and HookDomain are the domains of the front door's
	// board and webhook hosts (ADR 0028); empty means none.
	BoardDomain string
	HookDomain  string
}

// PodHosts returns the public host names of a project's control room
// behind the front door.
func (h Host) PodHosts(projectSlug string) controlroom.PodHosts {
	var hosts controlroom.PodHosts
	if b, ok := auth.ProjectHost(projectSlug, h.BoardDomain); ok {
		hosts.Board = b
	}
	if k, ok := auth.ProjectHost(projectSlug, h.HookDomain); ok {
		hosts.Hook = k
	}
	return hosts
}

// DefaultHelperDir is where install.sh puts wsm-fs.
const DefaultHelperDir = "/usr/local/lib/wsm/bin"

// PreviewURL returns the preview URL of a sandbox, or "" when it has none.
func (h Host) PreviewURL(p db.Project, sb db.Sandbox) string {
	if p.AppPort == 0 {
		return ""
	}
	host, ok := auth.PreviewHost(sb.Slug, p.Slug, h.PreviewDomain)
	if !ok {
		return ""
	}
	return "https://" + host + "/"
}

// Grants is the part of the broker that revokes service grants.
type Grants interface {
	RevokeSandbox(ctx context.Context, sandboxID string) error
}

func (m *Manager) logf(format string, args ...any) {
	if m.Logf != nil {
		m.Logf(format, args...)
	}
}

// ProjectSpec is the input for a new project. It has exactly one image
// source: a registry image in ImageRef, or a Containerfile.
type ProjectSpec struct {
	Slug          string
	Name          string
	ImageRef      string
	Containerfile string
	CPUMillis     int64
	MemBytes      int64
	PidsLimit     int64
	// RepoURL is an SSH repository, optional. BaseBranch defaults to
	// gitmgr.DefaultBranch and needs a RepoURL.
	RepoURL    string
	BaseBranch string
	// AppPort is the port the app listens on in the pod, for the preview;
	// 0 means no preview.
	AppPort int
}

// ValidSlug reports whether s is a valid project or sandbox slug.
func ValidSlug(s string) bool { return slugPattern.MatchString(s) }

// ValidImageRef reports whether s is an acceptable registry image
// reference, the check CreateProject makes.
func ValidImageRef(s string) bool { return imagePattern.MatchString(s) }

func (s *ProjectSpec) validate() error {
	if s.CPUMillis == 0 {
		s.CPUMillis = DefaultCPUMillis
	}
	if s.MemBytes == 0 {
		s.MemBytes = DefaultMemBytes
	}
	if s.PidsLimit == 0 {
		s.PidsLimit = DefaultPids
	}
	if s.Name == "" {
		s.Name = s.Slug
	}
	switch {
	case !ValidSlug(s.Slug):
		return fmt.Errorf("%w: slug %q: use 1-32 lowercase letters, digits and dashes, starting with a letter", ErrInvalid, s.Slug)
	case len(s.Name) > 100:
		return fmt.Errorf("%w: name is longer than 100 bytes", ErrInvalid)
	case s.ImageRef != "" && s.Containerfile != "":
		return fmt.Errorf("%w: give an image or a containerfile, not both", ErrInvalid)
	case s.ImageRef == "" && s.Containerfile == "":
		return fmt.Errorf("%w: give an image or a containerfile", ErrInvalid)
	case s.Containerfile == "" && !imagePattern.MatchString(s.ImageRef):
		return fmt.Errorf("%w: image %q", ErrInvalid, s.ImageRef)
	case s.CPUMillis < MinCPUMillis || s.CPUMillis > MaxCPUMillis:
		return fmt.Errorf("%w: cpu %d millicores is outside %d-%d", ErrInvalid, s.CPUMillis, MinCPUMillis, MaxCPUMillis)
	case s.MemBytes < MinMemBytes || s.MemBytes > MaxMemBytes:
		return fmt.Errorf("%w: memory %d bytes is outside %d-%d", ErrInvalid, s.MemBytes, int64(MinMemBytes), int64(MaxMemBytes))
	case s.PidsLimit < MinPids || s.PidsLimit > MaxPids:
		return fmt.Errorf("%w: pids %d is outside %d-%d", ErrInvalid, s.PidsLimit, MinPids, MaxPids)
	case s.AppPort < 0 || s.AppPort > 65535:
		return fmt.Errorf("%w: app port %d is outside 1-65535", ErrInvalid, s.AppPort)
	}
	for _, r := range s.Name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: name contains control characters", ErrInvalid)
		}
	}
	if s.RepoURL == "" {
		if s.BaseBranch != "" {
			return fmt.Errorf("%w: a branch needs a repository", ErrInvalid)
		}
	} else {
		if s.BaseBranch == "" {
			s.BaseBranch = gitmgr.DefaultBranch
		}
		if err := gitmgr.ValidRepoURL(s.RepoURL); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if err := gitmgr.ValidBranch(s.BaseBranch); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	}
	if s.Containerfile != "" {
		return db.ValidContainerfile(s.Containerfile)
	}
	return nil
}

// SandboxBranch returns the branch a sandbox works on.
func SandboxBranch(sandboxSlug string) string { return "agent/" + sandboxSlug }

// imageSource returns the database's image source for the spec.
func (s *ProjectSpec) imageSource() string {
	if s.Containerfile != "" {
		return db.ImageSourceContainerfile
	}
	return db.ImageSourceRegistry
}

// job records an operation in the jobs table.
func (m *Manager) job(ctx context.Context, typ, ref string, fn func() error) error {
	id, jerr := m.Store.StartJob(ctx, typ, ref)
	if jerr != nil {
		m.logf("record job %s %s: %v", typ, ref, jerr)
	}
	err := fn()
	if jerr == nil {
		// The job outcome is recorded even when the request was cancelled.
		if ferr := m.Store.FinishJob(context.WithoutCancel(ctx), id, err); ferr != nil {
			m.logf("finish job %s %s: %v", typ, ref, ferr)
		}
	}
	return err
}

// CreateProject stores a project and creates its Linux user. When the user
// cannot be created, the project is rolled back. A project with a
// repository gets a new deploy key; wsm does not contact the repository
// until the first sandbox starts.
func (m *Manager) CreateProject(ctx context.Context, spec ProjectSpec, userName func(uid int) string) (db.Project, error) {
	if err := spec.validate(); err != nil {
		return db.Project{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := db.Project{
		Slug: spec.Slug, Name: spec.Name, ImageSource: spec.imageSource(),
		ImageRef: spec.ImageRef, Containerfile: spec.Containerfile,
		CPUMillis: spec.CPUMillis, MemBytes: spec.MemBytes, PidsLimit: spec.PidsLimit,
		AppPort: spec.AppPort,
	}
	if spec.RepoURL != "" {
		if err := m.newDeployKey(&p, spec); err != nil {
			return db.Project{}, err
		}
	}
	if err := m.Store.CreateProject(ctx, &p, userName); err != nil {
		return p, err
	}
	err := m.job(ctx, "project.create", p.ID, func() error {
		return m.Users.CreateProjectUser(ctx, p.LinuxUID)
	})
	if err != nil {
		bg := context.WithoutCancel(ctx)
		if derr := m.Users.DeleteProjectUser(bg, p.LinuxUID); derr != nil {
			m.logf("roll back user of project %s: %v", p.Slug, derr)
		}
		if derr := m.Store.DeleteProject(bg, p.ID); derr != nil {
			m.logf("roll back project %s: %v", p.Slug, derr)
		}
		return p, fmt.Errorf("create project %s: %w", p.Slug, err)
	}
	m.logf("project %s created with uid %d", p.Slug, p.LinuxUID)
	return p, nil
}

// newDeployKey gives p a fresh ID and a deploy key sealed for that ID.
func (m *Manager) newDeployKey(p *db.Project, spec ProjectSpec) error {
	if m.Secrets == nil {
		return errors.New("no secret key: cannot store a deploy key")
	}
	id, err := db.NewID()
	if err != nil {
		return err
	}
	key, err := gitmgr.NewDeployKey("wsm-" + spec.Slug)
	if err != nil {
		return err
	}
	sealed, err := m.Secrets.Seal(key.Private, []byte(id))
	clear(key.Private)
	if err != nil {
		return fmt.Errorf("seal deploy key: %w", err)
	}
	p.ID, p.RepoURL, p.BaseBranch = id, spec.RepoURL, spec.BaseBranch
	p.DeployKeyPub, p.DeployKeySealed = key.Public, sealed
	return nil
}

// DeployKey returns the public deploy key of a project, which the owner
// adds to the repository. The private key never leaves the manager.
func (m *Manager) DeployKey(ctx context.Context, projectSlug string) (string, error) {
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return "", err
	}
	if !p.HasRepo() {
		return "", fmt.Errorf("project %s has no repository: %w", projectSlug, db.ErrNotFound)
	}
	return p.DeployKeyPub, nil
}

// DeleteProject removes every sandbox of the project, its Podman state, its
// Linux user and its files, then the project itself.
func (m *Manager) DeleteProject(ctx context.Context, slug string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, slug)
	if err != nil {
		return err
	}
	return m.job(ctx, "project.delete", p.ID, func() error {
		// The control room goes first, so it cannot make new sandboxes
		// while the project's are removed.
		if err := m.removeControlRoom(ctx, p); err != nil && !errors.Is(err, db.ErrNotFound) {
			return fmt.Errorf("delete project %s: %w", p.Slug, err)
		}
		sbs, err := m.Store.Sandboxes(ctx, p.ID)
		if err != nil {
			return err
		}
		pc := m.Podman(p.LinuxUID)
		defer pc.Close()
		// Podman errors are logged, not fatal: deleting the user below
		// resets the user's Podman and removes its storage anyway. A
		// failed revocation stops the delete before the user goes.
		for _, sb := range sbs {
			if err := m.Store.ClearMCPToken(ctx, sb.ID); err != nil {
				return fmt.Errorf("delete project %s: %w", p.Slug, err)
			}
			if err := m.removePodman(ctx, pc, sb); err != nil {
				m.logf("delete project %s: sandbox %s: %v", p.Slug, sb.Slug, err)
			}
			if err := m.revokeGrants(ctx, sb); err != nil {
				return fmt.Errorf("delete project %s: %w", p.Slug, err)
			}
		}
		if err := pc.VolumeRemove(ctx, HomeVolume(p.ID)); err != nil {
			m.logf("delete project %s: home volume: %v", p.Slug, err)
		}
		if err := m.Users.DeleteProjectUser(ctx, p.LinuxUID); err != nil {
			return fmt.Errorf("delete project %s: %w", p.Slug, err)
		}
		if p.HasRepo() && m.Mirrors != nil {
			if err := m.Mirrors.Remove(p.ID); err != nil {
				return fmt.Errorf("delete project %s: %w", p.Slug, err)
			}
		}
		for _, sb := range sbs {
			if err := m.Store.DeleteSandbox(ctx, sb.ID); err != nil {
				return err
			}
		}
		if err := m.Store.DeleteProject(ctx, p.ID); err != nil {
			return err
		}
		m.logf("project %s deleted", p.Slug)
		return nil
	})
}

// Projects lists all projects.
func (m *Manager) Projects(ctx context.Context) ([]db.Project, error) {
	return m.Store.Projects(ctx)
}

// Sandboxes lists the sandboxes of a project, or of all projects when
// projectSlug is empty.
func (m *Manager) Sandboxes(ctx context.Context, projectSlug string) ([]db.Sandbox, error) {
	if projectSlug == "" {
		return m.Store.Sandboxes(ctx, "")
	}
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return nil, err
	}
	return m.Store.Sandboxes(ctx, p.ID)
}

// Lookup returns a project and one of its sandboxes by slug.
func (m *Manager) Lookup(ctx context.Context, projectSlug, sandboxSlug string) (db.Project, db.Sandbox, error) {
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return p, db.Sandbox{}, err
	}
	sb, err := m.Store.SandboxBySlug(ctx, p.ID, sandboxSlug)
	return p, sb, err
}

// workCommand returns the command for the workspace container: the image's
// own CMD, or "sleep infinity" when the image has neither CMD nor
// ENTRYPOINT (plan section 3.4).
func workCommand(cfg podman.ImageConfig) []string {
	if len(cfg.Cmd) == 0 && len(cfg.Entrypoint) == 0 {
		return []string{"sleep", "infinity"}
	}
	return nil
}

// WorkSpec returns the workspace container for a sandbox, with the
// hardening of CLAUDE.md invariant 9. The only volumes are the sandbox's
// code volume and the project's home volume; there are no host mounts.
// mcpToken is the sandbox's MCP bearer token; the environment is the only
// place it is kept (ADR 0012). The one host path is the read-only wsm-fs
// helper, when h.HelperDir is set (CLAUDE.md invariant 1).
func WorkSpec(p db.Project, sb db.Sandbox, cmd []string, mcpToken string, h Host) podman.ContainerSpec {
	var mounts []podman.Mount
	if h.HelperDir != "" {
		mounts = []podman.Mount{podman.HelperMount(h.HelperDir, fsproto.Dir)}
	}
	cpu, mem, pids := EffectiveLimits(p, sb)
	return podman.ContainerSpec{
		Name:            WorkContainer(sb.ID),
		Image:           ProjectImage(p),
		Pod:             PodName(sb.ID),
		Labels:          labels(p, sb),
		User:            strconv.Itoa(ContainerUID) + ":" + strconv.Itoa(ContainerGID),
		Command:         cmd,
		Env:             workEnv(p, sb, mcpToken, h.PreviewURL(p, sb)),
		WorkDir:         WorkspaceDir,
		Init:            true,
		CapDrop:         []string{"ALL"},
		NoNewPrivileges: true,
		Resources: &podman.Resources{
			CPU:    &podman.CPULimit{Quota: cpu * cpuPeriod / 1000, Period: cpuPeriod},
			Memory: &podman.MemoryLimit{Limit: mem},
			Pids:   &podman.PidsLimit{Limit: pids},
		},
		Volumes: []podman.NamedVolume{
			{Name: CodeVolume(sb.ID), Dest: WorkspaceDir},
			{Name: HomeVolume(p.ID), Dest: HomeDir},
		},
		Mounts: mounts,
	}
}

// Limits returns the limits a sandbox runs with: its own where it has
// them, otherwise the project's.
func Limits(p db.Project, sb db.Sandbox) (cpuMillis, memBytes, pids int64) {
	cpuMillis, memBytes, pids = p.CPUMillis, p.MemBytes, p.PidsLimit
	if sb.CPUMillis > 0 {
		cpuMillis = sb.CPUMillis
	}
	if sb.MemBytes > 0 {
		memBytes = sb.MemBytes
	}
	if sb.PidsLimit > 0 {
		pids = sb.PidsLimit
	}
	return cpuMillis, memBytes, pids
}

// workEnv is the workspace container's environment (plan section 3.4).
func workEnv(p db.Project, sb db.Sandbox, mcpToken, previewURL string) map[string]string {
	env := map[string]string{
		"WSM_PROJECT": p.Slug,
		"WSM_SANDBOX": sb.Slug,
		"HOME":        HomeDir,
	}
	if sb.Branch != "" {
		env["WSM_BRANCH"] = sb.Branch
	}
	if previewURL != "" {
		env["WSM_PREVIEW_URL"] = previewURL
	}
	if mcpToken != "" {
		env["WSM_MCP_URL"] = mcptoken.URL(sb.ID)
		env["WSM_MCP_TOKEN"] = mcpToken
	}
	return env
}

// PodSpec returns the pod for a sandbox: pasta networking and a keep-id
// user namespace at pod level that maps ContainerUID to the project user.
// A sandbox with a host port publishes the project's app port there, on
// 127.0.0.1 only (plan section 3.3).
func PodSpec(p db.Project, sb db.Sandbox) podman.PodSpec {
	spec := podman.PodSpec{
		Name:     PodName(sb.ID),
		Labels:   labels(p, sb),
		Userns:   &podman.Namespace{Mode: "keep-id", Value: fmt.Sprintf("uid=%d,gid=%d", ContainerUID, ContainerGID)},
		Netns:    &podman.Namespace{Mode: "pasta"},
		Hostname: sb.Slug,
	}
	if p.AppPort > 0 && sb.HostPort > 0 {
		spec.PortMappings = []podman.PortMapping{{HostIP: "127.0.0.1", HostPort: uint16(sb.HostPort),
			ContainerPort: uint16(p.AppPort), Protocol: "tcp"}}
	}
	return spec
}

func labels(p db.Project, sb db.Sandbox) map[string]string {
	return map[string]string{"wsm.project": p.ID, "wsm.sandbox": sb.ID}
}

// SandboxSpec is the input for a new sandbox.
type SandboxSpec struct {
	Slug string
	// Origin is db.OriginCLI (the default), db.OriginDashboard or
	// db.OriginTenant. A tenant sandbox also counts against the project's
	// max_sandboxes.
	Origin string
	// The sandbox's limits; 0 means the project's. They must lie between
	// the minimum of a project setting and the project's own limit.
	CPUMillis int64
	MemBytes  int64
	PidsLimit int64
}

// validate checks the spec against the project p, the ceiling.
func (s *SandboxSpec) validate(p db.Project) error {
	if s.Origin == "" {
		s.Origin = db.OriginCLI
	}
	if !ValidSlug(s.Slug) {
		return fmt.Errorf("%w: slug %q: use 1-32 lowercase letters, digits and dashes, starting with a letter", ErrInvalid, s.Slug)
	}
	if !db.ValidOrigin(s.Origin) {
		return fmt.Errorf("%w: origin %q", ErrInvalid, s.Origin)
	}
	for _, l := range []struct {
		name         string
		v, min, ceil int64
	}{
		{"cpu_millis", s.CPUMillis, MinCPUMillis, p.CPUMillis},
		{"mem_bytes", s.MemBytes, MinMemBytes, p.MemBytes},
		{"pids_limit", s.PidsLimit, MinPids, p.PidsLimit},
	} {
		switch {
		case l.v == 0:
		case l.v < l.min:
			return fmt.Errorf("%w: %s %d is below %d", ErrInvalid, l.name, l.v, l.min)
		case l.v > l.ceil:
			return fmt.Errorf("%w: %s %d is above the project's %d", ErrCeiling, l.name, l.v, l.ceil)
		}
	}
	return nil
}

// CreateSandbox creates a sandbox with the project's limits; see
// CreateSandboxSpec.
func (m *Manager) CreateSandbox(ctx context.Context, projectSlug, slug string) (db.Sandbox, error) {
	return m.CreateSandboxSpec(ctx, projectSlug, SandboxSpec{Slug: slug})
}

// CreateSandboxSpec stores a sandbox and creates its pod, volumes and
// workspace container. The sandbox is not started. On failure everything is
// rolled back. The sandbox gets a new MCP bearer token: the database keeps
// its hash, and only the workspace container's environment has the token.
//
// A tenant sandbox is refused with ErrCeiling once the project has
// max_sandboxes sandboxes of any origin; the count and the insert happen
// under the manager's lock, so concurrent creates cannot both pass.
func (m *Manager) CreateSandboxSpec(ctx context.Context, projectSlug string, spec SandboxSpec) (db.Sandbox, error) {
	if !ValidSlug(spec.Slug) {
		return db.Sandbox{}, fmt.Errorf("%w: slug %q: use 1-32 lowercase letters, digits and dashes, starting with a letter", ErrInvalid, spec.Slug)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return db.Sandbox{}, err
	}
	if err := spec.validate(p); err != nil {
		return db.Sandbox{}, err
	}
	slug := spec.Slug
	if spec.Origin == db.OriginTenant {
		n, err := m.Store.CountSandboxes(ctx, p.ID)
		if err != nil {
			return db.Sandbox{}, err
		}
		if n >= p.MaxSandboxes {
			return db.Sandbox{}, fmt.Errorf("%w: project %s has %d of at most %d sandboxes", ErrCeiling, p.Slug, n, p.MaxSandboxes)
		}
	}
	token, tokenHash, err := mcptoken.New()
	if err != nil {
		return db.Sandbox{}, err
	}
	sb := db.Sandbox{ProjectID: p.ID, Slug: slug, Status: db.StatusCreated, MCPTokenHash: tokenHash,
		Origin: spec.Origin, CPUMillis: spec.CPUMillis, MemBytes: spec.MemBytes, PidsLimit: spec.PidsLimit}
	if p.HasRepo() {
		sb.Branch = SandboxBranch(slug)
	}
	if p.AppPort > 0 {
		if sb.HostPort, err = m.Store.FreeHostPort(ctx); err != nil {
			return db.Sandbox{}, err
		}
	}
	if err := m.Store.CreateSandbox(ctx, &sb, PodName); err != nil {
		return sb, err
	}
	pc := m.Podman(p.LinuxUID)
	defer pc.Close()
	err = m.job(ctx, "sandbox.create", sb.ID, func() error {
		return m.createPodman(ctx, pc, p, sb, token)
	})
	if err != nil {
		bg := context.WithoutCancel(ctx)
		if rerr := m.removePodman(bg, pc, sb); rerr != nil {
			m.logf("roll back sandbox %s/%s: %v", p.Slug, slug, rerr)
		}
		if derr := m.Store.DeleteSandbox(bg, sb.ID); derr != nil {
			m.logf("roll back sandbox %s/%s: %v", p.Slug, slug, derr)
		}
		return sb, fmt.Errorf("create sandbox %s/%s: %w", p.Slug, slug, err)
	}
	m.logf("sandbox %s/%s created as %s (origin %s)", p.Slug, slug, sb.PodName, sb.Origin)
	return sb, nil
}

func (m *Manager) createPodman(ctx context.Context, pc *podman.Client, p db.Project, sb db.Sandbox, mcpToken string) error {
	if err := m.ensureImage(ctx, pc, p); err != nil {
		return err
	}
	cfg, err := pc.ImageInspect(ctx, ProjectImage(p))
	if err != nil {
		return err
	}
	if err := pc.VolumeCreate(ctx, HomeVolume(p.ID), map[string]string{"wsm.project": p.ID}); err != nil {
		return err
	}
	if err := pc.VolumeCreate(ctx, CodeVolume(sb.ID), labels(p, sb)); err != nil {
		return err
	}
	if _, err := pc.PodCreate(ctx, PodSpec(p, sb)); err != nil {
		return err
	}
	if _, err := pc.ContainerCreate(ctx, WorkSpec(p, sb, workCommand(cfg), mcpToken, m.Host)); err != nil {
		return err
	}
	m.recordSpec(ctx, pc, p, sb)
	return nil
}

// ensureImage makes sure the project's image is present for the project
// user: a missing registry image is pulled, a missing Containerfile image
// is built. A present image is used as it is.
func (m *Manager) ensureImage(ctx context.Context, pc *podman.Client, p db.Project) error {
	ref := ProjectImage(p)
	ok, err := pc.ImageExists(ctx, ref)
	if err != nil || ok {
		return err
	}
	m.logf("project %s: image %s is missing, getting it", p.Slug, ref)
	_, err = m.getImage(ctx, pc, p, podman.PullMissing)
	return err
}

// getImage pulls (with policy) or builds the project's image as the
// project user and returns its ID.
func (m *Manager) getImage(ctx context.Context, pc *podman.Client, p db.Project, policy string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, imageTimeout)
	defer cancel()
	ref := ProjectImage(p)
	if p.ImageSource == db.ImageSourceContainerfile {
		return pc.ImageBuild(ctx, ref, p.Containerfile)
	}
	if err := pc.ImagePull(ctx, ref, policy); err != nil {
		return "", err
	}
	return pc.ImageID(ctx, ref)
}

// RefreshImage builds a Containerfile project's image, or pulls a registry
// project's image again, now. It returns the image reference and ID.
// Existing sandboxes keep the image they were created with; new sandboxes
// get the new one.
func (m *Manager) RefreshImage(ctx context.Context, projectSlug string) (ref, id string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return "", "", err
	}
	pc := m.Podman(p.LinuxUID)
	defer pc.Close()
	ref = ProjectImage(p)
	err = m.job(ctx, "project.image", p.ID, func() error {
		var err error
		id, err = m.getImage(ctx, pc, p, podman.PullAlways)
		return err
	})
	if err != nil {
		return ref, "", fmt.Errorf("image of project %s: %w", p.Slug, err)
	}
	m.logf("project %s: image %s is %s", p.Slug, ref, id)
	return ref, id, nil
}

// removePodman removes a sandbox's pod and code volume. Missing objects are
// not errors.
func (m *Manager) removePodman(ctx context.Context, pc *podman.Client, sb db.Sandbox) error {
	if err := pc.PodRemove(ctx, PodName(sb.ID)); err != nil {
		return err
	}
	return pc.VolumeRemove(ctx, CodeVolume(sb.ID))
}

// revokeGrants revokes the service grants of a sandbox.
func (m *Manager) revokeGrants(ctx context.Context, sb db.Sandbox) error {
	if m.Grants == nil {
		return nil
	}
	if err := m.Grants.RevokeSandbox(ctx, sb.ID); err != nil {
		return fmt.Errorf("sandbox %s: revoke service grants: %w", sb.Slug, err)
	}
	return nil
}

// StartSandbox starts a sandbox's pod. The first start of a sandbox in a
// project with a repository also seeds its code (ADR 0010).
func (m *Manager) StartSandbox(ctx context.Context, projectSlug, slug string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, sb, err := m.Lookup(ctx, projectSlug, slug)
	if err != nil {
		return err
	}
	pc := m.Podman(p.LinuxUID)
	defer pc.Close()
	err = m.job(ctx, "sandbox.start", sb.ID, func() error {
		if err := pc.PodStart(ctx, sb.PodName); err != nil {
			return err
		}
		if !p.HasRepo() || sb.SeededAt != nil {
			return nil
		}
		if err := m.seed(ctx, pc, p, sb); err != nil {
			// Without its code the sandbox is of no use. It stops, and
			// the next start tries again.
			bg := context.WithoutCancel(ctx)
			if serr := pc.PodStop(bg, sb.PodName, stopTimeout); serr != nil {
				m.logf("stop sandbox %s/%s after a failed seed: %v", p.Slug, sb.Slug, serr)
			}
			return fmt.Errorf("start sandbox %s/%s: %w", p.Slug, sb.Slug, err)
		}
		return nil
	})
	status := db.StatusRunning
	if err != nil {
		status = db.StatusFailed
	}
	if serr := m.Store.SetSandboxStatus(context.WithoutCancel(ctx), sb.ID, status); serr != nil && err == nil {
		err = serr
	}
	return err
}

// StopSandbox stops a sandbox's pod.
func (m *Manager) StopSandbox(ctx context.Context, projectSlug, slug string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, sb, err := m.Lookup(ctx, projectSlug, slug)
	if err != nil {
		return err
	}
	pc := m.Podman(p.LinuxUID)
	defer pc.Close()
	err = m.job(ctx, "sandbox.stop", sb.ID, func() error {
		return pc.PodStop(ctx, sb.PodName, stopTimeout)
	})
	if err != nil {
		return err
	}
	return m.Store.SetSandboxStatus(ctx, sb.ID, db.StatusStopped)
}

// DeleteSandbox deletes a sandbox: first its MCP token, so no new MCP
// call gets in, then its pod and code volume, then its service grants,
// then its row. The project's home volume stays. When revoking fails, the
// row stays and a next delete continues.
func (m *Manager) DeleteSandbox(ctx context.Context, projectSlug, slug string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, sb, err := m.Lookup(ctx, projectSlug, slug)
	if err != nil {
		return err
	}
	pc := m.Podman(p.LinuxUID)
	defer pc.Close()
	err = m.job(ctx, "sandbox.delete", sb.ID, func() error {
		if err := m.Store.ClearMCPToken(ctx, sb.ID); err != nil {
			return err
		}
		if err := m.removePodman(ctx, pc, sb); err != nil {
			return err
		}
		return m.revokeGrants(ctx, sb)
	})
	if err != nil {
		return err
	}
	return m.Store.DeleteSandbox(ctx, sb.ID)
}

// ShellTarget returns a Podman client and the workspace container of a
// running sandbox, for a terminal session. The caller closes the client.
func (m *Manager) ShellTarget(ctx context.Context, projectSlug, slug string) (*podman.Client, string, error) {
	p, sb, err := m.Lookup(ctx, projectSlug, slug)
	if err != nil {
		return nil, "", err
	}
	if sb.Status != db.StatusRunning {
		return nil, "", fmt.Errorf("sandbox %s/%s is %s: %w", projectSlug, slug, sb.Status, ErrState)
	}
	if err := m.Store.TouchSandbox(ctx, sb.ID); err != nil {
		m.logf("touch sandbox %s: %v", sb.ID, err)
	}
	return m.Podman(p.LinuxUID), WorkContainer(sb.ID), nil
}

// ImagePresent reports whether the image of a project's sandboxes is in
// its user's Podman storage. It only looks: nothing is pulled or built.
func (m *Manager) ImagePresent(ctx context.Context, projectSlug string) (ref string, present bool, err error) {
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return "", false, err
	}
	pc := m.Podman(p.LinuxUID)
	defer pc.Close()
	ref = ProjectImage(p)
	present, err = pc.ImageExists(ctx, ref)
	if err != nil {
		return ref, false, fmt.Errorf("image of project %s: %w", p.Slug, err)
	}
	return ref, present, nil
}
