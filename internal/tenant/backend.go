package tenant

import (
	"context"
	"errors"

	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/podman"
	"github.com/JCombee/wsm/internal/sandbox"
)

// Backend is what the tenant API needs from the manager. Every method gets
// the tenant's project, which comes from the socket, never from a request.
type Backend interface {
	Project(ctx context.Context, projectID string) (db.Project, error)
	ControlRoom(ctx context.Context, projectID string) (db.ControlRoom, error)
	// SecretValues returns the values of the control room's own secrets,
	// which no exec may carry (ADR 0024). Nil means it has none yet.
	SecretValues(ctx context.Context, projectID string) ([]string, error)
	// Sandboxes returns every sandbox of the project, whatever made it.
	Sandboxes(ctx context.Context, projectID string) ([]db.Sandbox, error)
	Create(ctx context.Context, p db.Project, spec sandbox.SandboxSpec) (db.Sandbox, error)
	Start(ctx context.Context, p db.Project, sb db.Sandbox) error
	Stop(ctx context.Context, p db.Project, sb db.Sandbox) error
	Delete(ctx context.Context, p db.Project, sb db.Sandbox) error
	// Execer returns a runner for execs in the project's sandboxes. It
	// fails with ErrNoHelper when sandboxes have no wsm-fs.
	Execer(p db.Project) (Execer, error)
}

// ErrNoHelper means sandboxes have no wsm-fs, which every tenant exec runs
// under.
var ErrNoHelper = errors.New("sandboxes have no wsm-fs")

// Execer runs execs in one project's sandboxes.
type Execer interface {
	// Start starts a non-TTY exec and returns its stream.
	Start(ctx context.Context, container string, cfg podman.ExecConfig) (Stream, error)
	// Run runs cmd without stdin and returns its exit code and stdout.
	Run(ctx context.Context, container string, cmd []string) (int, string, error)
	Close()
}

// Stream is a running exec; *podman.ExecSession is one.
type Stream interface {
	Demux(fn func(stream int, p []byte) error) error
	Write(p []byte) (int, error)
	CloseWrite() error
	Close() error
	Wait(ctx context.Context) (int, error)
}

// ManagerBackend is the Backend of a running wsm.
type ManagerBackend struct {
	M *sandbox.Manager
}

// Project implements Backend.
func (b ManagerBackend) Project(ctx context.Context, projectID string) (db.Project, error) {
	return b.M.Store.ProjectByID(ctx, projectID)
}

// ControlRoom implements Backend.
func (b ManagerBackend) ControlRoom(ctx context.Context, projectID string) (db.ControlRoom, error) {
	return b.M.Store.ControlRoomByProject(ctx, projectID)
}

// SecretValues implements Backend.
func (b ManagerBackend) SecretValues(ctx context.Context, projectID string) ([]string, error) {
	s, ok, err := b.M.ControlRoomSecrets(ctx, projectID)
	if err != nil || !ok {
		return nil, err
	}
	return s.Values(), nil
}

// Sandboxes implements Backend.
func (b ManagerBackend) Sandboxes(ctx context.Context, projectID string) ([]db.Sandbox, error) {
	return b.M.Store.Sandboxes(ctx, projectID)
}

// Create implements Backend.
func (b ManagerBackend) Create(ctx context.Context, p db.Project, spec sandbox.SandboxSpec) (db.Sandbox, error) {
	return b.M.CreateSandboxSpec(ctx, p.Slug, spec)
}

// Start implements Backend.
func (b ManagerBackend) Start(ctx context.Context, p db.Project, sb db.Sandbox) error {
	return b.M.StartSandbox(ctx, p.Slug, sb.Slug)
}

// Stop implements Backend.
func (b ManagerBackend) Stop(ctx context.Context, p db.Project, sb db.Sandbox) error {
	return b.M.StopSandbox(ctx, p.Slug, sb.Slug)
}

// Delete implements Backend.
func (b ManagerBackend) Delete(ctx context.Context, p db.Project, sb db.Sandbox) error {
	return b.M.DeleteSandbox(ctx, p.Slug, sb.Slug)
}

// Execer implements Backend.
func (b ManagerBackend) Execer(p db.Project) (Execer, error) {
	if b.M.Host.HelperDir == "" {
		return nil, ErrNoHelper
	}
	return podmanExecer{c: b.M.Podman(p.LinuxUID)}, nil
}

// podmanExecer runs execs over a project's Podman socket.
type podmanExecer struct {
	c *podman.Client
}

func (e podmanExecer) Start(ctx context.Context, container string, cfg podman.ExecConfig) (Stream, error) {
	return e.c.StartExec(ctx, container, cfg)
}

func (e podmanExecer) Run(ctx context.Context, container string, cmd []string) (int, string, error) {
	res, err := e.c.Run(ctx, container, cmd...)
	return res.ExitCode, res.Stdout, err
}

func (e podmanExecer) Close() { e.c.Close() }
