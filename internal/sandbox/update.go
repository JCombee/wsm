package sandbox

import (
	"context"
	"errors"
	"fmt"

	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/gitmgr"
)

// ProjectUpdate is the new project columns for UpdateProject. It has the
// shape of a ProjectSpec: exactly one image source, limits that are all
// set, and an optional repository. The slug stays.
type ProjectUpdate struct {
	Name          string
	ImageRef      string
	Containerfile string
	CPUMillis     int64
	MemBytes      int64
	PidsLimit     int64
	AppPort       int
	MaxSandboxes  int
	RepoURL       string
	BaseBranch    string
}

// Validate checks the update with the checks of a new project.
func (u ProjectUpdate) Validate() error {
	spec := ProjectSpec{Slug: "x", Name: u.Name, ImageRef: u.ImageRef, Containerfile: u.Containerfile,
		CPUMillis: u.CPUMillis, MemBytes: u.MemBytes, PidsLimit: u.PidsLimit,
		RepoURL: u.RepoURL, BaseBranch: u.BaseBranch, AppPort: u.AppPort}
	if err := spec.validate(); err != nil {
		return err
	}
	if !db.ValidMaxSandboxes(u.MaxSandboxes) {
		return fmt.Errorf("%w: max sandboxes %d is outside 0-%d", ErrInvalid, u.MaxSandboxes, db.MaxMaxSandboxes)
	}
	return nil
}

// RepoChanges reports whether the update changes the repository columns
// of p: its URL or its base branch, including adding or removing it.
func (u ProjectUpdate) RepoChanges(p db.Project) bool {
	return u.RepoURL != p.RepoURL || u.BaseBranch != p.BaseBranch
}

// CheckRepoChange refuses a repository change while the project has
// sandboxes or open push requests, and names both numbers.
func (m *Manager) CheckRepoChange(ctx context.Context, p db.Project) error {
	sandboxes, err := m.Store.CountSandboxes(ctx, p.ID)
	if err != nil {
		return err
	}
	pushes, err := m.Store.CountOpenPushRequests(ctx, p.ID)
	if err != nil {
		return err
	}
	if sandboxes > 0 || pushes > 0 {
		return fmt.Errorf("%w: the repository of project %s can change only without sandboxes and open push requests; it has %d sandboxes and %d open push requests",
			ErrState, p.Slug, sandboxes, pushes)
	}
	return nil
}

// UpdateProject changes the config columns of a project (ADR 0034). The
// project's current state decides what else changes:
//
//   - a repository change needs 0 sandboxes and 0 open push requests, and
//     removes the project's mirror, which wsm makes again when it needs one;
//   - a project that gets a repository for the first time gets a deploy key;
//     an existing key stays when the URL changes, and goes with the
//     repository when it is removed.
//
// Existing sandboxes keep what they were made with; they show drift.
func (m *Manager) UpdateProject(ctx context.Context, projectSlug string, u ProjectUpdate) (db.Project, error) {
	if err := u.Validate(); err != nil {
		return db.Project{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return p, err
	}
	next := p
	next.Name, next.ImageRef, next.Containerfile = u.Name, u.ImageRef, u.Containerfile
	next.ImageSource = db.ImageSourceRegistry
	if u.Containerfile != "" {
		next.ImageSource = db.ImageSourceContainerfile
	}
	next.CPUMillis, next.MemBytes, next.PidsLimit = u.CPUMillis, u.MemBytes, u.PidsLimit
	next.AppPort, next.MaxSandboxes = u.AppPort, u.MaxSandboxes
	next.RepoURL, next.BaseBranch = u.RepoURL, u.BaseBranch
	repoChanges := u.RepoChanges(p)
	if repoChanges {
		if err := m.CheckRepoChange(ctx, p); err != nil {
			return p, err
		}
	}
	switch {
	case u.RepoURL == "":
		next.DeployKeyPub, next.DeployKeySealed = "", nil
	case p.HasRepo():
		sealed, err := m.Store.DeployKeySealed(ctx, p.ID)
		if err != nil {
			return p, err
		}
		next.DeployKeySealed = sealed
	default:
		if err := m.sealDeployKey(&next); err != nil {
			return p, err
		}
	}
	err = m.job(ctx, "project.update", p.ID, func() error {
		// The mirror goes first: the next use makes it again from the
		// current row, so a failure below loses nothing.
		if repoChanges && p.HasRepo() && m.Mirrors != nil {
			if err := m.Mirrors.Remove(p.ID); err != nil {
				return fmt.Errorf("remove mirror: %w", err)
			}
		}
		return m.Store.UpdateProjectConfig(ctx, next)
	})
	if err != nil {
		return p, fmt.Errorf("update project %s: %w", p.Slug, err)
	}
	m.logf("project %s updated", p.Slug)
	return m.Store.ProjectBySlug(ctx, projectSlug)
}

// sealDeployKey gives p, which exists, a new deploy key sealed for its ID.
func (m *Manager) sealDeployKey(p *db.Project) error {
	if m.Secrets == nil {
		return errors.New("no secret key: cannot store a deploy key")
	}
	key, err := gitmgr.NewDeployKey("wsm-" + p.Slug)
	if err != nil {
		return err
	}
	sealed, err := m.Secrets.Seal(key.Private, []byte(p.ID))
	clear(key.Private)
	if err != nil {
		return fmt.Errorf("seal deploy key: %w", err)
	}
	p.DeployKeyPub, p.DeployKeySealed = key.Public, sealed
	return nil
}
