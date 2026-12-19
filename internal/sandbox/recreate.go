package sandbox

import (
	"context"
	"fmt"

	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/mcptoken"
	"github.com/JCombee/wsm/internal/podman"
)

// RecreateSandbox makes a sandbox's pod and container again from the
// project as it is now, so the sandbox stops showing drift (ADR 0034).
// The code volume, the project's home volume and the sandbox's service
// grants stay; processes inside the sandbox stop. The sandbox gets a new
// MCP token: the database takes the hash of the new one before the new
// container exists, so the old token stops working at once. A sandbox that
// ran starts again, without seeding its code again.
//
// When something fails, the sandbox is failed, its volumes and grants are
// intact, and another RecreateSandbox continues.
func (m *Manager) RecreateSandbox(ctx context.Context, projectSlug, slug string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, sb, err := m.Lookup(ctx, projectSlug, slug)
	if err != nil {
		return err
	}
	pc := m.Podman(p.LinuxUID)
	defer pc.Close()
	wasRunning := sb.Status == db.StatusRunning
	err = m.job(ctx, "sandbox.recreate", sb.ID, func() error {
		return m.recreate(ctx, pc, p, sb, wasRunning)
	})
	bg := context.WithoutCancel(ctx)
	if err != nil {
		if serr := m.Store.SetSandboxStatus(bg, sb.ID, db.StatusFailed); serr != nil {
			m.logf("sandbox %s/%s: set status: %v", p.Slug, sb.Slug, serr)
		}
		return fmt.Errorf("recreate sandbox %s/%s: %w", p.Slug, sb.Slug, err)
	}
	status := db.StatusStopped
	switch {
	case wasRunning:
		status = db.StatusRunning
	case sb.Status == db.StatusCreated:
		status = db.StatusCreated
	}
	if err := m.Store.SetSandboxStatus(bg, sb.ID, status); err != nil {
		return err
	}
	m.logf("sandbox %s/%s recreated", p.Slug, sb.Slug)
	return nil
}

func (m *Manager) recreate(ctx context.Context, pc *podman.Client, p db.Project, sb db.Sandbox, wasRunning bool) error {
	// Stop, then remove the pod and its container. The volumes stay.
	if wasRunning {
		if err := pc.PodStop(ctx, sb.PodName, stopTimeout); err != nil && !podman.IsNotFound(err) {
			return fmt.Errorf("stop pod: %w", err)
		}
	}
	if err := pc.PodRemove(ctx, sb.PodName); err != nil {
		return fmt.Errorf("remove pod: %w", err)
	}
	token, tokenHash, err := mcptoken.New()
	if err != nil {
		return err
	}
	if err := m.Store.ReplaceMCPToken(ctx, sb.ID, tokenHash); err != nil {
		return err
	}
	switch {
	case p.AppPort > 0 && sb.HostPort == 0:
		if sb.HostPort, err = m.Store.FreeHostPort(ctx); err != nil {
			return err
		}
		if err := m.Store.SetSandboxHostPort(ctx, sb.ID, sb.HostPort); err != nil {
			return err
		}
	case p.AppPort == 0 && sb.HostPort > 0:
		sb.HostPort = 0
		if err := m.Store.SetSandboxHostPort(ctx, sb.ID, 0); err != nil {
			return err
		}
	}
	if err := m.createPodman(ctx, pc, p, sb, token); err != nil {
		return err
	}
	if !wasRunning {
		return nil
	}
	if err := pc.PodStart(ctx, sb.PodName); err != nil {
		return fmt.Errorf("start pod: %w", err)
	}
	return nil
}
