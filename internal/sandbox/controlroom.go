package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/helper"
	"github.com/JCombee/wsm/internal/netpolicy"
)

// ControlRoomUsers creates and removes control-room users; wsm-helper does
// the work (ADR 0020). Both take the control room's UID and its project's
// UID; the helper derives the user, its home and the tenant socket
// directory from them.
type ControlRoomUsers interface {
	CreateControlRoomUser(ctx context.Context, crUID, projectUID int) error
	DeleteControlRoomUser(ctx context.Context, crUID, projectUID int) error
}

// TenantSockets opens and closes the tenant socket of a control room
// (internal/tenant). Open is called once the control-room user and its
// socket directory exist; Close before they go.
type TenantSockets interface {
	Open(ctx context.Context, p db.Project, cr db.ControlRoom) error
	Close(projectID string) error
}

// ControlRoomPods runs the pods of control rooms and applies their egress;
// wsm-helper does the work (ADR 0023, 0025).
type ControlRoomPods interface {
	EnsureControlRoomPod(ctx context.Context, crUID, projectUID int, image, s3Image string, hosts controlroom.PodHosts, secrets controlroom.Secrets) error
	StartControlRoom(ctx context.Context, crUID int) error
	StopControlRoom(ctx context.Context, crUID int) error
	SetControlRoomEgress(ctx context.Context, crUID int, rules []netpolicy.EgressRule, dns bool) error
	BuildControlRoomImages(ctx context.Context) (image, s3Image string, err error)
	TransferControlRoomImages(ctx context.Context, crUID int, image, s3Image string) error
}

// ErrNoImages is returned when a control room's pod should start but the
// owner has not approved its images yet.
var ErrNoImages = errors.New("the control room has no approved images; set them first")

// ErrNotBuilt is returned when the build user lacks an approved image, for
// example after a reinstall.
var ErrNotBuilt = errors.New("the build user does not have the approved images; build them first")

// ControlRoomBoard is a control room's Paperclip as wsm reaches it on the
// board port (controlroom.Board).
type ControlRoomBoard interface {
	Health(ctx context.Context) (string, error)
	Provision(ctx context.Context, op controlroom.Operator, s controlroom.Secrets) (string, error)
}

// board returns the board of the control room with uid.
func (m *Manager) board(uid int) ControlRoomBoard {
	if m.Boards != nil {
		return m.Boards(uid)
	}
	return controlroom.Board{UID: uid}
}

// BoardState is what wsm sees of a control room's board.
type BoardState struct {
	Port int
	// Status is "ok" when Paperclip is ready, "starting" while it starts,
	// and "down" when it does not answer; Detail then says why.
	Status string
	Detail string
}

// ControlRoomBoard checks whether a project's control room's Paperclip
// answers as ready. It sends no credentials.
func (m *Manager) ControlRoomBoard(ctx context.Context, projectSlug string) (BoardState, error) {
	_, cr, err := m.ControlRoom(ctx, projectSlug)
	if err != nil {
		return BoardState{}, err
	}
	port, err := controlroom.BoardPort(cr.LinuxUID)
	if err != nil {
		return BoardState{}, err
	}
	st := BoardState{Port: port}
	if st.Status, err = m.board(cr.LinuxUID).Health(ctx); err != nil {
		st.Status, st.Detail = "down", err.Error()
	}
	return st, nil
}

// ProvisionControlRoom has a project's control room's Paperclip seed the
// stack's company and the owner, through the operator's trusted headers,
// and returns the company's ID (ADR 0023). It waits up to wait for the
// board to become ready; a board still not ready is ErrState.
func (m *Manager) ProvisionControlRoom(ctx context.Context, projectSlug string, wait time.Duration) (string, error) {
	p, cr, err := m.ControlRoom(ctx, projectSlug)
	if err != nil {
		return "", err
	}
	s, ok, err := m.ControlRoomSecrets(ctx, p.ID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%w: the control room has no secrets yet; start it first", ErrState)
	}
	op := controlroom.OwnerOperator(p.ID, p.Name, p.Slug)
	poll := m.BoardPoll
	if poll <= 0 {
		poll = 5 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		id, err := m.board(cr.LinuxUID).Provision(ctx, op, s)
		if !errors.Is(err, controlroom.ErrBoardNotReady) {
			if err != nil {
				return "", err
			}
			m.logf("project %s: control room company %s provisioned", p.Slug, id)
			return id, nil
		}
		if time.Now().Add(poll).After(deadline) {
			return "", fmt.Errorf("%w: %v", ErrState, err)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(poll):
		}
	}
}

// ControlRoomImages are the IDs of a build: the control room image and the
// object store image.
type ControlRoomImages struct {
	Image   string
	S3Image string
}

// BuildControlRoomImages builds the control room image as the build user
// and pulls the object store image (ADR 0023). It returns their IDs for
// the owner to approve; it approves nothing. A build takes minutes, so it
// does not take the manager's lock.
func (m *Manager) BuildControlRoomImages(ctx context.Context) (ControlRoomImages, error) {
	if m.ControlRoomPods == nil {
		return ControlRoomImages{}, ErrNoControlRooms
	}
	var out ControlRoomImages
	err := m.job(ctx, "controlroom.build", "images", func() error {
		var err error
		out.Image, out.S3Image, err = m.ControlRoomPods.BuildControlRoomImages(ctx)
		return err
	})
	return out, err
}

// transferImages gives a control room's user its approved images, unless
// it has them (a quick check then).
func (m *Manager) transferImages(ctx context.Context, cr db.ControlRoom) error {
	err := m.ControlRoomPods.TransferControlRoomImages(ctx, cr.LinuxUID, cr.ImageID, cr.S3ImageID)
	if errors.Is(err, helper.ErrNotFound) {
		return fmt.Errorf("%w: %v", ErrNotBuilt, err)
	}
	return err
}

// preTransfer moves a control room's approved images before the caller
// takes the manager's lock: a move takes minutes, and the API should not
// wait for it. Under the lock, startPod checks them again, quickly.
func (m *Manager) preTransfer(ctx context.Context, projectID string) error {
	cr, err := m.Store.ControlRoomByProject(ctx, projectID)
	if err != nil || cr.ImageID == "" || cr.S3ImageID == "" {
		return err
	}
	return m.job(ctx, "controlroom.images", projectID, func() error { return m.transferImages(ctx, cr) })
}

// DefaultEnvDeny is the env_deny list of a new control room: environment
// names the tenant API strips from every exec. The GitHub tokens never
// reach a sandbox (plan decision B4); the agent keys and
// CLAUDE_CODE_MESSAGING_TOKEN are not needed in a run; the rest are the
// control room's own secrets, which Paperclip passes into some execs
// (spike 07, 26 November 2026).
var DefaultEnvDeny = []string{
	"GH_TOKEN", "GITHUB_TOKEN", "PAPERCLIP_GIT_TOKEN", "PAPERCLIP_GITHUB_BROKER_TOKEN",
	"PAPERCLIP_AGENT_PRIVATE_KEY", "PAPERCLIP_AGENT_PUBLIC_KEY", "CLAUDE_CODE_MESSAGING_TOKEN",
	"DATABASE_URL", "PAPERCLIP_SECRETS_MASTER_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
	"PAPERCLIP_CLOUD_TENANT_SERVER_TOKEN", "BETTER_AUTH_SECRET",
}

// ErrNoControlRooms is returned when the manager has no helper for
// control-room users.
var ErrNoControlRooms = errors.New("control rooms are not available")

// CreateControlRoom gives a project its control-room user and tenant
// socket. userName derives the Linux user name from the new UID. When the
// user or the socket cannot be created, everything is rolled back.
func (m *Manager) CreateControlRoom(ctx context.Context, projectSlug string, userName func(uid int) string) (db.ControlRoom, error) {
	if m.ControlRoomUsers == nil {
		return db.ControlRoom{}, ErrNoControlRooms
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return db.ControlRoom{}, err
	}
	// A sorted copy: what the store keeps, and never the shared default.
	cr := db.ControlRoom{ProjectID: p.ID, EnvDeny: slices.Sorted(slices.Values(DefaultEnvDeny))}
	if err := m.Store.CreateControlRoom(ctx, &cr, userName); err != nil {
		return cr, err
	}
	err = m.job(ctx, "controlroom.create", p.ID, func() error {
		if m.Secrets != nil {
			if err := m.makeControlRoomSecrets(ctx, p); err != nil {
				return err
			}
		}
		if err := m.ControlRoomUsers.CreateControlRoomUser(ctx, cr.LinuxUID, p.LinuxUID); err != nil {
			return err
		}
		if m.Tenants != nil {
			if err := m.Tenants.Open(ctx, p, cr); err != nil {
				return err
			}
		}
		// A new control room starts closed, whatever an earlier one with
		// the same UID had (ADR 0025).
		if m.ControlRoomPods != nil {
			return m.ControlRoomPods.SetControlRoomEgress(ctx, cr.LinuxUID, nil, false)
		}
		return nil
	})
	if err != nil {
		bg := context.WithoutCancel(ctx)
		if m.Tenants != nil {
			if cerr := m.Tenants.Close(p.ID); cerr != nil {
				m.logf("roll back tenant socket of %s: %v", p.Slug, cerr)
			}
		}
		if derr := m.ControlRoomUsers.DeleteControlRoomUser(bg, cr.LinuxUID, p.LinuxUID); derr != nil {
			m.logf("roll back control-room user of %s: %v", p.Slug, derr)
		}
		if derr := m.Store.DeleteControlRoom(bg, p.ID); derr != nil {
			m.logf("roll back control room of %s: %v", p.Slug, derr)
		}
		return cr, fmt.Errorf("create control room of %s: %w", p.Slug, err)
	}
	m.logf("project %s: control room user %s (uid %d) created", p.Slug, cr.LinuxUser, cr.LinuxUID)
	return cr, nil
}

// makeControlRoomSecrets makes the control room's own secrets and stores
// them sealed (ADR 0024). They are made once.
func (m *Manager) makeControlRoomSecrets(ctx context.Context, p db.Project) error {
	s, err := controlroom.NewSecrets()
	if err != nil {
		return err
	}
	sealed, err := s.Seal(m.Secrets, p.ID)
	if err != nil {
		return err
	}
	return m.Store.SetControlRoomSecrets(ctx, p.ID, sealed)
}

// ControlRoomSecrets returns the secrets of a project's control room. ok
// is false when it has none yet. It takes no lock: the secrets never
// change once made.
func (m *Manager) ControlRoomSecrets(ctx context.Context, projectID string) (s controlroom.Secrets, ok bool, err error) {
	sealed, err := m.Store.ControlRoomSecrets(ctx, projectID)
	if err != nil || sealed == nil {
		return s, false, err
	}
	if m.Secrets == nil {
		return s, false, errors.New("control room secrets: the manager has no key")
	}
	s, err = controlroom.OpenSecrets(m.Secrets, projectID, sealed)
	if err != nil {
		return s, false, err
	}
	return s, true, nil
}

// DeleteControlRoom closes a project's tenant socket and removes its
// control-room user. The project's sandboxes stay.
func (m *Manager) DeleteControlRoom(ctx context.Context, projectSlug string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return err
	}
	return m.job(ctx, "controlroom.delete", p.ID, func() error {
		return m.removeControlRoom(ctx, p)
	})
}

// removeControlRoom closes the tenant socket, removes the user and then
// the row. The caller holds m.mu. When the project has no control room it
// returns db.ErrNotFound.
func (m *Manager) removeControlRoom(ctx context.Context, p db.Project) error {
	cr, err := m.Store.ControlRoomByProject(ctx, p.ID)
	if err != nil {
		return err
	}
	if m.Tenants != nil {
		if err := m.Tenants.Close(p.ID); err != nil {
			return fmt.Errorf("close tenant socket of %s: %w", p.Slug, err)
		}
	}
	if m.ControlRoomUsers == nil {
		return ErrNoControlRooms
	}
	if err := m.ControlRoomUsers.DeleteControlRoomUser(ctx, cr.LinuxUID, p.LinuxUID); err != nil {
		return fmt.Errorf("delete control-room user of %s: %w", p.Slug, err)
	}
	if err := m.Store.DeleteControlRoom(ctx, p.ID); err != nil {
		return err
	}
	m.logf("project %s: control room user %s removed", p.Slug, cr.LinuxUser)
	return nil
}

// ControlRoom returns a project and its control room.
func (m *Manager) ControlRoom(ctx context.Context, projectSlug string) (db.Project, db.ControlRoom, error) {
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return p, db.ControlRoom{}, err
	}
	cr, err := m.Store.ControlRoomByProject(ctx, p.ID)
	return p, cr, err
}

// SetEnvDeny replaces the env_deny list of a project's control room. It
// is part of the ceiling: only the API changes it (CLAUDE.md invariant 5).
func (m *Manager) SetEnvDeny(ctx context.Context, projectSlug string, names []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return err
	}
	return m.Store.SetControlRoomEnvDeny(ctx, p.ID, names)
}

// SetMaxSandboxes changes a project's sandbox maximum (ADR 0020). Existing
// sandboxes stay, also above a lower maximum.
func (m *Manager) SetMaxSandboxes(ctx context.Context, projectSlug string, n int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return err
	}
	return m.Store.SetProjectMaxSandboxes(ctx, p.ID, n)
}

// wsm0 is the address the egress allowlist may never name. wsm-helper
// checks it again with its own configuration.
var wsm0 = netip.MustParseAddr(netpolicy.DefaultWSM0Addr)

// ValidEgress checks an egress allowlist the way SetControlRoomEgress does,
// including that no rule names wsm0, so a caller can validate before it
// changes anything.
func ValidEgress(rules []netpolicy.EgressRule) error {
	if err := netpolicy.ValidateEgress(rules, wsm0); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return nil
}

// SetControlRoomEgress replaces the egress allowlist and the DNS switch of
// a project's control room and applies them (ADR 0025). Both are part of
// the ceiling: only the API changes them (CLAUDE.md invariant 5). The
// database leads; when applying fails, the next start of wsm applies them.
func (m *Manager) SetControlRoomEgress(ctx context.Context, projectSlug string, rules []netpolicy.EgressRule, dns bool) error {
	if err := netpolicy.ValidateEgress(rules, wsm0); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return err
	}
	if err := m.Store.SetControlRoomEgress(ctx, p.ID, rules, dns); err != nil {
		return err
	}
	if m.ControlRoomPods == nil {
		return nil
	}
	cr, err := m.Store.ControlRoomByProject(ctx, p.ID)
	if err != nil {
		return err
	}
	return m.job(ctx, "controlroom.egress", p.ID, func() error {
		return m.ControlRoomPods.SetControlRoomEgress(ctx, cr.LinuxUID, cr.Egress, cr.EgressDNS)
	})
}

// SetControlRoomImages records the images the owner approved for a
// project's control room (ADR 0023, CLAUDE.md invariant 16). A running pod
// keeps its images until it starts again.
func (m *Manager) SetControlRoomImages(ctx context.Context, projectSlug, image, s3Image string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return err
	}
	return m.Store.SetControlRoomImages(ctx, p.ID, image, s3Image)
}

// StartControlRoom starts the pod of a project's control room, and wsm
// starts it again after every restart until StopControlRoom. It makes the
// control room's secrets if it has none yet, applies its egress, writes
// its Podman secrets and units, and starts the pod without waiting for it.
func (m *Manager) StartControlRoom(ctx context.Context, projectSlug string) error {
	if m.ControlRoomPods == nil {
		return ErrNoControlRooms
	}
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return err
	}
	if err := m.preTransfer(ctx, p.ID); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, err = m.Store.ProjectBySlug(ctx, projectSlug); err != nil {
		return err
	}
	cr, err := m.Store.ControlRoomByProject(ctx, p.ID)
	if err != nil {
		return err
	}
	if cr.ImageID == "" || cr.S3ImageID == "" {
		return ErrNoImages
	}
	return m.job(ctx, "controlroom.start", p.ID, func() error {
		if err := m.Store.SetControlRoomPodEnabled(ctx, p.ID, true); err != nil {
			return err
		}
		return m.startPod(ctx, p, cr)
	})
}

// startPod does the work of StartControlRoom.
func (m *Manager) startPod(ctx context.Context, p db.Project, cr db.ControlRoom) error {
	s, ok, err := m.ControlRoomSecrets(ctx, p.ID)
	if err != nil {
		return err
	}
	if !ok {
		if m.Secrets == nil {
			return errors.New("control room secrets: the manager has no key")
		}
		if err := m.makeControlRoomSecrets(ctx, p); err != nil {
			return err
		}
		if s, _, err = m.ControlRoomSecrets(ctx, p.ID); err != nil {
			return err
		}
	}
	if s, err = m.ensureIngress(ctx, p, s); err != nil {
		return err
	}
	if err := m.ControlRoomPods.SetControlRoomEgress(ctx, cr.LinuxUID, cr.Egress, cr.EgressDNS); err != nil {
		return err
	}
	if err := m.transferImages(ctx, cr); err != nil {
		return err
	}
	if err := m.ControlRoomPods.EnsureControlRoomPod(ctx, cr.LinuxUID, p.LinuxUID, cr.ImageID, cr.S3ImageID, m.Host.PodHosts(p.Slug), s); err != nil {
		return err
	}
	if err := m.ControlRoomPods.StartControlRoom(ctx, cr.LinuxUID); err != nil {
		return err
	}
	m.logf("project %s: control room pod started", p.Slug)
	return nil
}

// ensureIngress makes the runner ingress material (ADR 0035) when the
// control room has none yet, or renews it when its certificate has less than
// 30 days left. A new certificate comes with a new CA: the old CA's key was
// never kept. The caller holds m.mu, and the new material takes effect when
// the pod starts.
func (m *Manager) ensureIngress(ctx context.Context, p db.Project, s controlroom.Secrets) (controlroom.Secrets, error) {
	if !s.Ingress().NeedsRenewal(time.Now()) {
		return s, nil
	}
	old, err := m.Store.ControlRoomSecrets(ctx, p.ID)
	if err != nil {
		return s, err
	}
	in, err := controlroom.NewIngress(time.Now())
	if err != nil {
		return s, err
	}
	s = s.WithIngress(in)
	sealed, err := s.Seal(m.Secrets, p.ID)
	if err != nil {
		return s, err
	}
	if err := m.Store.ReplaceControlRoomSecrets(ctx, p.ID, old, sealed); err != nil {
		return s, err
	}
	m.logf("project %s: control room ingress certificate made", p.Slug)
	return s, nil
}

// StopControlRoom stops the pod of a project's control room; wsm no longer
// starts it after a restart.
func (m *Manager) StopControlRoom(ctx context.Context, projectSlug string) error {
	if m.ControlRoomPods == nil {
		return ErrNoControlRooms
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.Store.ProjectBySlug(ctx, projectSlug)
	if err != nil {
		return err
	}
	cr, err := m.Store.ControlRoomByProject(ctx, p.ID)
	if err != nil {
		return err
	}
	return m.job(ctx, "controlroom.stop", p.ID, func() error {
		if err := m.Store.SetControlRoomPodEnabled(ctx, p.ID, false); err != nil {
			return err
		}
		return m.ControlRoomPods.StopControlRoom(ctx, cr.LinuxUID)
	})
}

// RestoreControlRooms applies every control room's egress again, because
// loading the base rules removed it, and starts the pods the owner enabled.
// Call it once the tenant sockets are open: a pod mounts its socket. It
// returns how many control rooms failed; each failure is logged, and a
// control room whose egress failed stays closed (ADR 0025).
func (m *Manager) RestoreControlRooms(ctx context.Context) (int, error) {
	if m.ControlRoomPods == nil {
		return 0, nil
	}
	crs, err := m.Store.ControlRooms(ctx)
	if err != nil {
		return 0, err
	}
	failed := 0
	for _, cr := range crs {
		if err := m.restoreControlRoom(ctx, cr.ProjectID); err != nil {
			m.logf("restore control room %s: %v", cr.LinuxUser, err)
			failed++
		}
	}
	return failed, nil
}

// restoreControlRoom restores one control room under the lock, so the API
// can work in between. A control room deleted meanwhile is skipped.
func (m *Manager) restoreControlRoom(ctx context.Context, projectID string) error {
	if cr, err := m.Store.ControlRoomByProject(ctx, projectID); err == nil && cr.PodEnabled {
		if err := m.preTransfer(ctx, projectID); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cr, err := m.Store.ControlRoomByProject(ctx, projectID)
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !cr.PodEnabled || cr.ImageID == "" || cr.S3ImageID == "" {
		if err := m.ControlRoomPods.SetControlRoomEgress(ctx, cr.LinuxUID, cr.Egress, cr.EgressDNS); err != nil {
			return fmt.Errorf("egress: %w", err)
		}
		return nil
	}
	// startPod applies the egress first.
	p, err := m.Store.ProjectByID(ctx, projectID)
	if err != nil {
		return err
	}
	return m.startPod(ctx, p, cr)
}
