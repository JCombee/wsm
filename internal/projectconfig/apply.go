package projectconfig

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/JCombee/wsm/internal/broker"
	"github.com/JCombee/wsm/internal/custody"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/sandbox"
)

// ErrStale marks an apply based on a revision that is no longer current.
// It is a db.ErrConflict, which the API answers with 409.
var ErrStale = fmt.Errorf("%w: the project changed since the revision this config is based on", db.ErrConflict)

// Service reads a project's state as a Document and applies a changed one.
type Service struct {
	Manager *sandbox.Manager
	// Broker holds the block ceilings; nil leaves services alone and
	// refuses a document that changes them.
	Broker *broker.Broker
	// Custody sets up git custody; nil refuses a document that changes it.
	Custody *custody.Service

	mu sync.Mutex
}

// Current is a project's state as a canonical document.
type Current struct {
	Doc      *Document
	YAML     []byte
	Revision string
}

// Result is the outcome of Apply.
type Result struct {
	// Changes lists what changed, or would change in a dry run.
	Changes []Change
	// OldRevision and NewRevision are equal when nothing changed.
	OldRevision string
	NewRevision string
	DryRun      bool
}

// NoChanges reports whether the document changed nothing.
func (r Result) NoChanges() bool { return len(r.Changes) == 0 }

// PartialError says which parts of an apply were done before a later part
// failed. Applying the same document again finishes the job.
type PartialError struct {
	Applied []string
	Err     error
}

func (e *PartialError) Error() string {
	return fmt.Sprintf("%v (applied before the failure: %s; apply again to finish)", e.Err, strings.Join(e.Applied, ", "))
}

func (e *PartialError) Unwrap() error { return e.Err }

// Get returns the project's state as a canonical document.
func (s *Service) Get(ctx context.Context, slug string) (Current, error) {
	p, err := s.Manager.Store.ProjectBySlug(ctx, slug)
	if err != nil {
		return Current{}, err
	}
	return s.current(ctx, p)
}

func (s *Service) current(ctx context.Context, p db.Project) (Current, error) {
	d := &Document{
		Version: Version, Project: p.Slug, Name: p.Name,
		Image:   Image{Ref: p.ImageRef, Containerfile: p.Containerfile},
		Limits:  Limits{CPUs: FormatCPUs(p.CPUMillis), Memory: FormatMemory(p.MemBytes), Pids: p.PidsLimit},
		AppPort: p.AppPort, MaxSandboxes: &p.MaxSandboxes, Services: []ServiceCeiling{},
	}
	if p.HasRepo() {
		d.Repo = &Repo{URL: p.RepoURL, BaseBranch: p.BaseBranch}
		c, err := s.Manager.Store.ProjectCustody(ctx, p.ID)
		if err != nil {
			return Current{}, err
		}
		if c.CommitterName != "" {
			d.Custody = &Custody{CommitterName: c.CommitterName, CommitterEmail: c.CommitterEmail,
				Sensitive: Sensitive{Set: true, Default: c.Sensitive == nil, Patterns: c.Sensitive}}
		}
	}
	if s.Broker != nil {
		cs, err := s.Broker.Blocks(ctx, p.Slug)
		if err != nil {
			return Current{}, err
		}
		for _, c := range cs {
			d.Services = append(d.Services, ServiceCeiling{Block: c.Block, Tags: slices.Clone(c.Tags), Profile: c.Profile})
		}
	}
	_, cr, err := s.Manager.ControlRoom(ctx, p.Slug)
	switch {
	case err == nil:
		out := &ControlRoom{EnvDeny: slices.Clone(cr.EnvDeny), Egress: &Egress{DNS: cr.EgressDNS, Allow: []string{}}}
		if out.EnvDeny == nil {
			out.EnvDeny = []string{}
		}
		for _, r := range cr.Egress {
			out.Egress.Allow = append(out.Egress.Allow, r.Spec())
		}
		d.ControlRoom = out
	case !errors.Is(err, db.ErrNotFound):
		return Current{}, err
	}
	d.Canonicalize()
	if err := d.Validate(); err != nil {
		return Current{}, fmt.Errorf("project %s does not give a valid config: %w", p.Slug, err)
	}
	y, err := Marshal(d)
	if err != nil {
		return Current{}, err
	}
	rev, err := Revision(d)
	if err != nil {
		return Current{}, err
	}
	return Current{Doc: d, YAML: y, Revision: rev}, nil
}

// merge fills the parts the document leaves out with the project's own,
// so the diff and the apply leave them alone.
func merge(want, cur *Document) {
	if want.Services == nil {
		want.Services = cur.Services
	}
	if want.Custody == nil {
		want.Custody = cur.Custody
	} else if !want.Custody.Sensitive.Set {
		if cur.Custody != nil {
			want.Custody.Sensitive = cur.Custody.Sensitive
		} else {
			want.Custody.Sensitive = Sensitive{Set: true, Default: true}
		}
	}
	if want.ControlRoom == nil {
		want.ControlRoom = cur.ControlRoom
		return
	}
	if cur.ControlRoom == nil {
		return
	}
	if want.ControlRoom.EnvDeny == nil {
		want.ControlRoom.EnvDeny = cur.ControlRoom.EnvDeny
	}
	if want.ControlRoom.Egress == nil {
		want.ControlRoom.Egress = cur.ControlRoom.Egress
	}
}

// Apply validates the document in body and applies it to the project. A
// non-empty ifMatch must be the project's current revision (ErrStale
// otherwise). A dry run changes nothing and reports the changes.
func (s *Service) Apply(ctx context.Context, slug string, body []byte, ifMatch string, dryRun bool) (Result, error) {
	want, err := Parse(body)
	if err != nil {
		return Result{}, err
	}
	want.Canonicalize()
	if err := want.Validate(); err != nil {
		return Result{}, err
	}
	if want.Project != slug {
		return Result{}, Errors{{Path: "project", Msg: fmt.Sprintf("must be %q, the slug of this project; it cannot change", slug)}}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.Manager.Store.ProjectBySlug(ctx, slug)
	if err != nil {
		return Result{}, err
	}
	cur, err := s.current(ctx, p)
	if err != nil {
		return Result{}, err
	}
	res := Result{OldRevision: cur.Revision, NewRevision: cur.Revision, DryRun: dryRun}
	if ifMatch != "" && ifMatch != cur.Revision {
		return res, ErrStale
	}
	if want.ControlRoom != nil && cur.Doc.ControlRoom == nil {
		return res, Errors{{Path: "control_room", Msg: "this project has no control room"}}
	}
	merge(want, cur.Doc)
	res.Changes = Diff(cur.Doc, want)
	if res.NoChanges() {
		return res, nil
	}
	if err := s.check(ctx, p, res.Changes, want); err != nil {
		return res, err
	}
	// The revision the document gives once applied is the one of the
	// merged document.
	if res.NewRevision, err = Revision(want); err != nil {
		return res, err
	}
	if dryRun {
		return res, nil
	}
	res.NewRevision = ""
	var applied []string
	fail := func(err error) (Result, error) {
		if len(applied) == 0 {
			return res, err
		}
		return res, &PartialError{Applied: applied, Err: err}
	}
	if has(res.Changes, "name", "image.", "limits.", "app_port", "max_sandboxes", "repo.") {
		u := sandbox.ProjectUpdate{Name: want.Name, ImageRef: want.Image.Ref, Containerfile: want.Image.Containerfile,
			AppPort: want.AppPort, MaxSandboxes: *want.MaxSandboxes, PidsLimit: want.Limits.Pids}
		u.CPUMillis, _ = ParseCPUs(want.Limits.CPUs)
		u.MemBytes, _ = ParseMemory(want.Limits.Memory)
		if want.Repo != nil {
			u.RepoURL, u.BaseBranch = want.Repo.URL, want.Repo.BaseBranch
		}
		np, err := s.Manager.UpdateProject(ctx, slug, u)
		if err != nil {
			return fail(err)
		}
		p = np
		applied = append(applied, "project")
	}
	if has(res.Changes, "services.") {
		if err := s.applyServices(ctx, slug, cur.Doc, want); err != nil {
			return fail(err)
		}
		applied = append(applied, "services")
	}
	if has(res.Changes, "custody.") {
		set := custody.Setup{CommitterName: want.Custody.CommitterName, CommitterEmail: want.Custody.CommitterEmail}
		if want.Custody.Sensitive.Default {
			set.DefaultSensitive = true
		} else {
			set.Sensitive = want.Custody.Sensitive.Patterns
		}
		if _, err := s.Custody.Configure(ctx, p, set); err != nil {
			return fail(err)
		}
		applied = append(applied, "custody")
	}
	if has(res.Changes, "control_room.env_deny") {
		if err := s.Manager.SetEnvDeny(ctx, slug, want.ControlRoom.EnvDeny); err != nil {
			return fail(err)
		}
		applied = append(applied, "control_room.env_deny")
	}
	if has(res.Changes, "control_room.egress.") {
		rules, err := EgressRules(want.ControlRoom.Egress.Allow)
		if err != nil {
			return fail(err)
		}
		if err := s.Manager.SetControlRoomEgress(ctx, slug, rules, want.ControlRoom.Egress.DNS); err != nil {
			return fail(err)
		}
		applied = append(applied, "control_room.egress")
	}
	after, err := s.Get(ctx, slug)
	if err != nil {
		return res, err
	}
	res.NewRevision = after.Revision
	return res, nil
}

// has reports whether a change path equals one of the names, or starts
// with one that ends in a dot.
func has(changes []Change, names ...string) bool {
	for _, c := range changes {
		for _, n := range names {
			if c.Path == n || (strings.HasSuffix(n, ".") && strings.HasPrefix(c.Path, n)) {
				return true
			}
		}
	}
	return false
}

// check refuses what the project's state does not allow, before anything
// changes.
func (s *Service) check(ctx context.Context, p db.Project, changes []Change, want *Document) error {
	if has(changes, "repo.") {
		if err := s.Manager.CheckRepoChange(ctx, p); err != nil {
			return err
		}
	}
	if has(changes, "services.") && s.Broker == nil {
		return fmt.Errorf("%w: services are not available on this server", sandbox.ErrInvalid)
	}
	if has(changes, "custody.") {
		if s.Custody == nil {
			return fmt.Errorf("%w: git custody is not available on this server", sandbox.ErrInvalid)
		}
		if want.Repo == nil {
			return Errors{{Path: "custody", Msg: "needs a repo"}}
		}
	}
	u := sandbox.ProjectUpdate{Name: want.Name, ImageRef: want.Image.Ref, Containerfile: want.Image.Containerfile,
		AppPort: want.AppPort, MaxSandboxes: *want.MaxSandboxes, PidsLimit: want.Limits.Pids}
	u.CPUMillis, _ = ParseCPUs(want.Limits.CPUs)
	u.MemBytes, _ = ParseMemory(want.Limits.Memory)
	if want.Repo != nil {
		u.RepoURL, u.BaseBranch = want.Repo.URL, want.Repo.BaseBranch
	}
	return u.Validate()
}

// applyServices sets the blocks that changed and removes the ones the
// document no longer lists.
func (s *Service) applyServices(ctx context.Context, slug string, cur, want *Document) error {
	have := map[string]ServiceCeiling{}
	for _, v := range cur.Services {
		have[v.Block] = v
	}
	for _, v := range want.Services {
		old, ok := have[v.Block]
		delete(have, v.Block)
		if ok && old.Profile == v.Profile && slices.Equal(old.Tags, v.Tags) {
			continue
		}
		if _, err := s.Broker.SetBlock(ctx, slug, v.Block, v.Profile, v.Tags); err != nil {
			return fmt.Errorf("services.%s: %w", v.Block, err)
		}
	}
	for _, name := range slices.Sorted(mapKeys(have)) {
		if err := s.Broker.RemoveBlock(ctx, slug, name); err != nil {
			return fmt.Errorf("services.%s: %w", name, err)
		}
	}
	return nil
}

func mapKeys[V any](m map[string]V) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}
