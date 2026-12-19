package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/helper"
	"github.com/JCombee/wsm/internal/podman"
	"github.com/JCombee/wsm/internal/sandbox"
)

// overviewTimeout bounds each Podman, helper or broker call that
// GET /v1/overview makes; a call that takes longer makes only its own part
// "unavailable".
const overviewTimeout = 5 * time.Second

// overviewParallel caps the calls that run at once.
const overviewParallel = 8

// Overview is the response of GET /v1/overview (ADR 0034): per project how
// everything is connected and what really runs. A part that could not be
// read carries Unavailable, a short reason, and the rest of the answer is
// still complete.
type Overview struct {
	Projects []OverviewProject `json:"projects"`
}

// OverviewProject is one project in the overview.
type OverviewProject struct {
	Slug         string            `json:"slug"`
	Name         string            `json:"name"`
	Image        OverviewImage     `json:"image"`
	SandboxCount int               `json:"sandbox_count"`
	MaxSandboxes int               `json:"max_sandboxes"`
	AppPort      int               `json:"app_port,omitempty"`
	Repo         *OverviewRepo     `json:"repo,omitempty"`
	Custody      bool              `json:"custody"`
	ControlRoom  *OverviewCR       `json:"control_room,omitempty"`
	Sandboxes    []OverviewSandbox `json:"sandboxes"`
	Services     []OverviewBlock   `json:"services"`
	// ServicesUnavailable says why the instances' state is missing.
	ServicesUnavailable string `json:"services_unavailable,omitempty"`
}

// OverviewImage is a project's image and whether it is in the project
// user's storage.
type OverviewImage struct {
	Ref         string `json:"ref"`
	Present     bool   `json:"present"`
	ID          string `json:"id,omitempty"`
	Unavailable string `json:"unavailable,omitempty"`
}

// OverviewRepo is a project's repository and its mirror.
type OverviewRepo struct {
	URL           string `json:"url"`
	Branch        string `json:"branch"`
	MirrorPresent bool   `json:"mirror_present"`
}

// OverviewCR is a project's control room with the state systemd reports
// for each unit of its pod.
type OverviewCR struct {
	PodEnabled  bool                `json:"pod_enabled"`
	BoardURL    string              `json:"board_url,omitempty"`
	Open        bool                `json:"tenant_socket_open"`
	Units       []helper.UnitStatus `json:"units,omitempty"`
	Unavailable string              `json:"unavailable,omitempty"`
}

// OverviewSandbox is a sandbox with what the database says and what Podman
// says.
type OverviewSandbox struct {
	Slug         string      `json:"slug"`
	Status       string      `json:"status"`
	Origin       string      `json:"origin"`
	Branch       string      `json:"branch,omitempty"`
	PreviewURL   string      `json:"preview_url,omitempty"`
	Drift        bool        `json:"drift"`
	DriftReasons []string    `json:"drift_reasons,omitempty"`
	Pod          OverviewPod `json:"pod"`
}

// OverviewPod is a sandbox's pod as Podman reports it: State is a Podman
// state, "missing" or "unavailable".
type OverviewPod struct {
	Name        string              `json:"name"`
	State       string              `json:"state"`
	Containers  []OverviewContainer `json:"containers,omitempty"`
	Unavailable string              `json:"unavailable,omitempty"`
}

// OverviewContainer is one container of a pod.
type OverviewContainer struct {
	Name      string     `json:"name"`
	State     string     `json:"state"`
	ExitCode  int        `json:"exit_code"`
	StartedAt *time.Time `json:"started_at,omitempty"`
}

// OverviewBlock is a block a project may use, with the instance of each
// tag and the sandboxes that use the block.
type OverviewBlock struct {
	Block     string            `json:"block"`
	Profile   string            `json:"profile"`
	Instances []OverviewService `json:"instances"`
	// UsedBy lists the slugs of the sandboxes with an account on the block
	// or running it themselves.
	UsedBy []string `json:"used_by"`
}

// OverviewService is the instance of one tag: ready or down. A
// per-sandbox block has none.
type OverviewService struct {
	Tag     string `json:"tag"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	State   string `json:"state"`
}

// short makes an error fit the overview: a reason, not a stack of causes.
func short(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200] + "..."
	}
	return msg
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	projects, err := s.Manager.Projects(ctx)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	allSandboxes, err := s.Manager.Sandboxes(ctx, "")
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	crs, err := s.Manager.Store.ControlRooms(ctx)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	crByProject := map[string]db.ControlRoom{}
	for _, cr := range crs {
		crByProject[cr.ProjectID] = cr
	}

	var (
		wg  sync.WaitGroup
		sem = make(chan struct{}, overviewParallel)
	)
	// call runs fn in the background with a time limit; the caller waits
	// for all of them below.
	call := func(fn func(ctx context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, overviewTimeout)
			defer cancel()
			fn(cctx)
		}()
	}

	out := make([]OverviewProject, len(projects))

	// The instances of the shared services, once for all projects.
	var instances []Service
	var instancesErr error
	if s.Broker != nil {
		call(func(ctx context.Context) {
			svcs, err := s.Broker.Services(ctx)
			if err != nil {
				instancesErr = err
				return
			}
			for _, v := range svcs {
				instances = append(instances, Service{Block: v.Block, Tag: v.Tag, Address: v.Address, Port: v.Port, State: v.State, Version: v.Version})
			}
		})
	} else {
		instancesErr = errUnavailable
	}

	sandboxesOf := map[string][]db.Sandbox{}
	for _, sb := range allSandboxes {
		sandboxesOf[sb.ProjectID] = append(sandboxesOf[sb.ProjectID], sb)
	}
	usedBy := map[string]map[string][]string{} // sandbox ID -> block -> the sandbox's slug
	var usedMu sync.Mutex
	blocks := make([][]OverviewBlock, len(projects))
	blocksErr := make([]string, len(projects))

	for i, p := range projects {
		op := &out[i]
		*op = OverviewProject{Slug: p.Slug, Name: p.Name, Image: OverviewImage{Ref: sandbox.ProjectImage(p)},
			SandboxCount: len(sandboxesOf[p.ID]), MaxSandboxes: p.MaxSandboxes, AppPort: p.AppPort,
			Sandboxes: []OverviewSandbox{}, Services: []OverviewBlock{}}
		if p.HasRepo() {
			repo := &OverviewRepo{URL: p.RepoURL, Branch: p.BaseBranch}
			if s.MirrorPath != nil {
				if path, err := s.MirrorPath(p.ID); err == nil {
					if st, err := os.Stat(path); err == nil && st.IsDir() {
						repo.MirrorPresent = true
					}
				}
			}
			op.Repo = repo
			if c, err := s.Manager.Store.ProjectCustody(ctx, p.ID); err == nil {
				op.Custody = c.Configured()
			}
		}
		if cr, ok := crByProject[p.ID]; ok {
			c := &OverviewCR{PodEnabled: cr.PodEnabled}
			c.BoardURL, _ = s.Manager.Host.PodHosts(p.Slug).URLs()
			if s.Tenants != nil {
				_, c.Open = s.Tenants.Status(p.ID)
			}
			op.ControlRoom = c
			if s.ControlRoomStatus == nil {
				c.Unavailable = "not available on this server"
			} else {
				call(func(ctx context.Context) {
					units, err := s.ControlRoomStatus(ctx, cr.LinuxUID)
					if err != nil {
						c.Unavailable = short(err)
						return
					}
					c.Units = units
				})
			}
		}

		// The image first: the drift of every sandbox needs its ID.
		imageDone := make(chan struct{})
		idp := new(string)
		call(func(ctx context.Context) {
			defer close(imageDone)
			id, err := s.Manager.CurrentImageID(ctx, p)
			if err != nil {
				op.Image.Unavailable = short(err)
				*idp = "\x00"
				return
			}
			op.Image.ID, op.Image.Present = id, id != ""
			*idp = id
		})

		sbs := sandboxesOf[p.ID]
		op.Sandboxes = make([]OverviewSandbox, len(sbs))
		for j, sb := range sbs {
			osb := &op.Sandboxes[j]
			*osb = OverviewSandbox{Slug: sb.Slug, Status: sb.Status, Origin: sb.Origin, Branch: sb.Branch,
				PreviewURL: s.Manager.Host.PreviewURL(p, sb), Pod: OverviewPod{Name: sb.PodName}}
			call(func(ctx context.Context) {
				pc := s.Manager.Podman(p.LinuxUID)
				defer pc.Close()
				st, err := pc.PodInspect(ctx, sb.PodName)
				switch {
				case errors.Is(err, podman.ErrNotFound):
					osb.Pod.State = podman.StateMissing
				case err != nil:
					osb.Pod.State, osb.Pod.Unavailable = "unavailable", short(err)
				default:
					osb.Pod.State = st.State
					for _, c := range st.Containers {
						oc := OverviewContainer{Name: c.Name, State: c.State, ExitCode: c.ExitCode}
						if !c.StartedAt.IsZero() {
							t := c.StartedAt
							oc.StartedAt = &t
						}
						osb.Pod.Containers = append(osb.Pod.Containers, oc)
					}
				}
			})
			if s.Broker != nil {
				call(func(ctx context.Context) {
					en, err := s.Broker.Enabled(ctx, sb.ID)
					if err != nil {
						return
					}
					m := map[string][]string{}
					for _, e := range en {
						m[e.Block] = append(m[e.Block], sb.Slug)
					}
					usedMu.Lock()
					usedBy[sb.ID] = m
					usedMu.Unlock()
				})
			}
		}
		// Drift waits for the image ID, off the call slots.
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-imageDone
			if *idp == "\x00" {
				return
			}
			for j, sb := range sbs {
				if r := sandbox.Drift(p, sb, *idp, s.Manager.Host); len(r) > 0 {
					op.Sandboxes[j].Drift, op.Sandboxes[j].DriftReasons = true, r
				}
			}
		}()

		if s.Broker != nil {
			call(func(ctx context.Context) {
				cs, err := s.Broker.Blocks(ctx, p.Slug)
				if err != nil {
					blocksErr[i] = short(err)
					return
				}
				for _, c := range cs {
					blocks[i] = append(blocks[i], OverviewBlock{Block: c.Block, Profile: c.Profile,
						Instances: []OverviewService{}, UsedBy: []string{}})
					for _, tag := range c.Tags {
						blocks[i][len(blocks[i])-1].Instances = append(blocks[i][len(blocks[i])-1].Instances,
							OverviewService{Tag: tag, State: "unknown"})
					}
				}
			})
		}
	}
	wg.Wait()

	// Put the services together: the ceilings with the instances' state
	// and the sandboxes that use each block.
	for i, p := range projects {
		op := &out[i]
		if instancesErr != nil && s.Broker != nil {
			op.ServicesUnavailable = short(instancesErr)
		}
		if blocksErr[i] != "" {
			op.ServicesUnavailable = blocksErr[i]
		}
		for _, b := range blocks[i] {
			for k, inst := range b.Instances {
				for _, v := range instances {
					if v.Block == b.Block && v.Tag == inst.Tag {
						b.Instances[k] = OverviewService{Tag: v.Tag, Address: v.Address, Port: v.Port, State: v.State}
					}
				}
			}
			// Per-sandbox blocks have no instance.
			b.Instances = slices.DeleteFunc(b.Instances, func(v OverviewService) bool { return v.State == "unknown" && v.Port == 0 && instancesErr == nil })
			for _, sb := range sandboxesOf[p.ID] {
				if _, ok := usedBy[sb.ID][b.Block]; ok {
					b.UsedBy = append(b.UsedBy, sb.Slug)
				}
			}
			op.Services = append(op.Services, b)
		}
	}
	writeJSON(w, http.StatusOK, Overview{Projects: out})
}
