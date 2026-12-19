// Package api is the manager's HTTP API. In M1 it serves the CLI over the
// unix socket /run/wsm/api.sock, which only group wsm-admin can open.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/coder/websocket"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/broker"
	"github.com/JCombee/wsm/internal/custody"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/helper"
	"github.com/JCombee/wsm/internal/projectconfig"
	"github.com/JCombee/wsm/internal/sandbox"
	"github.com/JCombee/wsm/internal/terminal"
)

// DefaultSocket is where "wsm serve" listens and the CLI connects.
const DefaultSocket = "/run/wsm/api.sock"

// maxRequestBody caps a JSON request body.
const maxRequestBody = 64 << 10

// maxProjectBody caps the body of POST /v1/projects, which can carry a
// Containerfile of db.MaxContainerfile bytes. JSON escaping can make each
// byte up to six bytes long.
const maxProjectBody = 6*db.MaxContainerfile + maxRequestBody

// Project is a project in API responses.
type Project struct {
	ID        string `json:"id"`
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	LinuxUser string `json:"linux_user"`
	LinuxUID  int    `json:"linux_uid"`
	// ImageSource is "registry" or "containerfile".
	ImageSource string `json:"image_source"`
	// Image is the image sandboxes run: the registry reference, or the tag
	// wsm builds from the Containerfile.
	Image     string `json:"image"`
	CPUMillis int64  `json:"cpu_millis"`
	MemBytes  int64  `json:"mem_bytes"`
	PidsLimit int64  `json:"pids_limit"`
	// RepoURL and BaseBranch are empty for a project without a repository.
	RepoURL    string `json:"repo_url,omitempty"`
	BaseBranch string `json:"base_branch,omitempty"`
	// AppPort is the app's port in the pod; 0 means no preview.
	AppPort int `json:"app_port,omitempty"`
	// MaxSandboxes caps the sandboxes the tenant API may make, counting
	// every sandbox of the project (ADR 0020).
	MaxSandboxes int       `json:"max_sandboxes"`
	CreatedAt    time.Time `json:"created_at"`
}

// DeployKey is the response of GET /v1/projects/{project}/key: the public
// part only.
type DeployKey struct {
	PublicKey string `json:"public_key"`
}

// Sandbox is a sandbox in API responses.
type Sandbox struct {
	ID      string `json:"id"`
	Project string `json:"project"`
	Slug    string `json:"slug"`
	Status  string `json:"status"`
	Pod     string `json:"pod"`
	// Branch is agent/<slug> in a project with a repository.
	Branch string `json:"branch,omitempty"`
	// PreviewURL is the sandbox's preview, when it has one.
	PreviewURL string `json:"preview_url,omitempty"`
	// Origin is cli, dashboard or tenant: what made the sandbox.
	Origin string `json:"origin"`
	// The limits the sandbox runs with.
	CPUMillis int64 `json:"cpu_millis"`
	MemBytes  int64 `json:"mem_bytes"`
	PidsLimit int64 `json:"pids_limit"`
	// Drift says the sandbox runs from an older state of its project: an
	// image, limits or app port that changed since it was made. Recreating
	// it makes it current (ADR 0034). DriftReasons names what differs:
	// image, limits, app_port, env, spec, or unknown.
	Drift        bool      `json:"drift"`
	DriftReasons []string  `json:"drift_reasons,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// CreateProjectRequest is the body of POST /v1/projects. It has either an
// Image from a public registry or a Containerfile, not both.
type CreateProjectRequest struct {
	Slug          string `json:"slug"`
	Name          string `json:"name,omitempty"`
	Image         string `json:"image,omitempty"`
	Containerfile string `json:"containerfile,omitempty"`
	CPUMillis     int64  `json:"cpu_millis,omitempty"`
	MemBytes      int64  `json:"mem_bytes,omitempty"`
	PidsLimit     int64  `json:"pids_limit,omitempty"`
	// RepoURL is an SSH repository; BaseBranch defaults to main.
	RepoURL    string `json:"repo_url,omitempty"`
	BaseBranch string `json:"base_branch,omitempty"`
	AppPort    int    `json:"app_port,omitempty"`
}

// ProjectImage is the response of POST /v1/projects/{project}/image.
type ProjectImage struct {
	Image string `json:"image"`
	ID    string `json:"id"`
}

// CreateSandboxRequest is the body of POST /v1/projects/{project}/sandboxes.
type CreateSandboxRequest struct {
	Slug string `json:"slug"`
}

// Error is an error response.
type Error struct {
	Error string `json:"error"`
}

// Server serves the API.
type Server struct {
	Manager *sandbox.Manager
	// Broker manages project ceilings and shared service instances.
	Broker *broker.Broker
	// UserName derives a project's Linux user name from its UID.
	UserName func(uid int) string
	// ControlRoomUserName derives a control room's Linux user name from
	// its UID.
	ControlRoomUserName func(uid int) string
	// Tenants reports which tenant sockets are open; nil means none are.
	Tenants TenantStatus
	// Custody serves git custody: push requests and their review (ADR
	// 0029); nil disables those routes.
	Custody *custody.Service
	// Config reads and applies a project's config document (ADR 0034); nil
	// disables those routes.
	Config *projectconfig.Service
	// ControlRoomStatus reads the state of a control room's pod units
	// through wsm-helper (ADR 0034); nil makes the overview report them
	// as unavailable.
	ControlRoomStatus func(ctx context.Context, crUID int) ([]helper.UnitStatus, error)
	// MirrorPath returns the path of a project's git mirror, for the
	// overview to see whether it exists; nil means it is not reported.
	MirrorPath func(projectID string) (string, error)
	// Audit is read by GET /v1/audit; nil disables it.
	Audit *audit.Log
	// Enroll creates a one-time passkey registration link; nil disables
	// POST /v1/auth/enroll.
	Enroll func(ctx context.Context) (string, time.Time, error)
	// StepUp reports whether a dashboard request carries a valid step-up
	// token for scope (ADR 0030) and uses it up. nil refuses every
	// action that needs step-up from the dashboard.
	StepUp func(r *http.Request, scope string) bool
	Logf   func(format string, args ...any)
	// Version and Host are reported by GET /v1/status (ADR 0032).
	Version string
	Host    HostInfo
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Handler returns the API routes for the CLI: sandboxes it creates get
// origin cli.
func (s *Server) Handler() http.Handler { return s.handler(db.OriginCLI) }

// DashboardHandler returns the API routes for the dashboard: sandboxes it
// creates get origin dashboard.
func (s *Server) DashboardHandler() http.Handler { return s.handler(db.OriginDashboard) }

func (s *Server) handler(origin string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.status)
	mux.HandleFunc("GET /v1/overview", s.overview)
	mux.HandleFunc("GET /v1/projects", s.listProjects)
	mux.HandleFunc("GET /v1/projects/{project}/status", s.projectStatus)
	mux.HandleFunc("POST /v1/projects", s.createProject)
	mux.HandleFunc("PATCH /v1/projects/{project}", s.updateProject)
	mux.HandleFunc("DELETE /v1/projects/{project}", s.deleteProject)
	mux.HandleFunc("GET /v1/projects/{project}/config", s.getConfig)
	mux.HandleFunc("PUT /v1/projects/{project}/config", func(w http.ResponseWriter, r *http.Request) {
		s.putConfig(w, r, origin)
	})
	mux.HandleFunc("GET /v1/controlrooms", s.listControlRooms)
	mux.HandleFunc("POST /v1/controlrooms/build", s.buildControlRoomImages)
	mux.HandleFunc("POST /v1/projects/{project}/controlroom", s.createControlRoom)
	mux.HandleFunc("GET /v1/projects/{project}/controlroom", s.getControlRoom)
	mux.HandleFunc("PUT /v1/projects/{project}/controlroom/env-deny", s.setEnvDeny)
	mux.HandleFunc("PUT /v1/projects/{project}/controlroom/egress", s.setControlRoomEgress)
	mux.HandleFunc("PUT /v1/projects/{project}/controlroom/images", s.setControlRoomImages)
	mux.HandleFunc("POST /v1/projects/{project}/controlroom/start", s.startControlRoom)
	mux.HandleFunc("POST /v1/projects/{project}/controlroom/stop", s.stopControlRoom)
	mux.HandleFunc("GET /v1/projects/{project}/controlroom/board", s.controlRoomBoard)
	mux.HandleFunc("POST /v1/projects/{project}/controlroom/provision", s.provisionControlRoom)
	mux.HandleFunc("DELETE /v1/projects/{project}/controlroom", s.deleteControlRoom)
	mux.HandleFunc("POST /v1/projects/{project}/image", s.projectImage)
	mux.HandleFunc("GET /v1/projects/{project}/key", s.deployKey)
	mux.HandleFunc("GET /v1/projects/{project}/custody", s.getCustody)
	mux.HandleFunc("PUT /v1/projects/{project}/custody", func(w http.ResponseWriter, r *http.Request) {
		s.setCustody(w, r, origin)
	})
	mux.HandleFunc("GET /v1/projects/{project}/pushes", s.listPushes)
	mux.HandleFunc("GET /v1/projects/{project}/pushes/{id}/diff", s.pushDiff)
	mux.HandleFunc("POST /v1/projects/{project}/pushes/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		s.approvePush(w, r, origin)
	})
	mux.HandleFunc("POST /v1/projects/{project}/pushes/{id}/changes", func(w http.ResponseWriter, r *http.Request) {
		s.requestChanges(w, r, origin)
	})
	mux.HandleFunc("GET /v1/projects/{project}/blocks", s.listBlocks)
	mux.HandleFunc("PUT /v1/projects/{project}/blocks/{block}", s.setBlock)
	mux.HandleFunc("DELETE /v1/projects/{project}/blocks/{block}", s.removeBlock)
	mux.HandleFunc("GET /v1/services", s.listServices)
	mux.HandleFunc("GET /v1/sandboxes", s.listSandboxes)
	mux.HandleFunc("POST /v1/projects/{project}/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		s.createSandbox(w, r, origin)
	})
	mux.HandleFunc("POST /v1/projects/{project}/sandboxes/{sandbox}/start", s.startSandbox)
	mux.HandleFunc("POST /v1/projects/{project}/sandboxes/{sandbox}/stop", s.stopSandbox)
	mux.HandleFunc("DELETE /v1/projects/{project}/sandboxes/{sandbox}", s.deleteSandbox)
	mux.HandleFunc("POST /v1/projects/{project}/sandboxes/{sandbox}/recreate", func(w http.ResponseWriter, r *http.Request) {
		s.recreateSandbox(w, r, origin)
	})
	mux.HandleFunc("GET /v1/projects/{project}/sandboxes/{sandbox}/terminal", s.terminal)
	mux.HandleFunc("GET /v1/projects/{project}/sandboxes/{sandbox}/files/{op}", s.files)
	mux.HandleFunc("PUT /v1/projects/{project}/sandboxes/{sandbox}/files/content", s.writeFile)
	mux.HandleFunc("GET /v1/projects/{project}/sandboxes/{sandbox}/services", s.sandboxServices)
	mux.HandleFunc("DELETE /v1/projects/{project}/sandboxes/{sandbox}/services/{block}", s.revokeService)
	mux.HandleFunc("GET /v1/audit", s.listAudit)
	mux.HandleFunc("POST /v1/auth/enroll", s.enroll)
	// Admin tokens are CLI only; the dashboard gets 403 (ADR 0033).
	mux.HandleFunc("POST /v1/admin-tokens", func(w http.ResponseWriter, r *http.Request) {
		s.createAdminToken(w, r, origin)
	})
	mux.HandleFunc("GET /v1/admin-tokens", func(w http.ResponseWriter, r *http.Request) {
		s.listAdminTokens(w, r, origin)
	})
	mux.HandleFunc("DELETE /v1/admin-tokens/{name}", func(w http.ResponseWriter, r *http.Request) {
		s.revokeAdminToken(w, r, origin)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, errUnavailable), errors.Is(err, sandbox.ErrNoControlRooms):
		status = http.StatusNotImplemented
	case errors.Is(err, sandbox.ErrInvalid):
		status = http.StatusBadRequest
	case errors.Is(err, sandbox.ErrCeiling):
		status = http.StatusForbidden
	case errors.Is(err, db.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, db.ErrConflict), errors.Is(err, sandbox.ErrState), errors.Is(err, broker.ErrConflict),
		errors.Is(err, sandbox.ErrNoImages), errors.Is(err, sandbox.ErrNotBuilt):
		status = http.StatusConflict
	case errors.Is(err, sandbox.ErrFS):
		status = http.StatusUnprocessableEntity
	}
	s.logf("%s %s: %d: %v", r.Method, r.URL.Path, status, err)
	writeJSON(w, status, Error{Error: err.Error()})
}

// decodeBody strictly parses a JSON request body of at most limit bytes
// into v.
func decodeBody(r *http.Request, limit int64, v any) error {
	_, err := readBody(r, limit, v)
	return err
}

// readBody decodes a JSON body strictly into v and returns its raw bytes.
func readBody(r *http.Request, limit int64, v any) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read body: %v", sandbox.ErrInvalid, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: body exceeds %d bytes", sandbox.ErrInvalid, limit)
	}
	return data, decodeBytes(data, v)
}

func decodeBytes(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: body: %v", sandbox.ErrInvalid, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data after the body", sandbox.ErrInvalid)
	}
	return nil
}

func toProject(p db.Project) Project {
	return Project{
		ID: p.ID, Slug: p.Slug, Name: p.Name, LinuxUser: p.LinuxUser, LinuxUID: p.LinuxUID,
		ImageSource: p.ImageSource, Image: sandbox.ProjectImage(p), CPUMillis: p.CPUMillis, MemBytes: p.MemBytes, PidsLimit: p.PidsLimit,
		RepoURL: p.RepoURL, BaseBranch: p.BaseBranch, AppPort: p.AppPort, MaxSandboxes: p.MaxSandboxes,
		CreatedAt: p.CreatedAt,
	}
}

func (s *Server) toSandbox(p db.Project, sb db.Sandbox) Sandbox {
	cpu, mem, pids := sandbox.Limits(p, sb)
	return Sandbox{ID: sb.ID, Project: p.Slug, Slug: sb.Slug, Status: sb.Status,
		Pod: sb.PodName, Branch: sb.Branch, PreviewURL: s.Manager.Host.PreviewURL(p, sb),
		Origin: sb.Origin, CPUMillis: cpu, MemBytes: mem, PidsLimit: pids, CreatedAt: sb.CreatedAt}
}

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request) {
	ps, err := s.Manager.Projects(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]Project, 0, len(ps))
	for _, p := range ps {
		out = append(out, toProject(p))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	var req CreateProjectRequest
	if err := decodeBody(r, maxProjectBody, &req); err != nil {
		s.writeError(w, r, err)
		return
	}
	p, err := s.Manager.CreateProject(r.Context(), sandbox.ProjectSpec{
		Slug: req.Slug, Name: req.Name, ImageRef: req.Image, Containerfile: req.Containerfile,
		CPUMillis: req.CPUMillis, MemBytes: req.MemBytes, PidsLimit: req.PidsLimit,
		RepoURL: req.RepoURL, BaseBranch: req.BaseBranch, AppPort: req.AppPort,
	}, s.UserName)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toProject(p))
}

func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request) {
	if err := s.Manager.DeleteProject(r.Context(), r.PathValue("project")); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// projectImage builds or pulls a project's image now and waits for it.
func (s *Server) projectImage(w http.ResponseWriter, r *http.Request) {
	ref, id, err := s.Manager.RefreshImage(r.Context(), r.PathValue("project"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ProjectImage{Image: ref, ID: id})
}

// deployKey returns the public part of a project's deploy key.
func (s *Server) deployKey(w http.ResponseWriter, r *http.Request) {
	pub, err := s.Manager.DeployKey(r.Context(), r.PathValue("project"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, DeployKey{PublicKey: pub})
}

// driftOf returns the drift reasons of a project's sandboxes by sandbox ID.
// When Podman cannot be asked, there is no drift information: the sandboxes
// show none rather than a wrong answer.
func (s *Server) driftOf(ctx context.Context, p db.Project, sbs []db.Sandbox) map[string][]string {
	ctx, cancel := context.WithTimeout(ctx, driftTimeout)
	defer cancel()
	d, err := s.Manager.SandboxDrift(ctx, p, sbs)
	if err != nil {
		s.logf("drift of project %s: %v", p.Slug, err)
		return nil
	}
	return d
}

// driftTimeout bounds the Podman call that asks for a project's image.
const driftTimeout = 5 * time.Second

func (s *Server) listSandboxes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	projectSlug := r.URL.Query().Get("project")
	sbs, err := s.Manager.Sandboxes(ctx, projectSlug)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	projects := map[string]db.Project{}
	ps, err := s.Manager.Projects(ctx)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	for _, p := range ps {
		projects[p.ID] = p
	}
	byProject := map[string][]db.Sandbox{}
	for _, sb := range sbs {
		byProject[sb.ProjectID] = append(byProject[sb.ProjectID], sb)
	}
	drift := map[string][]string{}
	for id, list := range byProject {
		for k, v := range s.driftOf(ctx, projects[id], list) {
			drift[k] = v
		}
	}
	out := make([]Sandbox, 0, len(sbs))
	for _, sb := range sbs {
		o := s.toSandbox(projects[sb.ProjectID], sb)
		if r := drift[sb.ID]; len(r) > 0 {
			o.Drift, o.DriftReasons = true, r
		}
		out = append(out, o)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createSandbox(w http.ResponseWriter, r *http.Request, origin string) {
	var req CreateSandboxRequest
	if err := decodeBody(r, maxRequestBody, &req); err != nil {
		s.writeError(w, r, err)
		return
	}
	project := r.PathValue("project")
	sb, err := s.Manager.CreateSandboxSpec(r.Context(), project, sandbox.SandboxSpec{Slug: req.Slug, Origin: origin})
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	p, err := s.Manager.Store.ProjectByID(r.Context(), sb.ProjectID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, s.toSandbox(p, sb))
}

func (s *Server) sandboxAction(w http.ResponseWriter, r *http.Request,
	fn func(ctx context.Context, project, sandbox string) error) {
	if err := fn(r.Context(), r.PathValue("project"), r.PathValue("sandbox")); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) startSandbox(w http.ResponseWriter, r *http.Request) {
	s.sandboxAction(w, r, s.Manager.StartSandbox)
}

func (s *Server) stopSandbox(w http.ResponseWriter, r *http.Request) {
	s.sandboxAction(w, r, s.Manager.StopSandbox)
}

func (s *Server) deleteSandbox(w http.ResponseWriter, r *http.Request) {
	s.sandboxAction(w, r, s.Manager.DeleteSandbox)
}

// terminal upgrades to a WebSocket and attaches it to tmux in the sandbox.
func (s *Server) terminal(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rows, _ := strconv.Atoi(q.Get("rows"))
	cols, _ := strconv.Atoi(q.Get("cols"))
	if !terminal.ValidSize(rows, cols) {
		rows, cols = 24, 80
	}
	pc, container, err := s.Manager.ShellTarget(r.Context(), r.PathValue("project"), r.PathValue("sandbox"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	defer pc.Close()
	// Accept checks the Origin header against the Host when a browser sends
	// one; the CLI sends none.
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		s.logf("terminal: accept: %v", err)
		return
	}
	defer ws.CloseNow()
	err = terminal.Serve(r.Context(), ws, pc, terminal.Session{
		Container: container, Cmd: terminal.ShellCmd, WorkingDir: sandbox.WorkspaceDir,
		Rows: rows, Cols: cols,
	})
	if err != nil {
		s.logf("terminal %s/%s: %v", r.PathValue("project"), r.PathValue("sandbox"), err)
		ws.Close(websocket.StatusInternalError, "terminal error")
		return
	}
	ws.Close(websocket.StatusNormalClosure, "")
}
