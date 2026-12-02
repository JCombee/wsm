package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/netpolicy"
	"github.com/JCombee/wsm/internal/sandbox"
)

// TenantStatus reports whether a project's tenant socket is open, and its
// path; *tenant.Server is one.
type TenantStatus interface {
	Status(projectID string) (string, bool)
}

// ControlRoom is a project's control room in API responses: its Linux user,
// its ceiling (env_deny, egress, images) and its pod (ADR 0020, 0023).
type ControlRoom struct {
	Project   string   `json:"project"`
	LinuxUser string   `json:"linux_user"`
	LinuxUID  int      `json:"linux_uid"`
	EnvDeny   []string `json:"env_deny"`
	// Egress lists the allowlist as CIDR:PORT; EgressDNS is the DNS switch.
	Egress    []string `json:"egress"`
	EgressDNS bool     `json:"egress_dns"`
	// Image and S3Image are the approved image IDs, empty until set.
	Image   string `json:"image"`
	S3Image string `json:"s3_image"`
	// PodEnabled says whether wsm keeps the pod running; BoardPort is
	// where the pod publishes Paperclip on 127.0.0.1.
	PodEnabled bool `json:"pod_enabled"`
	BoardPort  int  `json:"board_port"`
	// BoardURL and HookURL are the board and webhook origins behind the
	// front door (ADR 0028); empty when wsm serves none.
	BoardURL string `json:"board_url,omitempty"`
	HookURL  string `json:"hook_url,omitempty"`
	// Socket is the tenant socket on the host while it is open.
	Socket    string    `json:"socket,omitempty"`
	Open      bool      `json:"open"`
	CreatedAt time.Time `json:"created_at"`
}

// UpdateProjectRequest is the body of PATCH /v1/projects/{project}. Only
// the fields that are set change.
type UpdateProjectRequest struct {
	MaxSandboxes *int `json:"max_sandboxes,omitempty"`
}

// EnvDenyRequest is the body of PUT /v1/projects/{project}/controlroom/env-deny.
type EnvDenyRequest struct {
	Names []string `json:"names"`
}

// EgressRequest is the body of PUT /v1/projects/{project}/controlroom/egress:
// the whole allowlist as CIDR:PORT strings, and the DNS switch (ADR 0025).
type EgressRequest struct {
	Allow []string `json:"allow"`
	DNS   bool     `json:"dns"`
}

// ImagesRequest is the body of PUT /v1/projects/{project}/controlroom/images:
// the approved image IDs of the pod (ADR 0023).
type ImagesRequest struct {
	Image   string `json:"image"`
	S3Image string `json:"s3_image"`
}

// BuiltImages answers a build of the control room images: their IDs, for
// the owner to approve per project (ImagesRequest).
type BuiltImages struct {
	Image   string `json:"image"`
	S3Image string `json:"s3_image"`
}

// BoardStatus is what wsm sees of a control room's board: "ok" when
// Paperclip is ready, "starting" while it starts, "down" when it does not
// answer, with the reason in Detail.
type BoardStatus struct {
	Port   int    `json:"port"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Provisioned answers a provisioning: the ID of the stack's company in
// the control room's Paperclip.
type Provisioned struct {
	CompanyID string `json:"company_id"`
}

// maxProvisionWait caps how long a provisioning waits for the board.
const maxProvisionWait = 30 * time.Minute

// errNoControlRoomUsers means the server cannot name control-room users.
var errNoControlRoomUsers = fmt.Errorf("%w: control rooms are not available", errUnavailable)

func (s *Server) toControlRoom(p db.Project, cr db.ControlRoom) ControlRoom {
	out := ControlRoom{Project: p.Slug, LinuxUser: cr.LinuxUser, LinuxUID: cr.LinuxUID,
		EnvDeny: cr.EnvDeny, Egress: []string{}, EgressDNS: cr.EgressDNS,
		Image: cr.ImageID, S3Image: cr.S3ImageID, PodEnabled: cr.PodEnabled, CreatedAt: cr.CreatedAt}
	if out.EnvDeny == nil {
		out.EnvDeny = []string{}
	}
	for _, r := range cr.Egress {
		out.Egress = append(out.Egress, r.Spec())
	}
	out.BoardPort, _ = controlroom.BoardPort(cr.LinuxUID)
	if s.Manager != nil {
		out.BoardURL, out.HookURL = s.Manager.Host.PodHosts(p.Slug).URLs()
	}
	if s.Tenants != nil {
		out.Socket, out.Open = s.Tenants.Status(p.ID)
	}
	return out
}

func (s *Server) updateProject(w http.ResponseWriter, r *http.Request) {
	var req UpdateProjectRequest
	if err := decodeBody(r, maxRequestBody, &req); err != nil {
		s.writeError(w, r, err)
		return
	}
	if req.MaxSandboxes == nil {
		s.writeError(w, r, fmt.Errorf("%w: nothing to change", sandbox.ErrInvalid))
		return
	}
	project := r.PathValue("project")
	if err := s.Manager.SetMaxSandboxes(r.Context(), project, *req.MaxSandboxes); err != nil {
		s.writeError(w, r, err)
		return
	}
	p, err := s.Manager.Store.ProjectBySlug(r.Context(), project)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProject(p))
}

func (s *Server) listControlRooms(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	crs, err := s.Manager.Store.ControlRooms(ctx)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]ControlRoom, 0, len(crs))
	for _, cr := range crs {
		p, err := s.Manager.Store.ProjectByID(ctx, cr.ProjectID)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		out = append(out, s.toControlRoom(p, cr))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createControlRoom(w http.ResponseWriter, r *http.Request) {
	if s.ControlRoomUserName == nil {
		s.writeError(w, r, errNoControlRoomUsers)
		return
	}
	project := r.PathValue("project")
	cr, err := s.Manager.CreateControlRoom(r.Context(), project, s.ControlRoomUserName)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	p, err := s.Manager.Store.ProjectBySlug(r.Context(), project)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, s.toControlRoom(p, cr))
}

func (s *Server) getControlRoom(w http.ResponseWriter, r *http.Request) {
	p, cr, err := s.Manager.ControlRoom(r.Context(), r.PathValue("project"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.toControlRoom(p, cr))
}

func (s *Server) setEnvDeny(w http.ResponseWriter, r *http.Request) {
	var req EnvDenyRequest
	if err := decodeBody(r, maxRequestBody, &req); err != nil {
		s.writeError(w, r, err)
		return
	}
	if req.Names == nil {
		s.writeError(w, r, errors.Join(sandbox.ErrInvalid, errors.New("names is required; send [] for none")))
		return
	}
	project := r.PathValue("project")
	if err := s.Manager.SetEnvDeny(r.Context(), project, req.Names); err != nil {
		s.writeError(w, r, err)
		return
	}
	s.getControlRoom(w, r)
}

func (s *Server) setControlRoomEgress(w http.ResponseWriter, r *http.Request) {
	var req EgressRequest
	if err := decodeBody(r, maxRequestBody, &req); err != nil {
		s.writeError(w, r, err)
		return
	}
	if req.Allow == nil {
		s.writeError(w, r, errors.Join(sandbox.ErrInvalid, errors.New("allow is required; send [] for none")))
		return
	}
	rules := make([]netpolicy.EgressRule, 0, len(req.Allow))
	for _, a := range req.Allow {
		rule, err := netpolicy.ParseEgressRule(a)
		if err != nil {
			s.writeError(w, r, fmt.Errorf("%w: %v", sandbox.ErrInvalid, err))
			return
		}
		rules = append(rules, rule)
	}
	if err := s.Manager.SetControlRoomEgress(r.Context(), r.PathValue("project"), rules, req.DNS); err != nil {
		s.writeError(w, r, err)
		return
	}
	s.getControlRoom(w, r)
}

func (s *Server) setControlRoomImages(w http.ResponseWriter, r *http.Request) {
	var req ImagesRequest
	if err := decodeBody(r, maxRequestBody, &req); err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.Manager.SetControlRoomImages(r.Context(), r.PathValue("project"), req.Image, req.S3Image); err != nil {
		s.writeError(w, r, err)
		return
	}
	s.getControlRoom(w, r)
}

// buildControlRoomImages builds the control room image as the build user
// and pulls the object store image (ADR 0023). It answers when the build
// is done, which takes minutes, and approves nothing.
func (s *Server) buildControlRoomImages(w http.ResponseWriter, r *http.Request) {
	out, err := s.Manager.BuildControlRoomImages(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, BuiltImages{Image: out.Image, S3Image: out.S3Image})
}

func (s *Server) controlRoomBoard(w http.ResponseWriter, r *http.Request) {
	st, err := s.Manager.ControlRoomBoard(r.Context(), r.PathValue("project"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, BoardStatus{Port: st.Port, Status: st.Status, Detail: st.Detail})
}

// provisionControlRoom has the control room's Paperclip seed the stack's
// company and the owner (ADR 0023). With ?wait=SECONDS it waits that long
// for the board to become ready; a board that is not ready answers 409.
func (s *Server) provisionControlRoom(w http.ResponseWriter, r *http.Request) {
	var wait time.Duration
	if v := r.URL.Query().Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || time.Duration(n)*time.Second > maxProvisionWait {
			s.writeError(w, r, fmt.Errorf("%w: wait must be 0 to %d seconds", sandbox.ErrInvalid, int(maxProvisionWait.Seconds())))
			return
		}
		wait = time.Duration(n) * time.Second
	}
	id, err := s.Manager.ProvisionControlRoom(r.Context(), r.PathValue("project"), wait)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, Provisioned{CompanyID: id})
}

// startControlRoom answers 202: the pod starts in the background, and its
// first start can take minutes.
func (s *Server) startControlRoom(w http.ResponseWriter, r *http.Request) {
	if err := s.Manager.StartControlRoom(r.Context(), r.PathValue("project")); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) stopControlRoom(w http.ResponseWriter, r *http.Request) {
	if err := s.Manager.StopControlRoom(r.Context(), r.PathValue("project")); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteControlRoom(w http.ResponseWriter, r *http.Request) {
	if err := s.Manager.DeleteControlRoom(r.Context(), r.PathValue("project")); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
