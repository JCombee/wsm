package api

import (
	"context"
	"net/http"
	"net/url"
)

// HostInfo is the front-door configuration "wsm serve" runs with: the
// dashboard host and the domains it serves; empty when off.
type HostInfo struct {
	DashboardHost string `json:"dashboard_host,omitempty"`
	PreviewDomain string `json:"preview_domain,omitempty"`
	BoardDomain   string `json:"board_domain,omitempty"`
	HookDomain    string `json:"hook_domain,omitempty"`
	// AdminMCPHost is the host of the admin MCP (ADR 0033).
	AdminMCPHost string `json:"admin_mcp_host,omitempty"`
}

// Status answers GET /v1/status: what wsm doctor needs to know about the
// running manager (ADR 0032). It holds no secrets.
type Status struct {
	Version string `json:"version"`
	HostInfo
	// Passkeys counts the enrolled passkeys of all users.
	Passkeys int `json:"passkeys"`
	// AdminTokens counts the admin MCP tokens that work now. It is a
	// count only: the tokens and their names stay with the CLI.
	AdminTokens int `json:"admin_tokens"`
}

// ProjectStatus answers GET /v1/projects/{project}/status (ADR 0032).
type ProjectStatus struct {
	// Image is the image the project's sandboxes run; ImagePresent says
	// whether it is in the project user's Podman storage.
	Image        string `json:"image"`
	ImagePresent bool   `json:"image_present"`
	Sandboxes    int    `json:"sandboxes"`
	MaxSandboxes int    `json:"max_sandboxes"`
	// Repo says whether the project has a repository; DeployKey whether
	// its deploy key exists. The key itself is not part of the answer.
	Repo      bool `json:"repo"`
	DeployKey bool `json:"deploy_key"`
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	n, err := s.Manager.Store.CountPasskeys(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	tokens, err := s.Manager.Store.ActiveAdminTokens(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, Status{Version: s.Version, HostInfo: s.Host, Passkeys: n, AdminTokens: tokens})
}

func (s *Server) projectStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	slug := r.PathValue("project")
	p, err := s.Manager.Store.ProjectBySlug(ctx, slug)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	sbs, err := s.Manager.Store.Sandboxes(ctx, p.ID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	ref, present, err := s.Manager.ImagePresent(ctx, slug)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ProjectStatus{Image: ref, ImagePresent: present, Sandboxes: len(sbs),
		MaxSandboxes: p.MaxSandboxes, Repo: p.HasRepo(), DeployKey: p.DeployKeyPub != ""})
}

// Status returns the running manager's version and front-door settings.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var out Status
	err := c.do(ctx, http.MethodGet, "/v1/status", nil, &out)
	return out, err
}

// ProjectStatus returns what wsm doctor checks of one project.
func (c *Client) ProjectStatus(ctx context.Context, project string) (ProjectStatus, error) {
	var out ProjectStatus
	err := c.do(ctx, http.MethodGet, "/v1/projects/"+url.PathEscape(project)+"/status", nil, &out)
	return out, err
}
