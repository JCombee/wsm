package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/projectconfig"
	"github.com/JCombee/wsm/internal/sandbox"
)

// ConfigApplied is the response of PUT /v1/projects/{project}/config
// (ADR 0034): what changed, or with ?dry_run=1 what would change.
type ConfigApplied struct {
	Changes     []projectconfig.Change `json:"changes"`
	NoChanges   bool                   `json:"no_changes"`
	DryRun      bool                   `json:"dry_run"`
	OldRevision string                 `json:"old_revision"`
	NewRevision string                 `json:"new_revision"`
}

// ConfigScope is the step-up scope of applying one config document: the
// project and the SHA-256 of the exact request body (ADR 0034).
func ConfigScope(projectID string, body []byte) string {
	sum := sha256.Sum256(body)
	return "config:" + projectID + ":" + hex.EncodeToString(sum[:])
}

func (s *Server) configService() (*projectconfig.Service, error) {
	if s.Config == nil {
		return nil, errUnavailable
	}
	return s.Config, nil
}

// getConfig returns the project's config document as YAML, with its
// revision in X-Config-Revision.
func (s *Server) getConfig(w http.ResponseWriter, r *http.Request) {
	svc, err := s.configService()
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	cur, err := svc.Get(r.Context(), r.PathValue("project"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Config-Revision", cur.Revision)
	w.WriteHeader(http.StatusOK)
	w.Write(cur.YAML)
}

// putConfig applies a config document. If-Match names the revision the
// document is based on; the dashboard needs step-up for the exact body.
func (s *Server) putConfig(w http.ResponseWriter, r *http.Request, origin string) {
	svc, err := s.configService()
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, projectconfig.MaxInput+1))
	if err != nil {
		s.writeError(w, r, fmt.Errorf("%w: read body: %v", sandbox.ErrInvalid, err))
		return
	}
	p, err := s.Manager.Store.ProjectBySlug(r.Context(), r.PathValue("project"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	dryRun := r.URL.Query().Get("dry_run") == "1"
	// A dry run changes nothing, so it needs no step-up.
	if !dryRun && !s.stepUp(r, origin, ConfigScope(p.ID, body)) {
		s.writeError(w, r, fmt.Errorf("%w: %v", sandbox.ErrCeiling, errStepUp))
		return
	}
	res, err := svc.Apply(r.Context(), p.Slug, body, r.Header.Get("If-Match"), dryRun)
	if !dryRun {
		s.auditConfig(r, origin, p, res, err)
	}
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if res.Changes == nil {
		res.Changes = []projectconfig.Change{}
	}
	writeJSON(w, http.StatusOK, ConfigApplied{Changes: res.Changes, NoChanges: res.NoChanges(), DryRun: res.DryRun,
		OldRevision: res.OldRevision, NewRevision: res.NewRevision})
}

// auditConfig records a config apply that changed something, or failed
// after changing a part. It holds revisions and field paths, never
// values: the Containerfile and e-mail addresses stay out.
func (s *Server) auditConfig(r *http.Request, origin string, p db.Project, res projectconfig.Result, applyErr error) {
	if s.Audit == nil {
		return
	}
	var partial *projectconfig.PartialError
	result, detail := audit.ResultOK, ""
	switch {
	case errors.As(applyErr, &partial):
		result, detail = audit.ResultError, fmt.Sprintf("partly applied: %v", partial.Applied)
	case applyErr != nil || res.NoChanges():
		return
	}
	args, _ := json.Marshal(map[string]any{"project": p.Slug, "old_revision": res.OldRevision,
		"new_revision": res.NewRevision, "fields": projectconfig.Paths(res.Changes)})
	if _, err := s.Audit.Append(r.Context(), audit.Event{Actor: origin, Tool: "project.config.apply", Args: args,
		Result: result, Detail: detail}); err != nil {
		s.logf("audit project.config.apply: %v", err)
	}
}

func configPath(project string) string { return "/v1/projects/" + url.PathEscape(project) + "/config" }
