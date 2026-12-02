package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/JCombee/wsm/internal/custody"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/sandbox"
)

// Custody is a project's git custody setup, as the API shows it.
type Custody struct {
	CommitterName  string `json:"committer_name,omitempty"`
	CommitterEmail string `json:"committer_email,omitempty"`
	// SigningKey is the public signing key ("ssh-ed25519 ..."), for the
	// owner's forge account; empty until custody is set up.
	SigningKey string `json:"signing_key,omitempty"`
	// Sensitive is the effective list of sensitive paths; Default says
	// whether it is wsm's default list.
	Sensitive []string `json:"sensitive"`
	Default   bool     `json:"default"`
}

// SetCustodyRequest is the body of PUT /v1/projects/{project}/custody.
// Without sensitive and default_sensitive the project keeps its list.
type SetCustodyRequest struct {
	CommitterName    string   `json:"committer_name"`
	CommitterEmail   string   `json:"committer_email"`
	Sensitive        []string `json:"sensitive,omitempty"`
	DefaultSensitive bool     `json:"default_sensitive,omitempty"`
}

// ChangesRequest is the body of POST .../pushes/{id}/changes.
type ChangesRequest struct {
	Comment string `json:"comment"`
}

// maxDiff caps the diff of a push request in review.
const maxDiff = 2 << 20

// errStepUp refuses an approval or a custody change from the dashboard
// without a valid step-up token (ADR 0030). A custody change could empty
// the sensitive paths, which is as good as an approval.
var errStepUp = errors.New("this needs step-up: confirm with your passkey")

// ApproveScope is the step-up scope of approving one push request: the
// project, the request and the re-signed tip the owner saw.
func ApproveScope(projectID, requestID, signedTip string) string {
	return "push_approve:" + projectID + ":" + requestID + ":" + signedTip
}

// CustodyScope is the step-up scope of one custody change: the project
// and the SHA-256 of the exact request body.
func CustodyScope(projectID string, body []byte) string {
	sum := sha256.Sum256(body)
	return "custody:" + projectID + ":" + hex.EncodeToString(sum[:])
}

// stepUp checks a dashboard request's step-up token for scope. The CLI
// needs none: the admin socket is full administration (ADR 0005).
func (s *Server) stepUp(r *http.Request, origin, scope string) bool {
	if origin == db.OriginCLI {
		return true
	}
	return s.StepUp != nil && s.StepUp(r, scope)
}

func (s *Server) custodyProject(r *http.Request) (db.Project, error) {
	if s.Custody == nil {
		return db.Project{}, errUnavailable
	}
	return s.Manager.Store.ProjectBySlug(r.Context(), r.PathValue("project"))
}

func (s *Server) getCustody(w http.ResponseWriter, r *http.Request) {
	p, err := s.custodyProject(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	c, err := s.Manager.Store.ProjectCustody(r.Context(), p.ID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toCustody(c))
}

func toCustody(c db.Custody) Custody {
	out := Custody{CommitterName: c.CommitterName, CommitterEmail: c.CommitterEmail, SigningKey: c.SigningKeyPub,
		Sensitive: c.Sensitive}
	if out.Sensitive == nil {
		out.Sensitive, out.Default = append([]string(nil), custody.DefaultSensitive...), true
	}
	return out
}

func (s *Server) setCustody(w http.ResponseWriter, r *http.Request, origin string) {
	p, err := s.custodyProject(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	var req SetCustodyRequest
	body, err := readBody(r, maxRequestBody, &req)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if !s.stepUp(r, origin, CustodyScope(p.ID, body)) {
		s.writeError(w, r, fmt.Errorf("%w: %v", sandbox.ErrCeiling, errStepUp))
		return
	}
	if _, err := s.Custody.Configure(r.Context(), p, custody.Setup{CommitterName: req.CommitterName,
		CommitterEmail: req.CommitterEmail, Sensitive: req.Sensitive, DefaultSensitive: req.DefaultSensitive}); err != nil {
		s.writeError(w, r, custodyErr(err))
		return
	}
	c, err := s.Manager.Store.ProjectCustody(r.Context(), p.ID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toCustody(c))
}

// custodyErr maps custody's errors onto the API's statuses.
func custodyErr(err error) error {
	switch {
	case errors.Is(err, db.ErrInvalid), errors.Is(err, custody.ErrNoRepo):
		return fmt.Errorf("%w: %v", sandbox.ErrInvalid, err)
	case errors.Is(err, custody.ErrNotFound):
		return fmt.Errorf("%w: %v", db.ErrNotFound, err)
	case errors.Is(err, custody.ErrNotInReview), errors.Is(err, custody.ErrNotConfigured):
		return fmt.Errorf("%w: %v", sandbox.ErrState, err)
	}
	return err
}

func (s *Server) listPushes(w http.ResponseWriter, r *http.Request) {
	p, err := s.custodyProject(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > 500 {
			s.writeError(w, r, fmt.Errorf("%w: limit must be 1-500", sandbox.ErrInvalid))
			return
		}
	}
	list, err := s.Custody.List(r.Context(), p, limit)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// pushDiff answers with the diff of a request in review as plain text. It
// comes from a sandbox: clients show it as text only (invariant 11).
func (s *Server) pushDiff(w http.ResponseWriter, r *http.Request) {
	p, err := s.custodyProject(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	diff, truncated, err := s.Custody.Diff(r.Context(), p, r.PathValue("id"), maxDiff)
	if err != nil {
		s.writeError(w, r, custodyErr(err))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Disposition", "attachment")
	if truncated {
		w.Header().Set("X-Wsm-Truncated", "1")
	}
	w.WriteHeader(http.StatusOK)
	w.Write(diff)
}

func (s *Server) approvePush(w http.ResponseWriter, r *http.Request, origin string) {
	p, err := s.custodyProject(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	id := r.PathValue("id")
	actor := origin
	if origin != db.OriginCLI {
		// The token names the re-signed tip the owner saw; Approve pushes
		// only the tip stored with the request, which must be that one.
		current, err := s.Custody.Reviewable(r.Context(), p, id)
		if err != nil {
			s.writeError(w, r, custodyErr(err))
			return
		}
		if !s.stepUp(r, origin, ApproveScope(p.ID, current.ID, current.SignedTip)) {
			s.writeError(w, r, fmt.Errorf("%w: %v", sandbox.ErrCeiling, errStepUp))
			return
		}
		actor = origin + "+stepup"
	}
	// The push outlives a client that went away.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Minute)
	defer cancel()
	req, err := s.Custody.Approve(ctx, p, id, actor)
	if err != nil {
		s.writeError(w, r, custodyErr(err))
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) requestChanges(w http.ResponseWriter, r *http.Request, origin string) {
	p, err := s.custodyProject(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	var body ChangesRequest
	if err := decodeBody(r, maxRequestBody, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	if body.Comment == "" || len(body.Comment) > custody.MaxComment {
		s.writeError(w, r, fmt.Errorf("%w: comment must be 1-%d bytes", sandbox.ErrInvalid, custody.MaxComment))
		return
	}
	req, err := s.Custody.RequestChanges(r.Context(), p, r.PathValue("id"), body.Comment, origin)
	if err != nil {
		s.writeError(w, r, custodyErr(err))
		return
	}
	writeJSON(w, http.StatusOK, req)
}

// Custody returns a project's custody setup.
func (c *Client) Custody(ctx context.Context, project string) (Custody, error) {
	var out Custody
	err := c.do(ctx, http.MethodGet, "/v1/projects/"+url.PathEscape(project)+"/custody", nil, &out)
	return out, err
}

// SetCustody sets a project's committer and sensitive paths.
func (c *Client) SetCustody(ctx context.Context, project string, req SetCustodyRequest) (Custody, error) {
	var out Custody
	err := c.do(ctx, http.MethodPut, "/v1/projects/"+url.PathEscape(project)+"/custody", req, &out)
	return out, err
}

// Pushes lists a project's push requests, newest first.
func (c *Client) Pushes(ctx context.Context, project string) ([]db.PushRequest, error) {
	var out []db.PushRequest
	err := c.do(ctx, http.MethodGet, "/v1/projects/"+url.PathEscape(project)+"/pushes", nil, &out)
	return out, err
}

// PushDiff returns the diff of a push request in review, as text.
func (c *Client) PushDiff(ctx context.Context, project, id string) (string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://wsm/v1/projects/"+url.PathEscape(project)+"/pushes/"+url.PathEscape(id)+"/diff", nil)
	if err != nil {
		return "", false, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDiff+1))
	if err != nil {
		return "", false, err
	}
	if resp.StatusCode >= 300 {
		var e Error
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return "", false, fmt.Errorf("%s", e.Error)
		}
		return "", false, fmt.Errorf("diff: %s", resp.Status)
	}
	if len(data) > maxDiff {
		return "", false, fmt.Errorf("diff exceeds %d bytes", maxDiff)
	}
	return string(data), resp.Header.Get("X-Wsm-Truncated") == "1", nil
}

// ApprovePush approves a push request in review.
func (c *Client) ApprovePush(ctx context.Context, project, id string) (db.PushRequest, error) {
	var out db.PushRequest
	err := c.do(ctx, http.MethodPost, "/v1/projects/"+url.PathEscape(project)+"/pushes/"+url.PathEscape(id)+"/approve", nil, &out)
	return out, err
}

// RequestPushChanges sends a push request in review back with a comment.
func (c *Client) RequestPushChanges(ctx context.Context, project, id, comment string) (db.PushRequest, error) {
	var out db.PushRequest
	err := c.do(ctx, http.MethodPost, "/v1/projects/"+url.PathEscape(project)+"/pushes/"+url.PathEscape(id)+"/changes",
		ChangesRequest{Comment: comment}, &out)
	return out, err
}
