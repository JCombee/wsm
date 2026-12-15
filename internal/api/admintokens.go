package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/JCombee/wsm/internal/admintoken"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/sandbox"
)

// AdminToken is an admin MCP token in API responses: never its hash.
type AdminToken struct {
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	// Active is true when the token works now.
	Active bool `json:"active"`
}

// CreateAdminTokenRequest is the body of POST /v1/admin-tokens.
type CreateAdminTokenRequest struct {
	Name string `json:"name"`
	// ExpiresIn is a Go duration such as "720h"; empty means no expiry.
	ExpiresIn string `json:"expires_in,omitempty"`
}

// CreatedAdminToken is the response of POST /v1/admin-tokens. Token is the
// only time the value is shown.
type CreatedAdminToken struct {
	AdminToken
	Token string `json:"token"`
}

// maxAdminTokenLifetime bounds --expires, so a typo cannot overflow.
const maxAdminTokenLifetime = 10 * 365 * 24 * time.Hour

func toAdminToken(t db.AdminToken, now time.Time) AdminToken {
	return AdminToken{Name: t.Name, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, RevokedAt: t.RevokedAt,
		LastUsedAt: t.LastUsedAt, Active: t.Active(now)}
}

// cliOnly refuses a request that did not come through the CLI's socket:
// admin tokens are made and revoked with the CLI only (ADR 0033).
func (s *Server) cliOnly(w http.ResponseWriter, r *http.Request, origin string) bool {
	if origin == db.OriginCLI {
		return true
	}
	s.writeError(w, r, fmt.Errorf("%w: admin tokens are managed with the wsm CLI only", sandbox.ErrCeiling))
	return false
}

func (s *Server) createAdminToken(w http.ResponseWriter, r *http.Request, origin string) {
	if !s.cliOnly(w, r, origin) {
		return
	}
	var req CreateAdminTokenRequest
	if err := decodeBody(r, maxRequestBody, &req); err != nil {
		s.writeError(w, r, err)
		return
	}
	if !admintoken.ValidName(req.Name) {
		s.writeError(w, r, fmt.Errorf("%w: token name must be 1 to 40 lowercase letters, digits or dashes, not starting with a dash", sandbox.ErrInvalid))
		return
	}
	var expires *time.Time
	if req.ExpiresIn != "" {
		d, err := time.ParseDuration(req.ExpiresIn)
		if err != nil || d <= 0 || d > maxAdminTokenLifetime {
			s.writeError(w, r, fmt.Errorf("%w: expires_in must be a duration between 1s and 87600h", sandbox.ErrInvalid))
			return
		}
		e := time.Now().Add(d).UTC()
		expires = &e
	}
	token, hash, err := admintoken.New()
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	row, err := s.Manager.Store.CreateAdminToken(r.Context(), req.Name, hash, expires)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, CreatedAdminToken{AdminToken: toAdminToken(row, time.Now()), Token: token})
}

func (s *Server) listAdminTokens(w http.ResponseWriter, r *http.Request, origin string) {
	if !s.cliOnly(w, r, origin) {
		return
	}
	rows, err := s.Manager.Store.AdminTokens(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	now := time.Now()
	out := make([]AdminToken, 0, len(rows))
	for _, t := range rows {
		out = append(out, toAdminToken(t, now))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) revokeAdminToken(w http.ResponseWriter, r *http.Request, origin string) {
	if !s.cliOnly(w, r, origin) {
		return
	}
	if err := s.Manager.Store.RevokeAdminToken(r.Context(), r.PathValue("name")); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// CreateAdminToken makes an admin MCP token. The value is in the answer
// and nowhere else.
func (c *Client) CreateAdminToken(ctx context.Context, req CreateAdminTokenRequest) (CreatedAdminToken, error) {
	var out CreatedAdminToken
	err := c.do(ctx, http.MethodPost, "/v1/admin-tokens", req, &out)
	return out, err
}

// AdminTokens lists the admin MCP tokens, without values.
func (c *Client) AdminTokens(ctx context.Context) ([]AdminToken, error) {
	var out []AdminToken
	err := c.do(ctx, http.MethodGet, "/v1/admin-tokens", nil, &out)
	return out, err
}

// RevokeAdminToken revokes an admin MCP token.
func (c *Client) RevokeAdminToken(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/v1/admin-tokens/"+url.PathEscape(name), nil, nil)
}
