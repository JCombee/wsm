package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/JCombee/wsm/internal/admintoken"
)

// AdminToken is one row of admin_tokens: a bearer token of the admin MCP
// (ADR 0033), without its hash.
type AdminToken struct {
	ID         string
	Name       string
	CreatedAt  time.Time
	ExpiresAt  *time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
	// TokenHash is set only by AdminTokenByHash, for the caller's
	// constant-time check; lists leave it empty.
	TokenHash string
}

// Active reports whether the token works at now: not revoked and not
// expired.
func (t AdminToken) Active(now time.Time) bool {
	if t.RevokedAt != nil {
		return false
	}
	return t.ExpiresAt == nil || now.Before(*t.ExpiresAt)
}

const adminTokenColumns = `id, name, created_at, expires_at, revoked_at, last_used_at`

func scanAdminToken(row interface{ Scan(...any) error }) (AdminToken, error) {
	var t AdminToken
	var created string
	var expires, revoked, used sql.NullString
	if err := row.Scan(&t.ID, &t.Name, &created, &expires, &revoked, &used); err != nil {
		return t, mapErr(err)
	}
	var err error
	if t.CreatedAt, err = parseTime(created); err != nil {
		return t, err
	}
	for _, f := range []struct {
		in  sql.NullString
		out **time.Time
	}{{expires, &t.ExpiresAt}, {revoked, &t.RevokedAt}, {used, &t.LastUsedAt}} {
		if !f.in.Valid {
			continue
		}
		v, err := parseTime(f.in.String)
		if err != nil {
			return t, err
		}
		*f.out = &v
	}
	return t, nil
}

// CreateAdminToken stores the hash of a new token under name. A name that
// is taken (also by a revoked token) is ErrConflict.
func (s *Store) CreateAdminToken(ctx context.Context, name, hash string, expiresAt *time.Time) (AdminToken, error) {
	if !admintoken.ValidName(name) || !admintoken.ValidHash(hash) {
		return AdminToken{}, fmt.Errorf("create admin token: %w", ErrInvalid)
	}
	id, err := NewID()
	if err != nil {
		return AdminToken{}, err
	}
	t := AdminToken{ID: id, Name: name, CreatedAt: s.Now().UTC()}
	var exp any
	if expiresAt != nil {
		e := expiresAt.UTC()
		t.ExpiresAt = &e
		exp = formatTime(e)
	}
	_, err = s.DB.ExecContext(ctx, `
		INSERT INTO admin_tokens (id, name, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		t.ID, t.Name, hash, formatTime(t.CreatedAt), exp)
	if err != nil {
		return AdminToken{}, fmt.Errorf("create admin token %q: %w", name, mapErr(err))
	}
	return t, nil
}

// AdminTokens lists every admin token, oldest first. It never returns a
// hash.
func (s *Store) AdminTokens(ctx context.Context) ([]AdminToken, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+adminTokenColumns+` FROM admin_tokens ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("list admin tokens: %w", err)
	}
	defer rows.Close()
	var out []AdminToken
	for rows.Next() {
		t, err := scanAdminToken(rows)
		if err != nil {
			return nil, fmt.Errorf("list admin tokens: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AdminTokenByHash returns the token with this hash if it is active: not
// revoked and not expired. Otherwise it returns ErrNotFound, so the caller
// cannot tell the cases apart.
func (s *Store) AdminTokenByHash(ctx context.Context, hash string) (AdminToken, error) {
	row := s.DB.QueryRowContext(ctx, `SELECT `+adminTokenColumns+`, token_hash FROM admin_tokens WHERE token_hash = ?`, hash)
	var stored string
	t, err := scanAdminToken(rowWith{row, &stored})
	if err != nil {
		return AdminToken{}, fmt.Errorf("admin token by hash: %w", err)
	}
	t.TokenHash = stored
	if !t.Active(s.Now().UTC()) {
		return AdminToken{}, fmt.Errorf("admin token by hash: %w", ErrNotFound)
	}
	return t, nil
}

// rowWith scans one more column after the token's own.
type rowWith struct {
	row   *sql.Row
	extra *string
}

func (r rowWith) Scan(dest ...any) error { return r.row.Scan(append(dest, r.extra)...) }

// TouchAdminToken records the use of a token.
func (s *Store) TouchAdminToken(ctx context.Context, id string) error {
	if _, err := s.DB.ExecContext(ctx, `UPDATE admin_tokens SET last_used_at = ? WHERE id = ?`,
		formatTime(s.Now()), id); err != nil {
		return fmt.Errorf("touch admin token %s: %w", id, err)
	}
	return nil
}

// RevokeAdminToken revokes the token called name. Revoking a token that
// is revoked already keeps its first revoked_at and succeeds.
func (s *Store) RevokeAdminToken(ctx context.Context, name string) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE admin_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE name = ?`,
		formatTime(s.Now()), name)
	if err != nil {
		return fmt.Errorf("revoke admin token %q: %w", name, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("revoke admin token %q: %w", name, ErrNotFound)
	}
	return nil
}

// ActiveAdminTokens counts the tokens that work now.
func (s *Store) ActiveAdminTokens(ctx context.Context) (int, error) {
	ts, err := s.AdminTokens(ctx)
	if err != nil {
		return 0, err
	}
	now, n := s.Now().UTC(), 0
	for _, t := range ts {
		if t.Active(now) {
			n++
		}
	}
	return n, nil
}
