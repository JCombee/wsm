package db

import (
	"context"
	"fmt"
)

// SetSandboxSpec records what a sandbox's pod and container were made from
// (ADR 0034).
func (s *Store) SetSandboxSpec(ctx context.Context, id, specHash, specParts, imageID string) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE sandboxes SET spec_hash = ?, spec_parts = ?, image_id = ? WHERE id = ?`,
		nullString(specHash), nullString(specParts), nullString(imageID), id)
	if err != nil {
		return fmt.Errorf("set spec of sandbox %s: %w", id, mapErr(err))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("set spec of sandbox %s: %w", id, ErrNotFound)
	}
	return nil
}

// ReplaceMCPToken stores the hash of a new MCP token for a sandbox; the
// old token stops working at once.
func (s *Store) ReplaceMCPToken(ctx context.Context, id, hash string) error {
	if hash == "" {
		return fmt.Errorf("replace mcp token of sandbox %s: %w: empty hash", id, ErrInvalid)
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE sandboxes SET mcp_token_hash = ? WHERE id = ?`, hash, id)
	if err != nil {
		return fmt.Errorf("replace mcp token of sandbox %s: %w", id, mapErr(err))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("replace mcp token of sandbox %s: %w", id, ErrNotFound)
	}
	return nil
}

// SetSandboxHostPort sets the host port of a sandbox's preview; 0 clears
// it.
func (s *Store) SetSandboxHostPort(ctx context.Context, id string, port int) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE sandboxes SET host_port = ? WHERE id = ?`, nullInt(port), id)
	if err != nil {
		return fmt.Errorf("set host port of sandbox %s: %w", id, mapErr(err))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("set host port of sandbox %s: %w", id, ErrNotFound)
	}
	return nil
}
