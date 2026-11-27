package custody

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// SQLiteLookup finds a token's sandbox in wsm's database with the sqlite3
// CLI, read-only. The only value in the query is the token's sha256, which
// custodyd computed itself and checks as 64 hex digits. In P5 this is the
// manager's own lookup (ADR 0012).
type SQLiteLookup struct {
	Bin     string
	DB      string
	Timeout time.Duration
}

// Lookup implements TokenLookup.
func (l SQLiteLookup) Lookup(ctx context.Context, hash string) (*Identity, error) {
	if !hashPattern.MatchString(hash) {
		return nil, errors.New("token hash must be 64 hex digits")
	}
	timeout := l.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	q := "SELECT s.id AS id, s.slug AS slug, s.pod_name AS pod_name, s.status AS status, p.slug AS project, p.linux_user AS linux_user " +
		"FROM sandboxes s JOIN projects p ON p.id = s.project_id WHERE s.mcp_token_hash = '" + hash + "';"
	cmd := exec.CommandContext(ctx, l.Bin, "-readonly", "-json", "-bail", l.DB, q)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/nonexistent"}
	cmd.Dir = "/"
	out := &capped{max: 64 << 10}
	errOut := &tail{max: 1024}
	cmd.Stdout, cmd.Stderr = out, errOut
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("sqlite3: %w: %s", err, errOut)
	}
	if out.over {
		return nil, errors.New("sqlite3: output too large")
	}
	text := strings.TrimSpace(out.buf.String())
	if text == "" {
		return nil, nil
	}
	var rows []Identity
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		return nil, fmt.Errorf("sqlite3: %w", err)
	}
	switch len(rows) {
	case 0:
		return nil, nil
	case 1:
		if err := rows[0].Check(); err != nil {
			return nil, err
		}
		return &rows[0], nil
	}
	return nil, errors.New("sqlite3: " + strconv.Itoa(len(rows)) + " sandboxes share a token hash")
}

// MapLookup is a fixed token table, for tests.
type MapLookup map[string]Identity

// Lookup implements TokenLookup.
func (m MapLookup) Lookup(_ context.Context, hash string) (*Identity, error) {
	id, ok := m[hash]
	if !ok {
		return nil, nil
	}
	return &id, nil
}
