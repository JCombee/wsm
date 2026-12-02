package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Custody is a project's git custody setup (ADR 0029). It is part of the
// ceiling: only the API changes it.
type Custody struct {
	// SigningKeyPub is the public signing key as "ssh-ed25519 <base64>";
	// empty while the project has none.
	SigningKeyPub string
	// SigningKeySealed is the sealed 32-byte ed25519 seed.
	SigningKeySealed []byte
	// CommitterName and CommitterEmail are the committer of re-signed
	// commits; both empty while custody is not set up.
	CommitterName  string
	CommitterEmail string
	// Sensitive replaces the default sensitive paths when it is not nil.
	Sensitive []string
}

// Configured reports whether push requests can run: a signing key and a
// committer.
func (c Custody) Configured() bool {
	return c.SigningKeyPub != "" && len(c.SigningKeySealed) > 0 && c.CommitterName != "" && c.CommitterEmail != ""
}

// ProjectCustody returns a project's custody setup.
func (s *Store) ProjectCustody(ctx context.Context, projectID string) (Custody, error) {
	var c Custody
	var pub, name, email, sens sql.NullString
	err := s.DB.QueryRowContext(ctx, `SELECT signing_key_pub, signing_key_enc, committer_name, committer_email, sensitive_paths
		FROM projects WHERE id = ?`, projectID).Scan(&pub, &c.SigningKeySealed, &name, &email, &sens)
	if err != nil {
		return c, fmt.Errorf("custody of project %s: %w", projectID, mapErr(err))
	}
	c.SigningKeyPub, c.CommitterName, c.CommitterEmail = pub.String, name.String, email.String
	if sens.Valid {
		if err := json.Unmarshal([]byte(sens.String), &c.Sensitive); err != nil {
			return c, fmt.Errorf("custody of project %s: sensitive paths: %w", projectID, err)
		}
		if c.Sensitive == nil {
			c.Sensitive = []string{}
		}
	}
	return c, nil
}

// SetProjectCustody stores a project's committer and sensitive paths, and
// its signing key when the project has none yet. A signing key is never
// replaced here: pub and sealed are ignored when one exists.
func (s *Store) SetProjectCustody(ctx context.Context, projectID string, c Custody) error {
	if c.CommitterName == "" || c.CommitterEmail == "" {
		return fmt.Errorf("%w: custody needs a committer name and e-mail", ErrInvalid)
	}
	var sens sql.NullString
	if c.Sensitive != nil {
		b, err := json.Marshal(c.Sensitive)
		if err != nil {
			return err
		}
		sens = sql.NullString{String: string(b), Valid: true}
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE projects SET committer_name = ?, committer_email = ?, sensitive_paths = ?,
		signing_key_pub = COALESCE(signing_key_pub, ?), signing_key_enc = COALESCE(signing_key_enc, ?)
		WHERE id = ? AND repo_url IS NOT NULL`,
		c.CommitterName, c.CommitterEmail, sens, nullString(c.SigningKeyPub), nullBytes(c.SigningKeySealed), projectID)
	if err != nil {
		return fmt.Errorf("custody of project %s: %w", projectID, mapErr(err))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("custody of project %s: %w (or it has no repository)", projectID, ErrNotFound)
	}
	return nil
}

// Push request states (ADR 0029). A request ends in one of the final
// states, or waits for the owner in review.
const (
	PushRunning          = "running"
	PushPushed           = "pushed"
	PushUpToDate         = "up_to_date"
	PushReview           = "review"
	PushChangesRequested = "changes_requested"
	PushSuperseded       = "superseded"
	PushRefused          = "refused"
	PushFailed           = "failed"
)

// PushRequest is one row of push_requests.
type PushRequest struct {
	ID           string    `json:"id"`
	ProjectID    string    `json:"project_id"`
	SandboxID    string    `json:"sandbox_id"`
	SandboxSlug  string    `json:"sandbox"`
	Branch       string    `json:"branch"`
	Repo         string    `json:"repo"`
	RemoteBranch string    `json:"remote_branch"`
	State        string    `json:"state"`
	Detail       string    `json:"detail"`
	Comment      string    `json:"comment,omitempty"`
	BundleBytes  int64     `json:"bundle_bytes"`
	BundleSHA256 string    `json:"bundle_sha256,omitempty"`
	AgentTip     string    `json:"agent_tip,omitempty"`
	SignedTip    string    `json:"signed_tip,omitempty"`
	Commits      int       `json:"commits"`
	Paths        int       `json:"paths"`
	Symlinks     int       `json:"symlinks"`
	Sensitive    []string  `json:"sensitive"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	Millis       int64     `json:"millis"`
}

const pushColumns = `id, project_id, sandbox_id, sandbox_slug, branch, repo, remote_branch, state, detail, comment,
	bundle_bytes, bundle_sha256, agent_tip, signed_tip, commits, paths, symlinks, sensitive,
	created_at, updated_at, millis`

func scanPush(row interface{ Scan(...any) error }) (PushRequest, error) {
	var r PushRequest
	var sens, created, updated string
	if err := row.Scan(&r.ID, &r.ProjectID, &r.SandboxID, &r.SandboxSlug, &r.Branch, &r.Repo, &r.RemoteBranch,
		&r.State, &r.Detail, &r.Comment, &r.BundleBytes, &r.BundleSHA256, &r.AgentTip, &r.SignedTip,
		&r.Commits, &r.Paths, &r.Symlinks, &sens, &created, &updated, &r.Millis); err != nil {
		return r, mapErr(err)
	}
	if err := json.Unmarshal([]byte(sens), &r.Sensitive); err != nil {
		return r, fmt.Errorf("push request %s: %w", r.ID, err)
	}
	if r.Sensitive == nil {
		r.Sensitive = []string{}
	}
	var err error
	if r.CreatedAt, err = parseTime(created); err != nil {
		return r, err
	}
	if r.UpdatedAt, err = parseTime(updated); err != nil {
		return r, err
	}
	return r, nil
}

func pushArgs(r *PushRequest) ([]any, error) {
	sens := r.Sensitive
	if sens == nil {
		sens = []string{}
	}
	b, err := json.Marshal(sens)
	if err != nil {
		return nil, err
	}
	return []any{r.SandboxID, r.SandboxSlug, r.Branch, r.Repo, r.RemoteBranch, r.State, r.Detail, r.Comment,
		r.BundleBytes, r.BundleSHA256, r.AgentTip, r.SignedTip, r.Commits, r.Paths, r.Symlinks, string(b),
		formatTime(r.UpdatedAt), r.Millis}, nil
}

// StartPushRequest inserts r in state running and marks every earlier
// request of the same sandbox in review or changes_requested superseded,
// in one transaction. It fails with ErrConflict while another request of
// the sandbox is running.
func (s *Store) StartPushRequest(ctx context.Context, r *PushRequest) error {
	r.State = PushRunning
	now := s.Now()
	r.CreatedAt, r.UpdatedAt = now, now
	args, err := pushArgs(r)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var running int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM push_requests WHERE sandbox_id = ? AND state = ?`,
		r.SandboxID, PushRunning).Scan(&running); err != nil {
		return err
	}
	if running > 0 {
		return fmt.Errorf("%w: a push request of this sandbox is still running", ErrConflict)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE push_requests SET state = ?, detail = ?, updated_at = ?
		WHERE sandbox_id = ? AND state IN (?, ?)`,
		PushSuperseded, "a newer push request replaced this one ("+r.ID+")", formatTime(now),
		r.SandboxID, PushReview, PushChangesRequested); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO push_requests (id, project_id, sandbox_id, sandbox_slug, branch, repo,
		remote_branch, state, detail, comment, bundle_bytes, bundle_sha256, agent_tip, signed_tip, commits, paths,
		symlinks, sensitive, updated_at, millis, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		append(append([]any{r.ID, r.ProjectID}, args...), formatTime(now))...)
	if err != nil {
		return fmt.Errorf("push request: %w", mapErr(err))
	}
	return tx.Commit()
}

// UpdatePushRequest writes r's mutable fields. When from is not empty, the
// row must still be in that state; otherwise ErrConflict.
func (s *Store) UpdatePushRequest(ctx context.Context, r *PushRequest, from string) error {
	r.UpdatedAt = s.Now()
	args, err := pushArgs(r)
	if err != nil {
		return err
	}
	q := `UPDATE push_requests SET sandbox_id = ?, sandbox_slug = ?, branch = ?, repo = ?, remote_branch = ?, state = ?,
		detail = ?, comment = ?, bundle_bytes = ?, bundle_sha256 = ?, agent_tip = ?, signed_tip = ?, commits = ?, paths = ?,
		symlinks = ?, sensitive = ?, updated_at = ?, millis = ? WHERE id = ?`
	args = append(args, r.ID)
	if from != "" {
		q += ` AND state = ?`
		args = append(args, from)
	}
	res, err := s.DB.ExecContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("push request %s: %w", r.ID, mapErr(err))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("push request %s: %w: it is no longer %s", r.ID, ErrConflict, from)
	}
	return nil
}

// PushRequestByID returns one push request.
func (s *Store) PushRequestByID(ctx context.Context, id string) (PushRequest, error) {
	r, err := scanPush(s.DB.QueryRowContext(ctx, `SELECT `+pushColumns+` FROM push_requests WHERE id = ?`, id))
	if err != nil {
		return r, fmt.Errorf("push request %s: %w", id, err)
	}
	return r, nil
}

// LatestPushRequest returns the newest push request of a sandbox.
func (s *Store) LatestPushRequest(ctx context.Context, sandboxID string) (PushRequest, error) {
	r, err := scanPush(s.DB.QueryRowContext(ctx, `SELECT `+pushColumns+` FROM push_requests
		WHERE sandbox_id = ? ORDER BY created_at DESC, id DESC LIMIT 1`, sandboxID))
	if err != nil {
		return r, fmt.Errorf("push requests of sandbox %s: %w", sandboxID, err)
	}
	return r, nil
}

// LatestPushedTip returns the agent tip of the newest request of a sandbox
// that reached the remote, or "".
func (s *Store) LatestPushedTip(ctx context.Context, sandboxID string) (string, error) {
	var tip string
	err := s.DB.QueryRowContext(ctx, `SELECT agent_tip FROM push_requests WHERE sandbox_id = ? AND state IN (?, ?)
		AND agent_tip != '' ORDER BY created_at DESC, id DESC LIMIT 1`, sandboxID, PushPushed, PushUpToDate).Scan(&tip)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("push requests of sandbox %s: %w", sandboxID, err)
	}
	return tip, nil
}

// PushRequests lists a project's push requests, newest first, at most
// limit of them.
func (s *Store) PushRequests(ctx context.Context, projectID string, limit int) ([]PushRequest, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+pushColumns+` FROM push_requests WHERE project_id = ?
		ORDER BY created_at DESC, id DESC LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PushRequest{}
	for rows.Next() {
		r, err := scanPush(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FailRunningPushRequests marks every running request failed. The manager
// calls it at startup: a request cannot survive a restart.
func (s *Store) FailRunningPushRequests(ctx context.Context) (int, error) {
	res, err := s.DB.ExecContext(ctx, `UPDATE push_requests SET state = ?, detail = ?, updated_at = ? WHERE state = ?`,
		PushFailed, "wsm restarted while this request ran", formatTime(s.Now()), PushRunning)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
