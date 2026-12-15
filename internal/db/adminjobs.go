package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Admin job states (ADR 0033, point 9).
const (
	AdminJobRunning     = "running"
	AdminJobSucceeded   = "succeeded"
	AdminJobFailed      = "failed"
	AdminJobInterrupted = "interrupted"
)

// AdminJobPrefix starts every admin job ID.
const AdminJobPrefix = "job_"

// AdminJob is one row of admin_jobs: a long admin MCP tool that runs in the
// background.
type AdminJob struct {
	ID         string
	Tool       string
	ArgsJSON   string
	TokenName  string
	State      string
	ResultJSON string // empty until the job succeeded
	Error      string // empty unless the job failed or was interrupted
	CreatedAt  time.Time
	FinishedAt *time.Time
}

const adminJobColumns = `id, tool, args_json, token_name, state, result_json, error, created_at, finished_at`

func scanAdminJob(row interface{ Scan(...any) error }) (AdminJob, error) {
	var j AdminJob
	var created string
	var result, errMsg, finished sql.NullString
	if err := row.Scan(&j.ID, &j.Tool, &j.ArgsJSON, &j.TokenName, &j.State, &result, &errMsg, &created, &finished); err != nil {
		return j, mapErr(err)
	}
	j.ResultJSON, j.Error = result.String, errMsg.String
	var err error
	if j.CreatedAt, err = parseTime(created); err != nil {
		return j, err
	}
	if finished.Valid {
		t, err := parseTime(finished.String)
		if err != nil {
			return j, err
		}
		j.FinishedAt = &t
	}
	return j, nil
}

// CreateAdminJob stores a new running job.
func (s *Store) CreateAdminJob(ctx context.Context, tool, argsJSON, tokenName string) (AdminJob, error) {
	if tool == "" || len(tool) > 64 {
		return AdminJob{}, fmt.Errorf("create admin job: %w", ErrInvalid)
	}
	id, err := NewID()
	if err != nil {
		return AdminJob{}, err
	}
	j := AdminJob{ID: AdminJobPrefix + id, Tool: tool, ArgsJSON: argsJSON, TokenName: tokenName,
		State: AdminJobRunning, CreatedAt: s.Now().UTC()}
	if _, err := s.DB.ExecContext(ctx, `
		INSERT INTO admin_jobs (id, tool, args_json, token_name, state, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		j.ID, j.Tool, j.ArgsJSON, j.TokenName, j.State, formatTime(j.CreatedAt)); err != nil {
		return AdminJob{}, fmt.Errorf("create admin job: %w", mapErr(err))
	}
	return j, nil
}

// FinishAdminJob ends a running job with state succeeded or failed. A job
// that is not running any more is ErrNotFound, so a late finish cannot
// overwrite an interrupted job.
func (s *Store) FinishAdminJob(ctx context.Context, id, state, resultJSON, errMsg string) error {
	if state != AdminJobSucceeded && state != AdminJobFailed {
		return fmt.Errorf("finish admin job %s: %w", id, ErrInvalid)
	}
	var result, e any
	if resultJSON != "" {
		result = resultJSON
	}
	if errMsg != "" {
		e = errMsg
	}
	res, err := s.DB.ExecContext(ctx, `
		UPDATE admin_jobs SET state = ?, result_json = ?, error = ?, finished_at = ?
		WHERE id = ? AND state = 'running'`, state, result, e, formatTime(s.Now()), id)
	if err != nil {
		return fmt.Errorf("finish admin job %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("finish admin job %s: %w", id, ErrNotFound)
	}
	return nil
}

// AdminJob returns the job with this ID, or ErrNotFound.
func (s *Store) AdminJob(ctx context.Context, id string) (AdminJob, error) {
	j, err := scanAdminJob(s.DB.QueryRowContext(ctx, `SELECT `+adminJobColumns+` FROM admin_jobs WHERE id = ?`, id))
	if err != nil {
		return AdminJob{}, fmt.Errorf("admin job %s: %w", id, err)
	}
	return j, nil
}

// AdminJobs lists the newest jobs first, at most limit.
func (s *Store) AdminJobs(ctx context.Context, limit int) ([]AdminJob, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+adminJobColumns+` FROM admin_jobs
		ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list admin jobs: %w", err)
	}
	defer rows.Close()
	var out []AdminJob
	for rows.Next() {
		j, err := scanAdminJob(rows)
		if err != nil {
			return nil, fmt.Errorf("list admin jobs: %w", err)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// RunningAdminJob returns the running job of tool with exactly these
// arguments, or ErrNotFound.
func (s *Store) RunningAdminJob(ctx context.Context, tool, argsJSON string) (AdminJob, error) {
	j, err := scanAdminJob(s.DB.QueryRowContext(ctx, `SELECT `+adminJobColumns+` FROM admin_jobs
		WHERE state = 'running' AND tool = ? AND args_json = ? ORDER BY created_at LIMIT 1`, tool, argsJSON))
	if err != nil {
		return AdminJob{}, fmt.Errorf("running admin job %s: %w", tool, err)
	}
	return j, nil
}

// InterruptRunningAdminJobs marks every running job as interrupted, for the
// start of wsm: nothing runs the work of such a job any more. It returns
// the jobs it changed.
func (s *Store) InterruptRunningAdminJobs(ctx context.Context) ([]AdminJob, error) {
	rows, err := s.DB.QueryContext(ctx, `
		UPDATE admin_jobs SET state = 'interrupted', error = 'wsm stopped while the job was running', finished_at = ?
		WHERE state = 'running' RETURNING `+adminJobColumns, formatTime(s.Now()))
	if err != nil {
		return nil, fmt.Errorf("interrupt admin jobs: %w", err)
	}
	defer rows.Close()
	var out []AdminJob
	for rows.Next() {
		j, err := scanAdminJob(rows)
		if err != nil {
			return nil, fmt.Errorf("interrupt admin jobs: %w", err)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// PruneAdminJobs deletes finished jobs that ended more than olderThan ago.
// It returns how many it deleted.
func (s *Store) PruneAdminJobs(ctx context.Context, olderThan time.Duration) (int, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM admin_jobs WHERE state <> 'running' AND finished_at < ?`,
		formatTime(s.Now().Add(-olderThan)))
	if err != nil {
		return 0, fmt.Errorf("prune admin jobs: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
