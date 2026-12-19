package db

import (
	"context"
	"fmt"
)

// UpdateProjectConfig replaces the config columns of a project in one
// transaction: name, image, limits, app port, maximum of sandboxes and the
// repository with its deploy key. The slug, the Linux user, the custody
// columns and the ID stay. A project without RepoURL loses its deploy key,
// since the table wants the repository columns together.
func (s *Store) UpdateProjectConfig(ctx context.Context, p Project) error {
	if p.ImageSource == "" {
		p.ImageSource = ImageSourceRegistry
	}
	if err := checkImageSource(&p); err != nil {
		return fmt.Errorf("update project %q: %w", p.Slug, err)
	}
	if err := checkRepo(&p); err != nil {
		return fmt.Errorf("update project %q: %w", p.Slug, err)
	}
	if !ValidMaxSandboxes(p.MaxSandboxes) {
		return fmt.Errorf("update project %q: %w: max sandboxes %d is outside 0-%d", p.Slug, ErrInvalid,
			p.MaxSandboxes, MaxMaxSandboxes)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("update project %q: %w", p.Slug, err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE projects SET name = ?, image_source = ?, image_ref = ?, containerfile = ?,
			cpu_limit = ?, mem_limit = ?, pids_limit = ?, app_port = ?, max_sandboxes = ?,
			repo_url = ?, base_branch = ?, deploy_key_pub = ?, deploy_key_priv_enc = ?
		WHERE id = ?`,
		p.Name, p.ImageSource, p.ImageRef, nullString(p.Containerfile),
		p.CPUMillis, p.MemBytes, p.PidsLimit, nullInt(p.AppPort), p.MaxSandboxes,
		nullString(p.RepoURL), nullString(p.BaseBranch), nullString(p.DeployKeyPub), nullBytes(p.DeployKeySealed), p.ID)
	if err != nil {
		return fmt.Errorf("update project %q: %w", p.Slug, mapErr(err))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("update project %q: %w", p.Slug, ErrNotFound)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("update project %q: %w", p.Slug, err)
	}
	return nil
}

// CountOpenPushRequests returns the number of push requests of a project
// that are running or in review.
func (s *Store) CountOpenPushRequests(ctx context.Context, projectID string) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM push_requests
		WHERE project_id = ? AND state IN (?, ?)`, projectID, PushRunning, PushReview).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count push requests of project %s: %w", projectID, err)
	}
	return n, nil
}
