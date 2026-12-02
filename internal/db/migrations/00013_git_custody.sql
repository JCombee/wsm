-- +goose Up
-- P5: git custody (ADR 0029).
--
-- A project with a repository can get custody: a signing key, sealed with
-- the manager's key and bound to the project (ADR 0009), and the committer
-- identity that re-signed commits carry (the owner's verified forge
-- address). sensitive_paths replaces the default list of sensitive paths
-- when it is set. All of it is part of the ceiling: only the API changes it
-- (CLAUDE.md invariant 5).

ALTER TABLE projects ADD COLUMN signing_key_pub TEXT;
ALTER TABLE projects ADD COLUMN signing_key_enc BLOB
    CHECK ((signing_key_pub IS NULL) = (signing_key_enc IS NULL));
ALTER TABLE projects ADD COLUMN committer_name TEXT
    CHECK (committer_name IS NULL OR length(committer_name) BETWEEN 1 AND 100);
ALTER TABLE projects ADD COLUMN committer_email TEXT
    CHECK ((committer_name IS NULL) = (committer_email IS NULL)
        AND (committer_email IS NULL OR length(committer_email) BETWEEN 1 AND 200));
ALTER TABLE projects ADD COLUMN sensitive_paths TEXT
    CHECK (sensitive_paths IS NULL OR (json_valid(sensitive_paths) AND json_type(sensitive_paths) = 'array'));

-- One push request of an agent. sandbox_id has no foreign key: a request
-- in review outlives its sandbox, and the owner can still approve it.
CREATE TABLE push_requests (
    id            TEXT PRIMARY KEY CHECK (id GLOB 'pr-[0-9a-f]*' AND length(id) = 15),
    project_id    TEXT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    sandbox_id    TEXT NOT NULL,
    sandbox_slug  TEXT NOT NULL,
    branch        TEXT NOT NULL,
    repo          TEXT NOT NULL,
    remote_branch TEXT NOT NULL CHECK (remote_branch GLOB 'agent/*'),
    state         TEXT NOT NULL CHECK (state IN ('running', 'pushed', 'up_to_date', 'review',
                      'changes_requested', 'superseded', 'refused', 'failed')),
    detail        TEXT NOT NULL,
    comment       TEXT NOT NULL DEFAULT '',
    bundle_bytes  INTEGER NOT NULL DEFAULT 0,
    bundle_sha256 TEXT NOT NULL DEFAULT '',
    agent_tip     TEXT NOT NULL DEFAULT '',
    signed_tip    TEXT NOT NULL DEFAULT '',
    commits       INTEGER NOT NULL DEFAULT 0,
    paths         INTEGER NOT NULL DEFAULT 0,
    symlinks      INTEGER NOT NULL DEFAULT 0,
    sensitive     TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(sensitive) AND json_type(sensitive) = 'array'),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    millis        INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE INDEX push_requests_sandbox ON push_requests (sandbox_id, created_at);
CREATE INDEX push_requests_project ON push_requests (project_id, created_at);

-- +goose Down
DROP INDEX push_requests_project;
DROP INDEX push_requests_sandbox;
DROP TABLE push_requests;
ALTER TABLE projects DROP COLUMN sensitive_paths;
ALTER TABLE projects DROP COLUMN committer_email;
ALTER TABLE projects DROP COLUMN committer_name;
ALTER TABLE projects DROP COLUMN signing_key_enc;
ALTER TABLE projects DROP COLUMN signing_key_pub;
