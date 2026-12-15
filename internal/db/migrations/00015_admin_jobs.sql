-- +goose Up
-- Admin MCP (ADR 0033, point 9): background jobs of the long tools. A job
-- outlives the client's connection and a restart of wsm: the row keeps the
-- state, the result and the error. args_json is what the tool was called with
-- (never a token or secret); token_name is the admin token's name, as in the
-- audit log. A job that was running at a restart becomes 'interrupted'.

CREATE TABLE admin_jobs (
    id          TEXT PRIMARY KEY CHECK (length(id) = 16 AND id GLOB 'job_*'),
    tool        TEXT NOT NULL CHECK (length(tool) BETWEEN 1 AND 64),
    args_json   TEXT NOT NULL,
    token_name  TEXT NOT NULL,
    state       TEXT NOT NULL CHECK (state IN ('running', 'succeeded', 'failed', 'interrupted')),
    result_json TEXT,
    error       TEXT,
    created_at  TEXT NOT NULL,
    finished_at TEXT
);

CREATE INDEX admin_jobs_created ON admin_jobs (created_at, id);

-- +goose Down
DROP TABLE admin_jobs;
