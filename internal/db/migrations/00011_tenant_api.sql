-- +goose Up
-- P1: the tenant API (ADR 0020). A control room drives its project's
-- sandboxes through a tenant socket, within the project's ceiling
-- (CLAUDE.md invariants 5 and 14).
--
-- projects.max_sandboxes is part of the ceiling: the tenant API creates no
-- sandbox once the project has that many, counting every sandbox of the
-- project, the owner's included (plan-paperclip section 13.7).
--
-- sandboxes.origin says what made a sandbox. The tenant API sees only the
-- sandboxes with origin 'tenant'. Existing sandboxes came from the CLI or
-- the dashboard; they become 'cli'.
--
-- sandboxes.cpu_limit, mem_limit and pids_limit are the sandbox's own
-- limits, at most the project's; NULL means the project's.
--
-- control_rooms holds one control-room user per project. Its UID range is
-- the one of internal/cruid; TestControlRoomUIDCheckMatchesRange keeps them
-- equal. env_deny is a JSON array of environment names the tenant API
-- strips from every exec (spike 07).

ALTER TABLE projects ADD COLUMN max_sandboxes INTEGER NOT NULL DEFAULT 5
    CHECK (max_sandboxes BETWEEN 0 AND 1000);

ALTER TABLE sandboxes ADD COLUMN origin TEXT NOT NULL DEFAULT 'cli'
    CHECK (origin IN ('cli', 'dashboard', 'tenant'));
ALTER TABLE sandboxes ADD COLUMN cpu_limit INTEGER CHECK (cpu_limit > 0);
ALTER TABLE sandboxes ADD COLUMN mem_limit INTEGER CHECK (mem_limit > 0);
ALTER TABLE sandboxes ADD COLUMN pids_limit INTEGER CHECK (pids_limit > 0);

CREATE TABLE control_rooms (
    project_id TEXT PRIMARY KEY REFERENCES projects (id) ON DELETE RESTRICT,
    linux_user TEXT NOT NULL UNIQUE,
    linux_uid  INTEGER NOT NULL UNIQUE CHECK (linux_uid BETWEEN 60600 AND 61099),
    env_deny   TEXT NOT NULL CHECK (json_valid(env_deny) AND json_type(env_deny) = 'array'),
    created_at TEXT NOT NULL
) STRICT;

-- +goose Down
DROP TABLE control_rooms;
ALTER TABLE sandboxes DROP COLUMN pids_limit;
ALTER TABLE sandboxes DROP COLUMN mem_limit;
ALTER TABLE sandboxes DROP COLUMN cpu_limit;
ALTER TABLE sandboxes DROP COLUMN origin;
ALTER TABLE projects DROP COLUMN max_sandboxes;
