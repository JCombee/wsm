-- +goose Up
-- Admin MCP (ADR 0033): bearer tokens of the owner's second MCP server. Only
-- the SHA-256 of a token is stored, as lowercase hex. A token is made with
-- the CLI and shown once. Revoking sets revoked_at; the row stays, so the
-- audit log's actor name keeps its meaning.

CREATE TABLE admin_tokens (
    id           TEXT PRIMARY KEY CHECK (length(id) = 12),
    name         TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 40),
    token_hash   TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64
        AND token_hash NOT GLOB '*[^0-9a-f]*'),
    created_at   TEXT NOT NULL,
    expires_at   TEXT,
    revoked_at   TEXT,
    last_used_at TEXT
);

-- +goose Down
DROP TABLE admin_tokens;
