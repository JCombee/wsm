-- +goose Up
-- Drift of a sandbox (ADR 0034): spec_hash is the SHA-256 of what the
-- sandbox's pod and container were made from, without the MCP token;
-- spec_parts holds the hash of each part (a JSON object), so the API can
-- say what changed; image_id is the image the container was made from.
-- Rows from before this migration have none of them, and show as drift
-- with the reason "unknown".

ALTER TABLE sandboxes ADD COLUMN spec_hash TEXT;
ALTER TABLE sandboxes ADD COLUMN spec_parts TEXT
    CHECK (spec_parts IS NULL OR (json_valid(spec_parts) AND json_type(spec_parts) = 'object'));
ALTER TABLE sandboxes ADD COLUMN image_id TEXT;

-- +goose Down
ALTER TABLE sandboxes DROP COLUMN image_id;
ALTER TABLE sandboxes DROP COLUMN spec_parts;
ALTER TABLE sandboxes DROP COLUMN spec_hash;
