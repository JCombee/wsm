-- +goose Up
-- P2: the control room as a managed pod (ADR 0023-0025).
--
-- secrets_enc holds the control room's own secrets (database password,
-- master key, object store keys, tenant token, auth secret), sealed with
-- the manager's key and bound to the project (ADR 0024). NULL until they
-- are made. The tenant API also strips their values from every exec.
--
-- egress is the control room's egress allowlist, a JSON array of
-- {"cidr": "a.b.c.d/n", "port": n}; egress_dns says whether it may use the
-- host resolvers (ADR 0025). Both are part of the ceiling: only the API
-- changes them (CLAUDE.md invariant 5).
--
-- image_id and s3_image_id are the images the owner approved for the
-- control room's pod (the control room image and the object store image),
-- as full image IDs. They are part of the ceiling (CLAUDE.md invariant 16);
-- the pod cannot start without them.
--
-- pod_enabled says whether the owner wants the pod to run. The pods do not
-- start by themselves at boot; wsm starts the enabled ones once it has
-- opened their tenant sockets (ADR 0023).
--
-- The board port needs no column: it follows from the control room's UID
-- (internal/controlroom.BoardPort).

ALTER TABLE control_rooms ADD COLUMN secrets_enc BLOB;
ALTER TABLE control_rooms ADD COLUMN egress TEXT NOT NULL DEFAULT '[]'
    CHECK (json_valid(egress) AND json_type(egress) = 'array');
ALTER TABLE control_rooms ADD COLUMN egress_dns INTEGER NOT NULL DEFAULT 0 CHECK (egress_dns IN (0, 1));
ALTER TABLE control_rooms ADD COLUMN image_id TEXT
    CHECK (image_id IS NULL OR (length(image_id) = 64 AND image_id NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE control_rooms ADD COLUMN s3_image_id TEXT
    CHECK (s3_image_id IS NULL OR (length(s3_image_id) = 64 AND s3_image_id NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE control_rooms ADD COLUMN pod_enabled INTEGER NOT NULL DEFAULT 0 CHECK (pod_enabled IN (0, 1));

-- +goose Down
ALTER TABLE control_rooms DROP COLUMN pod_enabled;
ALTER TABLE control_rooms DROP COLUMN s3_image_id;
ALTER TABLE control_rooms DROP COLUMN image_id;
ALTER TABLE control_rooms DROP COLUMN egress_dns;
ALTER TABLE control_rooms DROP COLUMN egress;
ALTER TABLE control_rooms DROP COLUMN secrets_enc;
