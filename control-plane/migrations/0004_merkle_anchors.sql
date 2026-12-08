-- +goose Up
-- +goose StatementBegin

-- CHUNK-1.5: Merkle audit anchoring table.
--
-- Stores signed Merkle roots exported from the audit log. Each org has its own
-- chain of anchors, keyed by (org_id, seq). The root is a SHA-256 digest of
-- the Merkle tree built from that interval's event payload hashes; signature
-- is the org's policy-signing-key signature over the root.

CREATE TABLE IF NOT EXISTS app.anchors (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       UUID NOT NULL REFERENCES app.organizations(id),
    seq          BIGINT NOT NULL,
    root         BYTEA NOT NULL,
    signature    BYTEA,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, seq)
);

ALTER TABLE app.anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.anchors FORCE ROW LEVEL SECURITY;

CREATE POLICY anchor_isolation ON app.anchors
    USING (org_id = app.current_org_id()::UUID)
    WITH CHECK (org_id = app.current_org_id()::UUID);

CREATE INDEX IF NOT EXISTS idx_anchors_org_id_seq
    ON app.anchors(org_id, seq);

-- Grant the application role read access to anchors.
GRANT SELECT ON app.anchors TO endpoint_control_plane;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP POLICY IF EXISTS anchor_isolation ON app.anchors;
DROP INDEX IF EXISTS idx_anchors_org_id_seq;
DROP TABLE IF EXISTS app.anchors;

-- +goose StatementEnd
