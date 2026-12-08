-- +goose Up
-- +goose StatementBegin

-- Monotonic revision for the editable rule document and per-device overrides.
--
-- Distributed policy bundles are compiled from the rule set at stream time
-- rather than stored, so the agent's anti-rollback epoch needs a value that
-- advances on every edit. Rule saves and device-policy saves both bump this
-- counter; the compile path derives the delivered version_epoch from it.

CREATE TABLE IF NOT EXISTS app.policy_revisions (
    org_id UUID PRIMARY KEY REFERENCES app.organizations(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE app.policy_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.policy_revisions FORCE ROW LEVEL SECURITY;
CREATE POLICY policy_revision_isolation ON app.policy_revisions
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

GRANT SELECT, INSERT, UPDATE, DELETE ON app.policy_revisions TO endpoint_control_plane;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

REVOKE SELECT, INSERT, UPDATE, DELETE ON app.policy_revisions FROM endpoint_control_plane;

DROP TABLE IF EXISTS app.policy_revisions;

-- +goose StatementEnd
