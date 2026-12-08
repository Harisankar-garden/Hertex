-- +goose Up
-- +goose StatementBegin

-- Simplified policy model: one editable rule set per organisation plus
-- per-device overrides and the blocked-attempt records the portal displays.
--
-- The signed policy bundle remains the enforcement artefact. These tables are
-- the human-editable source document that is compiled and signed into that
-- bundle, so the portal never has to decrypt policy payloads.

CREATE TABLE IF NOT EXISTS app.policy_rule_sets (
    org_id UUID PRIMARY KEY REFERENCES app.organizations(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL DEFAULT 0,
    default_domain_action TEXT NOT NULL DEFAULT 'block'
        CHECK (default_domain_action IN ('block', 'allow')),
    applications JSONB NOT NULL DEFAULT '[]'::jsonb,
    external_devices JSONB NOT NULL DEFAULT '[]'::jsonb,
    domains JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);

ALTER TABLE app.policy_rule_sets ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.policy_rule_sets FORCE ROW LEVEL SECURITY;
CREATE POLICY policy_rule_set_isolation ON app.policy_rule_sets
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

CREATE TABLE IF NOT EXISTS app.device_policy_overrides (
    org_id UUID NOT NULL REFERENCES app.organizations(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES app.devices(id) ON DELETE CASCADE,
    exempt BOOLEAN NOT NULL DEFAULT false,
    exempt_reason TEXT NOT NULL DEFAULT '',
    domain_overrides JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, device_id)
);

ALTER TABLE app.device_policy_overrides ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.device_policy_overrides FORCE ROW LEVEL SECURITY;
CREATE POLICY device_policy_override_isolation ON app.device_policy_overrides
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

CREATE TABLE IF NOT EXISTS app.violations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES app.organizations(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES app.devices(id) ON DELETE CASCADE,
    violation_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('domain', 'application', 'external_device')),
    target TEXT NOT NULL,
    action TEXT NOT NULL DEFAULT 'blocked' CHECK (action IN ('blocked', 'allowed')),
    policy_id TEXT,
    occurred_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, violation_id)
);

ALTER TABLE app.violations ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.violations FORCE ROW LEVEL SECURITY;
CREATE POLICY violation_isolation ON app.violations
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

CREATE INDEX IF NOT EXISTS idx_violations_org_device_time
    ON app.violations (org_id, device_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_policy_overrides_org
    ON app.device_policy_overrides (org_id);

-- New tables need explicit grants: the broad GRANT in 0002 only covered the
-- tables that existed at that point.
GRANT SELECT, INSERT, UPDATE, DELETE ON app.policy_rule_sets TO endpoint_control_plane;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.device_policy_overrides TO endpoint_control_plane;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.violations TO endpoint_control_plane;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

REVOKE SELECT, INSERT, UPDATE, DELETE ON app.policy_rule_sets FROM endpoint_control_plane;
REVOKE SELECT, INSERT, UPDATE, DELETE ON app.device_policy_overrides FROM endpoint_control_plane;
REVOKE SELECT, INSERT, UPDATE, DELETE ON app.violations FROM endpoint_control_plane;

DROP TABLE IF EXISTS app.violations;
DROP TABLE IF EXISTS app.device_policy_overrides;
DROP TABLE IF EXISTS app.policy_rule_sets;

-- +goose StatementEnd
