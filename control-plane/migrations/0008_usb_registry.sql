-- +goose Up
-- +goose StatementBegin

-- USB and external-storage approval registry plus the organisation's
-- peripheral-class rules. Every row is tenant-scoped through the same
-- fail-closed organisation context used by the rest of the app schema.

CREATE TABLE IF NOT EXISTS app.usb_registry (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES app.organizations(id) ON DELETE CASCADE,
    serial_number TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    capacity TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT '',
    access_mode TEXT NOT NULL DEFAULT 'read_write'
        CHECK (access_mode IN ('read_only', 'read_write')),
    scope TEXT NOT NULL DEFAULT 'global'
        CHECK (scope IN ('global', 'device', 'group')),
    scope_target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'blocked')),
    detected_device_id UUID NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at TIMESTAMPTZ NULL,
    decided_by TEXT NOT NULL DEFAULT '',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, serial_number)
);

ALTER TABLE app.usb_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.usb_registry FORCE ROW LEVEL SECURITY;
CREATE POLICY usb_registry_isolation ON app.usb_registry
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

CREATE TABLE IF NOT EXISTS app.peripheral_rules (
    org_id UUID NOT NULL REFERENCES app.organizations(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT true,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id)
);

ALTER TABLE app.peripheral_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.peripheral_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY peripheral_rule_isolation ON app.peripheral_rules
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

CREATE INDEX IF NOT EXISTS idx_usb_registry_org_detected
    ON app.usb_registry (org_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_usb_registry_org_status
    ON app.usb_registry (org_id, status);
CREATE INDEX IF NOT EXISTS idx_peripheral_rules_org
    ON app.peripheral_rules (org_id);

-- New tables need explicit grants: the broad GRANT in 0002 only covered the
-- tables that existed at that point.
GRANT SELECT, INSERT, UPDATE, DELETE ON app.usb_registry TO endpoint_control_plane;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.peripheral_rules TO endpoint_control_plane;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

REVOKE SELECT, INSERT, UPDATE, DELETE ON app.usb_registry FROM endpoint_control_plane;
REVOKE SELECT, INSERT, UPDATE, DELETE ON app.peripheral_rules FROM endpoint_control_plane;

DROP TABLE IF EXISTS app.usb_registry;
DROP TABLE IF EXISTS app.peripheral_rules;

-- +goose StatementEnd
