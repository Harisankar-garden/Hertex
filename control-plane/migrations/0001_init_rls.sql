-- +goose Up
-- +goose StatementBegin

-- Create the app schema for application-specific objects
CREATE SCHEMA IF NOT EXISTS app;

-- Create the app.current_org_id setting for RLS
CREATE OR REPLACE FUNCTION app.set_current_org_id(org_id TEXT) RETURNS VOID AS $$
BEGIN
    PERFORM set_config('app.current_org_id', org_id, true);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION app.current_org_id() RETURNS TEXT AS $$
BEGIN
    RETURN current_setting('app.current_org_id', true);
EXCEPTION WHEN OTHERS THEN
    RETURN NULL;
END;
$$ LANGUAGE plpgsql STABLE;

-- Organizations table
CREATE TABLE IF NOT EXISTS app.organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    display_name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ,
    settings JSONB NOT NULL DEFAULT '{}',
    dek_id TEXT -- Reference to KMS key for per-org DEK
);

-- Enable RLS on organizations
ALTER TABLE app.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.organizations FORCE ROW LEVEL SECURITY;

-- Devices table
CREATE TABLE IF NOT EXISTS app.devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES app.organizations(id),
    device_id TEXT NOT NULL, -- Hardware-bound identifier
    serial_number TEXT, -- Certificate serial number
    common_name TEXT,
    status TEXT NOT NULL DEFAULT 'pending', -- pending, enrolled, revoked, decommissioned
    enrolled_at TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ,
    cert_not_after TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, device_id)
);

-- Enable RLS on devices
ALTER TABLE app.devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.devices FORCE ROW LEVEL SECURITY;

-- Policies table
CREATE TABLE IF NOT EXISTS app.policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES app.organizations(id),
    policy_id TEXT NOT NULL, -- Human-readable policy identifier
    version_epoch BIGINT NOT NULL,
    payload BYTEA NOT NULL, -- Encrypted policy payload
    ed25519_signature BYTEA NOT NULL, -- Policy signature
    signing_key_id TEXT NOT NULL, -- KMS key ID used for signing
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by TEXT,
    UNIQUE (org_id, policy_id, version_epoch)
);

-- Enable RLS on policies
ALTER TABLE app.policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.policies FORCE ROW LEVEL SECURITY;

-- Audit events table
CREATE TABLE IF NOT EXISTS app.audit_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES app.organizations(id),
    device_id UUID REFERENCES app.devices(id),
    event_id TEXT NOT NULL, -- ULID
    event_type TEXT NOT NULL,
    payload_hash BYTEA NOT NULL, -- SHA-256 of event payload
    payload_encrypted BYTEA, -- Encrypted full payload (optional)
    timestamp_unix BIGINT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata JSONB NOT NULL DEFAULT '{}'
);

-- Enable RLS on audit_events
ALTER TABLE app.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.audit_events FORCE ROW LEVEL SECURITY;

-- Certificate metadata table
CREATE TABLE IF NOT EXISTS app.certificates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES app.organizations(id),
    device_id UUID REFERENCES app.devices(id),
    serial_number TEXT NOT NULL,
    profile TEXT NOT NULL, -- root-ca, org-intermediate-ca, device-mtls, policy-signing
    subject TEXT,
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    issuer_serial TEXT,
    status TEXT NOT NULL DEFAULT 'valid', -- valid, revoked, expired
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, serial_number)
);

-- Enable RLS on certificates
ALTER TABLE app.certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.certificates FORCE ROW LEVEL SECURITY;

-- Policy assignments (which policies apply to which devices)
CREATE TABLE IF NOT EXISTS app.policy_assignments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES app.organizations(id),
    policy_id UUID NOT NULL REFERENCES app.policies(id),
    device_id UUID REFERENCES app.devices(id), -- NULL = all devices in org
    device_group TEXT, -- Optional group label
    priority INT NOT NULL DEFAULT 100,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Enable RLS on policy_assignments
ALTER TABLE app.policy_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.policy_assignments FORCE ROW LEVEL SECURITY;

-- Create indexes
CREATE INDEX IF NOT EXISTS idx_devices_org_id ON app.devices(org_id);
CREATE INDEX IF NOT EXISTS idx_devices_status ON app.devices(status);
CREATE INDEX IF NOT EXISTS idx_devices_serial ON app.devices(serial_number);
CREATE INDEX IF NOT EXISTS idx_policies_org_id ON app.policies(org_id);
CREATE INDEX IF NOT EXISTS idx_policies_policy_id ON app.policies(policy_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_org_id ON app.audit_events(org_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_device_id ON app.audit_events(device_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp ON app.audit_events(timestamp_unix);
CREATE INDEX IF NOT EXISTS idx_certificates_org_id ON app.certificates(org_id);
CREATE INDEX IF NOT EXISTS idx_certificates_serial ON app.certificates(serial_number);
CREATE INDEX IF NOT EXISTS idx_policy_assignments_org_id ON app.policy_assignments(org_id);

-- RLS Policies
-- Organizations: users can only see their own org
CREATE POLICY org_isolation ON app.organizations
    USING (id = app.current_org_id()::UUID);

-- Devices: org isolation
CREATE POLICY device_isolation ON app.devices
    USING (org_id = app.current_org_id()::UUID);

-- Policies: org isolation
CREATE POLICY policy_isolation ON app.policies
    USING (org_id = app.current_org_id()::UUID);

-- Audit events: org isolation
CREATE POLICY audit_isolation ON app.audit_events
    USING (org_id = app.current_org_id()::UUID);

-- Certificates: org isolation
CREATE POLICY cert_isolation ON app.certificates
    USING (org_id = app.current_org_id()::UUID);

-- Policy assignments: org isolation
CREATE POLICY assignment_isolation ON app.policy_assignments
    USING (org_id = app.current_org_id()::UUID);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP POLICY IF EXISTS assignment_isolation ON app.policy_assignments;
DROP POLICY IF EXISTS cert_isolation ON app.certificates;
DROP POLICY IF EXISTS audit_isolation ON app.audit_events;
DROP POLICY IF EXISTS policy_isolation ON app.policies;
DROP POLICY IF EXISTS device_isolation ON app.devices;
DROP POLICY IF EXISTS org_isolation ON app.organizations;

DROP INDEX IF EXISTS idx_policy_assignments_org_id;
DROP INDEX IF EXISTS idx_certificates_serial;
DROP INDEX IF EXISTS idx_certificates_org_id;
DROP INDEX IF EXISTS idx_audit_events_timestamp;
DROP INDEX IF EXISTS idx_audit_events_device_id;
DROP INDEX IF EXISTS idx_audit_events_org_id;
DROP INDEX IF EXISTS idx_policies_policy_id;
DROP INDEX IF EXISTS idx_policies_org_id;
DROP INDEX IF EXISTS idx_devices_serial;
DROP INDEX IF EXISTS idx_devices_status;
DROP INDEX IF EXISTS idx_devices_org_id;

DROP TABLE IF EXISTS app.policy_assignments;
DROP TABLE IF EXISTS app.certificates;
DROP TABLE IF EXISTS app.audit_events;
DROP TABLE IF EXISTS app.policies;
DROP TABLE IF EXISTS app.devices;
DROP TABLE IF EXISTS app.organizations;

DROP FUNCTION IF EXISTS app.current_org_id();
DROP FUNCTION IF EXISTS app.set_current_org_id(TEXT);
DROP SCHEMA IF EXISTS app;

-- +goose StatementEnd