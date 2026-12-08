-- +goose Up
-- +goose StatementBegin

-- ---------------------------------------------------------------------------
-- CHUNK-0.4: Control Plane Core Services
--
-- Adds the enrollment-token store, per-org wrapped DEKs, a monotonic policy
-- epoch sequence, append-only audit enforcement, and hardened RLS policies.
-- Kept as a separate migration so databases that already applied 0001 do not
-- need to be rebuilt.
-- ---------------------------------------------------------------------------

-- 1. Per-org envelope-encryption columns ------------------------------------
ALTER TABLE app.organizations ADD COLUMN IF NOT EXISTS dek_wrapped BYTEA;
ALTER TABLE app.organizations ADD COLUMN IF NOT EXISTS dek_key_id TEXT;

-- 2. Single-use enrollment tokens ------------------------------------------
CREATE TABLE IF NOT EXISTS app.enrollment_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES app.organizations(id),
    jti TEXT NOT NULL,
    device_id_hint TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    UNIQUE (org_id, jti)
);

ALTER TABLE app.enrollment_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.enrollment_tokens FORCE ROW LEVEL SECURITY;

CREATE INDEX IF NOT EXISTS idx_enrollment_tokens_org_id
    ON app.enrollment_tokens(org_id);
CREATE INDEX IF NOT EXISTS idx_enrollment_tokens_jti
    ON app.enrollment_tokens(jti);

-- 3. Monotonic policy epochs ------------------------------------------------
CREATE SEQUENCE IF NOT EXISTS app.policy_version_epoch_seq START 1;

-- 4. Audit idempotency key --------------------------------------------------
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_events_org_event
    ON app.audit_events(org_id, event_id);

-- 5. Harden the RLS helper functions ---------------------------------------
--    Null-safe: an unset/empty GUC must yield NULL (no rows), never fail a cast.
--    Fixed search_path: prevents SECURITY DEFINER search_path hijacking.
CREATE OR REPLACE FUNCTION app.current_org_id() RETURNS TEXT
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app
AS $$
    SELECT nullif(current_setting('app.current_org_id', true), '')
$$;

CREATE OR REPLACE FUNCTION app.set_current_org_id(org_id TEXT) RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app
AS $$
BEGIN
    PERFORM set_config('app.current_org_id', org_id, true);
END;
$$;

-- 6. Recreate every isolation policy with an explicit WITH CHECK -----------
--    USING alone protects reads; WITH CHECK also blocks cross-org writes.
DROP POLICY IF EXISTS org_isolation ON app.organizations;
CREATE POLICY org_isolation ON app.organizations
    USING (id = app.current_org_id()::UUID)
    WITH CHECK (id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS device_isolation ON app.devices;
CREATE POLICY device_isolation ON app.devices
    USING (org_id = app.current_org_id()::UUID)
    WITH CHECK (org_id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS policy_isolation ON app.policies;
CREATE POLICY policy_isolation ON app.policies
    USING (org_id = app.current_org_id()::UUID)
    WITH CHECK (org_id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS audit_isolation ON app.audit_events;
CREATE POLICY audit_isolation ON app.audit_events
    USING (org_id = app.current_org_id()::UUID)
    WITH CHECK (org_id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS cert_isolation ON app.certificates;
CREATE POLICY cert_isolation ON app.certificates
    USING (org_id = app.current_org_id()::UUID)
    WITH CHECK (org_id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS assignment_isolation ON app.policy_assignments;
CREATE POLICY assignment_isolation ON app.policy_assignments
    USING (org_id = app.current_org_id()::UUID)
    WITH CHECK (org_id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS enrollment_token_isolation ON app.enrollment_tokens;
CREATE POLICY enrollment_token_isolation ON app.enrollment_tokens
    USING (org_id = app.current_org_id()::UUID)
    WITH CHECK (org_id = app.current_org_id()::UUID);

-- 7. Append-only audit log --------------------------------------------------
CREATE OR REPLACE FUNCTION app.audit_events_append_only() RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'app.audit_events is append-only: % is forbidden', TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS audit_events_no_update_delete ON app.audit_events;
CREATE TRIGGER audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON app.audit_events
    FOR EACH ROW EXECUTE FUNCTION app.audit_events_append_only();

DROP TRIGGER IF EXISTS audit_events_no_truncate ON app.audit_events;
CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON app.audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION app.audit_events_append_only();

REVOKE UPDATE, DELETE, TRUNCATE ON app.audit_events FROM PUBLIC;

-- 8. Application role and least-privilege grants ----------------------------
--    The service refuses to start with a superuser/BYPASSRLS role. Create a
--    NOLOGIN group role that a deployment can grant to its login role.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'endpoint_control_plane') THEN
        CREATE ROLE endpoint_control_plane NOLOGIN;
    END IF;
END;
$$;

GRANT USAGE ON SCHEMA app TO endpoint_control_plane;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA app TO endpoint_control_plane;
GRANT USAGE, SELECT ON SEQUENCE app.policy_version_epoch_seq TO endpoint_control_plane;

-- Audit rows are insert-only for the application role, even if RLS is buggy.
REVOKE UPDATE, DELETE, TRUNCATE ON app.audit_events FROM endpoint_control_plane;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP TRIGGER IF EXISTS audit_events_no_truncate ON app.audit_events;
DROP TRIGGER IF EXISTS audit_events_no_update_delete ON app.audit_events;
DROP FUNCTION IF EXISTS app.audit_events_append_only();

DROP POLICY IF EXISTS enrollment_token_isolation ON app.enrollment_tokens;

DROP INDEX IF EXISTS uq_audit_events_org_event;
DROP SEQUENCE IF EXISTS app.policy_version_epoch_seq;

DROP TABLE IF EXISTS app.enrollment_tokens;

ALTER TABLE app.organizations DROP COLUMN IF EXISTS dek_key_id;
ALTER TABLE app.organizations DROP COLUMN IF EXISTS dek_wrapped;

-- Restore the original (0001) policy definitions.
DROP POLICY IF EXISTS org_isolation ON app.organizations;
CREATE POLICY org_isolation ON app.organizations
    USING (id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS device_isolation ON app.devices;
CREATE POLICY device_isolation ON app.devices
    USING (org_id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS policy_isolation ON app.policies;
CREATE POLICY policy_isolation ON app.policies
    USING (org_id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS audit_isolation ON app.audit_events;
CREATE POLICY audit_isolation ON app.audit_events
    USING (org_id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS cert_isolation ON app.certificates;
CREATE POLICY cert_isolation ON app.certificates
    USING (org_id = app.current_org_id()::UUID);

DROP POLICY IF EXISTS assignment_isolation ON app.policy_assignments;
CREATE POLICY assignment_isolation ON app.policy_assignments
    USING (org_id = app.current_org_id()::UUID);

REVOKE ALL ON ALL TABLES IN SCHEMA app FROM endpoint_control_plane;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA app FROM endpoint_control_plane;
DROP OWNED BY endpoint_control_plane;
DROP ROLE IF EXISTS endpoint_control_plane;

-- +goose StatementEnd
