-- +goose Up
-- +goose StatementBegin

-- ---------------------------------------------------------------------------
-- CHUNK-1.1: RLS hardening for the regression/fuzz harness
--
-- 0002 already enables FORCE ROW LEVEL SECURITY and WITH CHECK on every
-- tenant table. This migration removes the remaining ways a pooled
-- connection or a malformed session setting could weaken that boundary:
--
--   1. Least-privilege schema access (no PUBLIC CREATE/USAGE).
--   2. Pin the application role's search_path and row_security.
--   3. New sessions start with no tenant context.
--   4. Malformed/absent context resolves to NULL instead of raising a cast
--      error, so every policy fails closed by matching zero rows.
--   5. A catalog function the harness uses to prove no table is missing RLS.
-- ---------------------------------------------------------------------------

-- 1. Least-privilege schema access ------------------------------------------
REVOKE ALL ON SCHEMA app FROM PUBLIC;
GRANT USAGE ON SCHEMA app TO endpoint_control_plane;

-- 2. Pin session settings for the application role --------------------------
--    search_path: pg_catalog first prevents function/operator shadowing.
--    row_security: on prevents a role-level override from disabling RLS.
ALTER ROLE endpoint_control_plane SET search_path = pg_catalog, app;
ALTER ROLE endpoint_control_plane SET row_security = on;

-- 3. New sessions must start with no tenant context -------------------------
--    set_config(..., is_local => true) already scopes the GUC to the
--    transaction. A database-level default is a second line of defence: a
--    leaked session-level SET cannot survive a reconnect to the pool.
DO $$
BEGIN
    EXECUTE format(
        'ALTER DATABASE %I SET app.current_org_id = %L',
        current_database(), ''
    );
END;
$$;

-- 3b. Apply the session hardening to every login on this database ----------
--     ALTER ROLE only affects sessions that authenticate as that role, not
--     login roles that merely inherit it. The documented deployment pattern
--     grants endpoint_control_plane to a separate login role, so the same
--     settings must also be applied at database scope. public stays ahead of
--     app so goose bookkeeping resolves in public; pg_catalog is implicitly
--     searched first by PostgreSQL, so builtins cannot be shadowed.
DO $$
BEGIN
    EXECUTE format(
        'ALTER DATABASE %I SET search_path = public, app',
        current_database()
    );
    EXECUTE format(
        'ALTER DATABASE %I SET row_security = on',
        current_database()
    );
END;
$$;

-- 3c. public is not a trusted schema for object creation --------------------
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- 4. Fail-closed UUID resolution --------------------------------------------
--    The 0002 policies cast app.current_org_id() directly to UUID, which
--    raises invalid_text_representation for a malformed value. Resolve the
--    cast through a validated helper instead: absent or malformed context
--    yields NULL and therefore matches no rows.
CREATE OR REPLACE FUNCTION app.current_org_uuid() RETURNS UUID
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app
AS $$
    SELECT CASE
        WHEN v ~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
        THEN v::uuid
        ELSE NULL
    END
    FROM (SELECT app.current_org_id() AS v) AS s
$$;

-- 5. Recreate every isolation policy with the fail-closed helper ------------
DROP POLICY IF EXISTS org_isolation ON app.organizations;
CREATE POLICY org_isolation ON app.organizations
    USING (id = app.current_org_uuid())
    WITH CHECK (id = app.current_org_uuid());

DROP POLICY IF EXISTS device_isolation ON app.devices;
CREATE POLICY device_isolation ON app.devices
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

DROP POLICY IF EXISTS policy_isolation ON app.policies;
CREATE POLICY policy_isolation ON app.policies
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

DROP POLICY IF EXISTS audit_isolation ON app.audit_events;
CREATE POLICY audit_isolation ON app.audit_events
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

DROP POLICY IF EXISTS cert_isolation ON app.certificates;
CREATE POLICY cert_isolation ON app.certificates
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

DROP POLICY IF EXISTS assignment_isolation ON app.policy_assignments;
CREATE POLICY assignment_isolation ON app.policy_assignments
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

DROP POLICY IF EXISTS enrollment_token_isolation ON app.enrollment_tokens;
CREATE POLICY enrollment_token_isolation ON app.enrollment_tokens
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

-- 6. Catalog helper used by the fuzz harness --------------------------------
--    Returns one row per table in the app schema that is not fully protected
--    by RLS. The harness treats a non-empty result as a hard failure so a
--    future migration cannot silently add an unprotected tenant table.
CREATE OR REPLACE FUNCTION app.rls_enforcement_gaps()
RETURNS TABLE (table_name TEXT, reason TEXT)
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app
AS $$
    SELECT c.relname::text,
           CASE
               WHEN NOT c.relrowsecurity THEN 'row level security disabled'
               WHEN NOT c.relforcerowsecurity THEN 'row level security not forced'
               ELSE 'no row level security policy'
           END
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'app'
      AND c.relkind = 'r'
      AND (
          NOT c.relrowsecurity
          OR NOT c.relforcerowsecurity
          OR NOT EXISTS (
              SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid
          )
      )
    ORDER BY c.relname
$$;

GRANT EXECUTE ON FUNCTION app.current_org_uuid() TO endpoint_control_plane;
GRANT EXECUTE ON FUNCTION app.rls_enforcement_gaps() TO endpoint_control_plane;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

-- Restore the 0002 policy definitions before dropping the helper they depend
-- on. PostgreSQL tracks policy -> function dependencies, so dropping
-- current_org_uuid() first would fail without CASCADE.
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

DROP FUNCTION IF EXISTS app.rls_enforcement_gaps();
DROP FUNCTION IF EXISTS app.current_org_uuid();

DO $$
BEGIN
    EXECUTE format(
        'ALTER DATABASE %I RESET app.current_org_id',
        current_database()
    );
    EXECUTE format(
        'ALTER DATABASE %I RESET search_path',
        current_database()
    );
    EXECUTE format(
        'ALTER DATABASE %I RESET row_security',
        current_database()
    );
END;
$$;

GRANT CREATE ON SCHEMA public TO PUBLIC;

ALTER ROLE endpoint_control_plane RESET search_path;
ALTER ROLE endpoint_control_plane RESET row_security;

-- +goose StatementEnd
