-- Development seed for the container stack.
--
-- docker-compose starts this after migrations so the admin API and the portal
-- have one organisation to show. The id must match -dev-org-id in
-- docker-compose.yml. Runs as the PostgreSQL superuser, which bypasses RLS,
-- so it works even though app.organizations is FORCE ROW LEVEL SECURITY.
--
-- This file is for local development ONLY. Never run it against production.

INSERT INTO app.organizations (id, name, display_name)
VALUES (
    '00000000-0000-0000-0000-000000000001',
    'demo',
    'Demo Organisation'
)
ON CONFLICT (id) DO NOTHING;
