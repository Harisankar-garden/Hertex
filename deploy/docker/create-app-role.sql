-- Creates the non-superuser login role the control plane and admin API use.
-- Runs as the PostgreSQL superuser after the migrations have created
-- endpoint_control_plane, so the application role inherits the RLS grants and
-- never needs superuser/BYPASSRLS.
--
-- app_password is supplied by docker-compose.prod.yml
-- (--set=app_password=...). The password is never written to this file.

SELECT format(
    'CREATE ROLE hertex_app LOGIN PASSWORD %L IN ROLE endpoint_control_plane',
    :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hertex_app')
\gexec

ALTER ROLE hertex_app PASSWORD :'app_password';
ALTER ROLE hertex_app SET search_path = pg_catalog, app;
ALTER ROLE hertex_app SET row_security = on;
