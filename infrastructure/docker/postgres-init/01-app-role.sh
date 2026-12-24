#!/bin/sh
# Runs once, when the Postgres data volume is first created.
# Creates the least-privilege role the API and workers connect as. It is not a superuser
# and does not have BYPASSRLS, so the row-level security policies (migration 0005) apply.
# Migrations run as the owner role ($POSTGRES_USER).
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_password="$APP_DB_PASSWORD" <<'SQL'
CREATE ROLE cloudguard_app LOGIN PASSWORD :'app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT CONNECT ON DATABASE cloudguard TO cloudguard_app;
GRANT USAGE ON SCHEMA public TO cloudguard_app;
ALTER DEFAULT PRIVILEGES FOR ROLE cloudguard IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO cloudguard_app;
ALTER DEFAULT PRIVILEGES FOR ROLE cloudguard IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO cloudguard_app;
SQL
