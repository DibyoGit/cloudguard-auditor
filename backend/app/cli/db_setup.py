"""Creates (or updates) the least-privilege database role the API and workers connect as.

    python -m app.cli.db_setup

Used on managed PostgreSQL where no init script runs (e.g. Render). Connects with the owner
connection (DATABASE_URL) and creates APP_DB_USER with APP_DB_PASSWORD: LOGIN, no superuser,
no CREATEDB/CREATEROLE, no BYPASSRLS, so the row-level security policies (migration 0005) apply.
Idempotent; run it before `alembic upgrade head` on every deploy. Equivalent to
infrastructure/docker/postgres-init/01-app-role.sh for Docker Compose.
"""

from __future__ import annotations

import re
import sys

from sqlalchemy import create_engine, text

from app.core.config import get_settings

ROLE_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def statements(role: str, owner: str, database: str) -> list[str]:
    """SQL run after the role exists. `role` is validated by ROLE_RE; owner and database are quoted identifiers."""
    return [
        f"GRANT CONNECT ON DATABASE {_ident(database)} TO {role}",
        f"GRANT USAGE ON SCHEMA public TO {role}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}",
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {_ident(owner)} IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role}",
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {_ident(owner)} IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {role}",
        # the audit trail is append-only for the application (same as migration 0005)
        f"DO $$ BEGIN IF to_regclass('public.audit_events') IS NOT NULL THEN "
        f"REVOKE DELETE, TRUNCATE ON audit_events FROM {role}; END IF; END $$",
    ]


def main() -> int:
    settings = get_settings()
    role, password = settings.app_db_user, settings.app_db_password
    if not role or not password:
        print("APP_DB_USER / APP_DB_PASSWORD not set: the application connects with DATABASE_URL (nothing to do).")
        return 0
    if not settings.database_owner_url.startswith("postgresql"):
        print("APP_DB_USER is only used with PostgreSQL (nothing to do).")
        return 0
    if not ROLE_RE.match(role):
        print(f"APP_DB_USER {role!r} is not a valid role name", file=sys.stderr)
        return 2
    if len(password) < 16:
        print("APP_DB_PASSWORD must be at least 16 characters", file=sys.stderr)
        return 2

    engine = create_engine(settings.database_owner_url)
    with engine.begin() as conn:
        owner, database = conn.execute(text("SELECT current_user, current_database()")).one()
        exists = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).first() is not None
        verb = "ALTER" if exists else "CREATE"
        # format() quotes the password as a literal on the server side
        sql = conn.execute(text(
            f"SELECT format('{verb} ROLE %I WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', "
            "CAST(:r AS text), CAST(:p AS text))"), {"r": role, "p": password}).scalar_one()
        try:
            conn.execute(text(sql))
        except Exception as exc:  # noqa: BLE001 - e.g. the owner lacks CREATEROLE on this provider
            print(f"Could not {verb.lower()} role {role}: {type(exc).__name__}. Grant CREATEROLE to {owner}, or unset "
                  "APP_DB_USER/APP_DB_PASSWORD to connect as the owner (FORCE ROW LEVEL SECURITY still applies).", file=sys.stderr)
            return 1
        for stmt in statements(role, owner, database):
            conn.execute(text(stmt))
        rolbypass = conn.execute(text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar_one()
    engine.dispose()
    if rolbypass:
        print(f"Role {role} bypasses row-level security; refusing to continue.", file=sys.stderr)
        return 1
    print(f"Database role {role}: {'updated' if exists else 'created'} (no superuser, no BYPASSRLS).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
