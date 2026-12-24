"""PostgreSQL row-level security (second tenant-isolation layer).

Runs only when TEST_POSTGRES_URL points at a scratch PostgreSQL database (CI provides one);
it migrates that database, then queries as a non-superuser role exactly like the application does."""

import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

PG_URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not PG_URL, reason="TEST_POSTGRES_URL not set")
ROLE = "cloudguard_rls_probe"


@pytest.fixture(scope="module")
def engine():
    backend = Path(__file__).resolve().parents[1]
    env = {**os.environ, "DATABASE_URL": PG_URL}
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=backend, env=env, check=True)
    eng = create_engine(PG_URL)
    with eng.begin() as c:
        c.execute(text(f"DROP ROLE IF EXISTS {ROLE}"))  # noqa: S608 - constant
        c.execute(text(f"CREATE ROLE {ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS"))
        c.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {ROLE}"))
    yield eng
    with eng.begin() as c:
        c.execute(text(f"DROP OWNED BY {ROLE}"))
        c.execute(text(f"DROP ROLE IF EXISTS {ROLE}"))
    eng.dispose()


def _orgs(engine):
    a, b = uuid.uuid4(), uuid.uuid4()
    with engine.begin() as c:
        for org in (a, b):
            c.execute(text("INSERT INTO organizations (id, name, plan, status, require_mfa, is_demo, created_at) "
                           "VALUES (:id, :n, 'FREE', 'ACTIVE', false, false, now())"), {"id": org, "n": f"org-{org.hex[:8]}"})
            c.execute(text("INSERT INTO customer_accounts (id, organization_id, provider, integration_mode, name, regions, modules, status, created_at) "
                           "VALUES (:id, :org, 'AWS', 'COLLECTOR', 'prod', '[]', '[]', 'PENDING', now())"), {"id": uuid.uuid4(), "org": org})
    return a, b


def _as_app(conn, org=None, bypass=False):
    conn.execute(text(f"SET LOCAL ROLE {ROLE}"))
    if org:
        conn.execute(text("SELECT set_config('app.current_org', :o, true)"), {"o": str(org)})
    if bypass:
        conn.execute(text("SELECT set_config('app.bypass_rls', 'on', true)"))


def test_rls_scopes_rows_to_current_tenant(engine):
    a, b = _orgs(engine)
    with engine.connect() as c, c.begin():
        _as_app(c, org=a)
        orgs = {r[0] for r in c.execute(text("SELECT organization_id FROM customer_accounts"))}
        assert orgs == {a}
    with engine.connect() as c, c.begin():
        _as_app(c)  # no tenant set: fail closed
        assert c.execute(text("SELECT count(*) FROM customer_accounts")).scalar() == 0
    with engine.connect() as c, c.begin():
        _as_app(c, bypass=True)
        assert {a, b} <= {r[0] for r in c.execute(text("SELECT organization_id FROM customer_accounts"))}


def test_rls_blocks_cross_tenant_writes(engine):
    a, b = _orgs(engine)
    with engine.connect() as c, c.begin():
        _as_app(c, org=a)
        updated = c.execute(text("UPDATE customer_accounts SET name = 'pwned' WHERE organization_id = :b"), {"b": b}).rowcount
        assert updated == 0
    with engine.connect() as c:
        tx = c.begin()
        _as_app(c, org=a)
        with pytest.raises(Exception, match="row-level security"):
            c.execute(text("INSERT INTO customer_accounts (id, organization_id, provider, integration_mode, name, regions, modules, status, created_at) "
                           "VALUES (:id, :org, 'AWS', 'COLLECTOR', 'x', '[]', '[]', 'PENDING', now())"), {"id": uuid.uuid4(), "org": b})
        tx.rollback()
