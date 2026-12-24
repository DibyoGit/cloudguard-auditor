"""PostgreSQL row-level security for tenant data (second isolation layer)

Every transaction of the API sets `app.current_org` to the caller's organization; trusted
background jobs and platform administration set `app.bypass_rls = on` (see app/db.py).
FORCE ROW LEVEL SECURITY makes the policies apply to the table owner too. Superusers always
bypass RLS, so the application must connect as a non-superuser role (docker-compose creates
`cloudguard_app`, see infrastructure/docker/postgres-init/).

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-24 12:00:00
"""
from alembic import op

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None

BYPASS = "current_setting('app.bypass_rls', true) = 'on'"
TENANT = "organization_id = NULLIF(current_setting('app.current_org', true), '')::uuid"
DIRECT = [
    "projects", "scans", "findings", "customer_accounts", "cloud_resources", "repositories", "remediations", "evidence",
    "control_states", "cost_records", "budgets", "schedules", "executive_reports",
]
# child tables without organization_id: visible when the parent scan is visible (RLS applies inside the sub-query)
VIA_SCAN = ["artifacts", "scanner_runs", "reports"]
# append-mostly tables: anyone may insert (e.g. failed-login events without a tenant), reads are tenant-scoped
APPEND = ["audit_events", "notifications"]


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for t in DIRECT:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING ({BYPASS} OR {TENANT}) WITH CHECK ({BYPASS} OR {TENANT})")
    for t in VIA_SCAN:
        cond = f"{BYPASS} OR EXISTS (SELECT 1 FROM scans s WHERE s.id = {t}.scan_id)"
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING ({cond}) WITH CHECK ({cond})")
    for t in APPEND:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_read ON {t} FOR SELECT USING ({BYPASS} OR {TENANT})")
        op.execute(f"CREATE POLICY tenant_insert ON {t} FOR INSERT WITH CHECK (true)")
        op.execute(f"CREATE POLICY tenant_update ON {t} FOR UPDATE USING ({BYPASS}{' OR ' + TENANT if t == 'notifications' else ''})")
        op.execute(f"CREATE POLICY tenant_delete ON {t} FOR DELETE USING ({BYPASS}{' OR ' + TENANT if t == 'notifications' else ''})")
    # the application role may never delete audit events
    op.execute("DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cloudguard_app') THEN "
               "REVOKE DELETE, TRUNCATE ON audit_events FROM cloudguard_app; END IF; END $$")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for t in DIRECT + VIA_SCAN:
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
    for t in APPEND:
        for p in ("tenant_read", "tenant_insert", "tenant_update", "tenant_delete"):
            op.execute(f"DROP POLICY IF EXISTS {p} ON {t}")
        op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
