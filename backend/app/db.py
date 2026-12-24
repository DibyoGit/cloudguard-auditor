"""Database engine and sessions.

Tenant isolation has two layers:
1. Application: every repository query filters by organization_id from the caller's membership.
2. PostgreSQL row-level security (migration 0005): each transaction sets the GUC
   `app.current_org` (or `app.bypass_rls` for trusted background jobs and platform
   administration). Policies hide other tenants' rows even if a query forgets a filter.
   With neither set, tenant tables appear empty (fail closed).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


def _make_engine(url: str):
    if url.startswith("sqlite"):
        engine = create_engine(url, connect_args={"check_same_thread": False})

        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn, _):  # enforce foreign keys on SQLite (dev/test)
            dbapi_conn.execute("PRAGMA foreign_keys=ON")

        return engine
    return create_engine(url, pool_pre_ping=True)


engine = _make_engine(get_settings().database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _rls_active(session: Session) -> bool:
    bind = session.get_bind()
    return get_settings().rls_enabled and bind.dialect.name == "postgresql"


def _apply_rls(session: Session, connection) -> None:
    if session.info.get("rls_bypass"):
        connection.execute(text("SELECT set_config('app.bypass_rls', 'on', true)"))
    org = session.info.get("org_id")
    if org:
        connection.execute(text("SELECT set_config('app.current_org', :org, true)"), {"org": str(org)})


@event.listens_for(Session, "after_begin")
def _after_begin(session: Session, transaction, connection) -> None:
    if _rls_active(session):
        _apply_rls(session, connection)


def set_tenant(db: Session, organization_id: uuid.UUID) -> None:
    """Scope this session (current and future transactions) to one tenant."""
    db.info["org_id"] = organization_id
    if _rls_active(db) and db.in_transaction():
        db.execute(text("SELECT set_config('app.current_org', :org, true)"), {"org": str(organization_id)})


def bypass_rls(db: Session) -> Session:
    """For trusted code only: workers, scheduler, platform administration, migrations/seeding."""
    db.info["rls_bypass"] = True
    if _rls_active(db) and db.in_transaction():
        db.execute(text("SELECT set_config('app.bypass_rls', 'on', true)"))
    return db


def system_session() -> Session:
    return bypass_rls(SessionLocal())


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
