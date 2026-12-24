"""Database access. Every query for customer data is scoped by organization_id.

The organization id always comes from the authenticated user's membership (see
app.api.deps), never from request parameters supplied by the client.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import ApiKey, Finding, Membership, Organization, Project, Report, Scan, User
from app.models.enums import ScanStatus


# --- users / organizations -------------------------------------------------
def get_user_by_email(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(func.lower(User.email) == email.lower()))


def get_membership(db: Session, user_id: uuid.UUID, organization_id: uuid.UUID | None = None) -> Membership | None:
    stmt = select(Membership).where(Membership.user_id == user_id)
    if organization_id:
        stmt = stmt.where(Membership.organization_id == organization_id)
    return db.scalar(stmt.order_by(Membership.created_at))


def list_memberships(db: Session, user_id: uuid.UUID) -> list[Membership]:
    return list(db.scalars(select(Membership).where(Membership.user_id == user_id).order_by(Membership.created_at)))


def get_organization(db: Session, organization_id: uuid.UUID) -> Organization | None:
    return db.get(Organization, organization_id)


# --- projects ----------------------------------------------------------------
def list_projects(db: Session, org_id: uuid.UUID) -> list[Project]:
    return list(db.scalars(select(Project).where(Project.organization_id == org_id).order_by(Project.name)))


def get_project(db: Session, org_id: uuid.UUID, project_id: uuid.UUID) -> Project | None:
    return db.scalar(select(Project).where(Project.id == project_id, Project.organization_id == org_id))


def get_project_by_name(db: Session, org_id: uuid.UUID, name: str) -> Project | None:
    return db.scalar(select(Project).where(Project.organization_id == org_id, func.lower(Project.name) == name.lower()))


# --- scans -------------------------------------------------------------------
def list_scans(
    db: Session, org_id: uuid.UUID, project_id: uuid.UUID | None = None, limit: int = 50, offset: int = 0,
    module: str | None = None, account_id: uuid.UUID | None = None,
) -> list[Scan]:
    stmt = select(Scan).where(Scan.organization_id == org_id)
    if module:
        stmt = stmt.where(Scan.module == module)
    if account_id:
        stmt = stmt.where(Scan.account_id == account_id)
    if project_id:
        stmt = stmt.where(Scan.project_id == project_id)
    return list(db.scalars(stmt.order_by(Scan.created_at.desc()).limit(limit).offset(offset)))


def get_scan(db: Session, org_id: uuid.UUID, scan_id: uuid.UUID) -> Scan | None:
    return db.scalar(select(Scan).where(Scan.id == scan_id, Scan.organization_id == org_id))


def previous_completed_scan(db: Session, scan: Scan) -> Scan | None:
    return db.scalar(
        select(Scan)
        .where(
            Scan.organization_id == scan.organization_id,
            (Scan.account_id == scan.account_id) & (Scan.scan_type == scan.scan_type)
            if scan.account_id
            else (Scan.project_id == scan.project_id) & Scan.account_id.is_(None),
            Scan.module == scan.module,
            Scan.status == ScanStatus.COMPLETED,
            Scan.created_at < scan.created_at,
            Scan.id != scan.id,
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    )


def scans_this_month(db: Session, org_id: uuid.UUID) -> int:
    now = datetime.now(UTC)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return db.scalar(
        select(func.count()).select_from(Scan).where(
            Scan.organization_id == org_id, Scan.created_at >= start, Scan.status != ScanStatus.FAILED
        )
    ) or 0


# --- findings ----------------------------------------------------------------
def list_findings(db: Session, scan_id: uuid.UUID) -> list[Finding]:
    # scan ownership is verified by the caller via get_scan()
    return list(db.scalars(select(Finding).where(Finding.scan_id == scan_id)))


def get_finding(db: Session, org_id: uuid.UUID, finding_id: uuid.UUID) -> Finding | None:
    return db.scalar(
        select(Finding).join(Scan, Scan.id == Finding.scan_id).where(Finding.id == finding_id, Scan.organization_id == org_id)
    )


def get_report(db: Session, scan_id: uuid.UUID) -> Report | None:
    return db.scalar(select(Report).where(Report.scan_id == scan_id))


# --- API keys ------------------------------------------------------------------
def list_api_keys(db: Session, org_id: uuid.UUID) -> list[ApiKey]:
    return list(db.scalars(select(ApiKey).where(ApiKey.organization_id == org_id).order_by(ApiKey.created_at.desc())))


def get_api_key(db: Session, org_id: uuid.UUID, key_id: uuid.UUID) -> ApiKey | None:
    return db.scalar(select(ApiKey).where(ApiKey.id == key_id, ApiKey.organization_id == org_id))


def get_api_key_by_hash(db: Session, key_hash: str) -> ApiKey | None:
    return db.scalar(select(ApiKey).where(ApiKey.key_hash == key_hash))
