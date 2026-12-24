"""Current posture = the latest completed assessment of each scope (project or account) per module."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding, Scan
from app.models.enums import FindingStatus, ScanStatus

EXCLUDED = {FindingStatus.ACCEPTED_RISK, FindingStatus.FALSE_POSITIVE, FindingStatus.RESOLVED}


def scope_key(scan: Scan) -> str:
    if scan.account_id:
        return f"account:{scan.account_id}:{scan.scan_type}"
    return f"project:{scan.project_id}"


def latest_scans(db: Session, org_id: uuid.UUID, module: str | None = None, limit: int = 2000) -> list[Scan]:
    stmt = select(Scan).where(Scan.organization_id == org_id, Scan.status == ScanStatus.COMPLETED)
    if module:
        stmt = stmt.where(Scan.module == module)
    latest: dict[tuple, Scan] = {}
    for s in db.scalars(stmt.order_by(Scan.created_at.desc()).limit(limit)):
        latest.setdefault((s.module, scope_key(s)), s)
    return list(latest.values())


def open_findings(db: Session, scans: list[Scan]) -> list[Finding]:
    if not scans:
        return []
    ids = [s.id for s in scans]
    rows: list[Finding] = []
    for i in range(0, len(ids), 500):
        rows.extend(db.scalars(select(Finding).where(Finding.scan_id.in_(ids[i : i + 500]))))
    return [f for f in rows if f.status not in EXCLUDED]
