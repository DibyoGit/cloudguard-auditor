"""Remediation tracking: outstanding actions across all modules, with owners and due dates."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, get_auth, require_writer
from app.db import get_db
from app.models import CustomerAccount, Finding, Project, Remediation, Scan, User
from app.models.enums import OPEN_REMEDIATION, FindingStatus, RemediationStatus
from app.services import audit
from app.services.scoring import compute_score

router = APIRouter(prefix="/remediations", tags=["remediation"])
MANUAL_STATUSES = {RemediationStatus.OPEN, RemediationStatus.IN_PROGRESS, RemediationStatus.RISK_ACCEPTED, RemediationStatus.FALSE_POSITIVE}
TO_FINDING = {
    RemediationStatus.RISK_ACCEPTED: FindingStatus.ACCEPTED_RISK,
    RemediationStatus.FALSE_POSITIVE: FindingStatus.FALSE_POSITIVE,
    RemediationStatus.OPEN: FindingStatus.OPEN,
    RemediationStatus.IN_PROGRESS: FindingStatus.OPEN,
}


class RemediationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scope_key: str
    scope_name: str | None = None
    module: str
    rule_id: str
    title: str
    severity: str
    resource: str | None
    risk_score: int | None
    estimated_monthly_savings: float | None
    status: str
    owner_id: uuid.UUID | None
    owner_name: str | None
    due_date: date | None
    notes: str | None
    latest_finding_id: uuid.UUID | None
    latest_scan_id: uuid.UUID | None
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    overdue: bool = False


class RemediationUpdate(BaseModel):
    status: RemediationStatus | None = None
    owner_id: uuid.UUID | None = None
    owner_name: str | None = Field(default=None, max_length=200)
    due_date: date | None = None
    notes: str | None = Field(default=None, max_length=5000)


def _scope_names(db: Session, org_id: uuid.UUID) -> dict[str, str]:
    names = {}
    for p in db.scalars(select(Project).where(Project.organization_id == org_id)):
        names[f"project:{p.id}"] = p.name
    for a in db.scalars(select(CustomerAccount).where(CustomerAccount.organization_id == org_id)):
        names[f"account:{a.id}"] = a.name
    return names


def _out(item: Remediation, names: dict[str, str]) -> RemediationOut:
    out = RemediationOut.model_validate(item)
    base = ":".join(item.scope_key.split(":")[:2])
    out.scope_name = names.get(base)
    out.overdue = bool(item.due_date and item.due_date < date.today() and item.status in OPEN_REMEDIATION)
    return out


@router.get("", response_model=list[RemediationOut])
def list_remediations(
    status_filter: str | None = Query("open", alias="status", description="open (OPEN+IN_PROGRESS), all, or a status"),
    module: str | None = None,
    severity: str | None = None,
    owner_id: uuid.UUID | None = None,
    overdue: bool = False,
    q: str | None = Query(None, max_length=200),
    limit: int = Query(500, ge=1, le=2000),
    auth: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
):
    stmt = select(Remediation).where(Remediation.organization_id == auth.org_id)
    if status_filter == "open":
        stmt = stmt.where(Remediation.status.in_(list(OPEN_REMEDIATION)))
    elif status_filter and status_filter != "all":
        stmt = stmt.where(Remediation.status == status_filter.upper())
    if module:
        stmt = stmt.where(Remediation.module == module)
    if severity:
        stmt = stmt.where(Remediation.severity.in_([s.strip().upper() for s in severity.split(",")]))
    if owner_id:
        stmt = stmt.where(Remediation.owner_id == owner_id)
    if overdue:
        stmt = stmt.where(Remediation.due_date < date.today(), Remediation.status.in_(list(OPEN_REMEDIATION)))
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(Remediation.title).like(like), func.lower(Remediation.resource).like(like)))
    names = _scope_names(db, auth.org_id)
    rows = db.scalars(stmt.order_by(Remediation.risk_score.desc().nulls_last(), Remediation.first_seen_at).limit(limit))
    return [_out(r, names) for r in rows]


@router.get("/summary")
def summary(auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    rows = db.execute(select(Remediation.status, Remediation.severity, Remediation.module, Remediation.due_date,
                             Remediation.estimated_monthly_savings, Remediation.owner_id, Remediation.owner_name).where(Remediation.organization_id == auth.org_id)).all()
    today = date.today()
    open_rows = [r for r in rows if r.status in OPEN_REMEDIATION]
    return {
        "open": len(open_rows),
        "by_severity": {s: sum(1 for r in open_rows if r.severity == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
        "by_module": {m: sum(1 for r in open_rows if r.module == m) for m in sorted({r.module for r in rows})},
        "by_status": {s.value: sum(1 for r in rows if r.status == s) for s in RemediationStatus},
        "overdue": sum(1 for r in open_rows if r.due_date and r.due_date < today),
        "unassigned_critical_high": sum(1 for r in open_rows if r.severity in ("CRITICAL", "HIGH") and not r.owner_id and not r.owner_name),
        "open_savings": round(sum(float(r.estimated_monthly_savings or 0) for r in open_rows), 2),
    }


@router.patch("/{item_id}", response_model=RemediationOut)
def update_remediation(item_id: uuid.UUID, body: RemediationUpdate, request: Request, auth: AuthContext = Depends(require_writer),
                       db: Session = Depends(get_db)):
    item = db.scalar(select(Remediation).where(Remediation.id == item_id, Remediation.organization_id == auth.org_id))
    if item is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Remediation item not found")
    changes = body.model_dump(exclude_unset=True)
    if "status" in changes:
        if body.status not in MANUAL_STATUSES:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "RESOLVED is set automatically when a re-assessment no longer reports the issue")
        item.status = body.status
        item.resolved_at = None
        finding = db.get(Finding, item.latest_finding_id) if item.latest_finding_id else None
        if finding is not None and finding.organization_id == auth.org_id:
            finding.status = TO_FINDING[body.status]
            db.flush()
            scan = db.get(Scan, finding.scan_id)
            if scan.security_score is not None:
                scan.security_score = compute_score(repo.list_findings(db, scan.id))
    if "owner_id" in changes:
        if body.owner_id is not None and repo.get_membership(db, body.owner_id, auth.org_id) is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "The owner must be a member of this organization")
        item.owner_id = body.owner_id
        owner = db.get(User, body.owner_id) if body.owner_id else None
        item.owner_name = (owner.full_name or owner.email) if owner else item.owner_name
    if "owner_name" in changes and "owner_id" not in changes:
        item.owner_name = body.owner_name
    if "due_date" in changes:
        item.due_date = body.due_date
    if "notes" in changes:
        item.notes = body.notes
    item.updated_at = datetime.now(UTC)
    audit.record(db, "remediation.updated", org_id=auth.org_id, user=auth.user, request=request, target_type="remediation", target_id=item.id,
                 details={"fields": sorted(changes), "status": item.status})
    db.commit()
    return _out(item, _scope_names(db, auth.org_id))
