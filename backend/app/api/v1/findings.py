import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, get_auth, require_writer
from app.api.v1.scans import get_owned_scan
from app.db import get_db
from app.models import Finding, Remediation, Scan
from app.models.enums import FindingStatus, RemediationStatus
from app.schemas import FindingOut, FindingStatusUpdate
from app.services import audit
from app.services.posture import latest_scans, scope_key
from app.services.scan_service import sort_findings
from app.services.scoring import compute_score

router = APIRouter(tags=["findings"])


@router.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
def list_findings(
    scan_id: uuid.UUID,
    severity: str | None = None,
    category: str | None = None,
    status_filter: str | None = None,
    auth: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
):
    scan = get_owned_scan(db, auth, scan_id)
    findings = repo.list_findings(db, scan.id)
    if severity:
        wanted = {s.strip().upper() for s in severity.split(",")}
        findings = [f for f in findings if f.severity in wanted]
    if category:
        wanted = {c.strip().upper() for c in category.split(",")}
        findings = [f for f in findings if f.category in wanted]
    if status_filter:
        findings = [f for f in findings if f.status == status_filter.upper()]
    return sort_findings(findings)


@router.get("/findings", response_model=list[FindingOut])
def search_findings(
    module: str | None = None,
    severity: str | None = None,
    account_id: uuid.UUID | None = None,
    project_id: uuid.UUID | None = None,
    status_filter: str | None = Query(None, alias="status"),
    q: str | None = Query(None, max_length=200),
    latest_only: bool = True,
    sort: str = Query("risk", pattern="^(risk|severity|savings)$"),
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    auth: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
):
    """Findings across all assessments. latest_only=true restricts to the current posture (latest run per scope)."""
    if latest_only:
        scans = latest_scans(db, auth.org_id, module)
    else:
        stmt = select(Scan).where(Scan.organization_id == auth.org_id)
        if module:
            stmt = stmt.where(Scan.module == module)
        scans = list(db.scalars(stmt.order_by(Scan.created_at.desc()).limit(200)))
    if account_id:
        scans = [s for s in scans if s.account_id == account_id]
    if project_id:
        scans = [s for s in scans if s.project_id == project_id]
    ids = [s.id for s in scans]
    if not ids:
        return []
    stmt = select(Finding).where(Finding.scan_id.in_(ids))
    if severity:
        stmt = stmt.where(Finding.severity.in_([x.strip().upper() for x in severity.split(",")]))
    if status_filter:
        stmt = stmt.where(Finding.status == status_filter.upper())
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(Finding.title).like(like), func.lower(Finding.resource).like(like), func.lower(Finding.rule_id).like(like)))
    order = {
        "risk": (Finding.risk_score.desc(), Finding.severity),
        "severity": (Finding.severity, Finding.risk_score.desc()),
        "savings": (Finding.estimated_monthly_savings.desc(),),
    }[sort]
    rows = list(db.scalars(stmt.order_by(*order).limit(5000)))
    if sort == "severity":
        rows = sort_findings(rows)
    return rows[offset : offset + limit]


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: uuid.UUID, body: FindingStatusUpdate, request: Request, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)
):
    """Triage a finding (accepted risk / false positive). The scan score is recalculated and the
    decision is remembered on the remediation item, so later scans inherit it."""
    finding = repo.get_finding(db, auth.org_id, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    finding.status = body.status
    db.flush()
    scan = db.get(Scan, finding.scan_id)
    if scan.security_score is not None:
        scan.security_score = compute_score(repo.list_findings(db, scan.id))
    item = db.scalar(select(Remediation).where(Remediation.organization_id == auth.org_id, Remediation.scope_key == scope_key(scan),
                                               Remediation.fingerprint == finding.fingerprint))
    if item is not None:
        item.status = REVERSE_TRIAGE.get(body.status, item.status if item.status != RemediationStatus.RESOLVED else RemediationStatus.OPEN)
    audit.record(db, "finding.triaged", org_id=auth.org_id, user=auth.user, request=request, target_type="finding", target_id=finding.id,
                 details={"status": body.status, "rule_id": finding.rule_id})
    db.commit()
    return finding


REVERSE_TRIAGE = {
    FindingStatus.ACCEPTED_RISK: RemediationStatus.RISK_ACCEPTED,
    FindingStatus.FALSE_POSITIVE: RemediationStatus.FALSE_POSITIVE,
    FindingStatus.OPEN: RemediationStatus.OPEN,
}
