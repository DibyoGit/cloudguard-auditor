import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, get_auth, require_writer
from app.api.v1.scans import get_owned_scan
from app.db import get_db
from app.models import Scan
from app.schemas import FindingOut, FindingStatusUpdate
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


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: uuid.UUID, body: FindingStatusUpdate, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)
):
    """Triage a finding (accepted risk / false positive). The scan score is recalculated."""
    finding = repo.get_finding(db, auth.org_id, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    finding.status = body.status
    db.flush()
    scan = db.get(Scan, finding.scan_id)
    if scan.security_score is not None:
        scan.security_score = compute_score(repo.list_findings(db, scan.id))
    db.commit()
    return finding
