import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, get_auth, require_writer
from app.core.plans import limits_for
from app.db import get_db
from app.models import Artifact, Finding, Report, Scan, ScannerRun
from app.models.enums import ACTIVE_SCAN_STATUSES, ArtifactKind, ScanStatus
from app.scanners.builtin import corrected_configuration
from app.schemas import ComparisonOut, CorrectedFile, ScanDetail, ScanOut
from app.services.report_pdf import Branding, build_report
from app.services.scan_service import compare, scan_detail, scan_out, sort_findings
from app.services.storage import get_storage

router = APIRouter(prefix="/scans", tags=["scans"])


def get_owned_scan(db: Session, auth: AuthContext, scan_id: uuid.UUID) -> Scan:
    scan = repo.get_scan(db, auth.org_id, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    return scan


@router.get("", response_model=list[ScanOut])
def list_scans(
    project_id: uuid.UUID | None = None,
    module: str | None = None,
    account_id: uuid.UUID | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    auth: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
):
    return [scan_out(s) for s in repo.list_scans(db, auth.org_id, project_id, limit, offset, module=module, account_id=account_id)]


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: uuid.UUID, auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return scan_detail(db, get_owned_scan(db, auth, scan_id))


@router.post("/{scan_id}/cancel", response_model=ScanOut)
def cancel_scan(scan_id: uuid.UUID, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)):
    scan = get_owned_scan(db, auth, scan_id)
    if scan.status not in ACTIVE_SCAN_STATUSES:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Scan is already {scan.status.lower()}")
    scan.status = ScanStatus.CANCELLED
    db.commit()
    return scan_out(scan)


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(scan_id: uuid.UUID, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)):
    scan = get_owned_scan(db, auth, scan_id)
    if scan.status == ScanStatus.RUNNING:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cancel the scan before deleting it")
    for model in (Finding, ScannerRun, Artifact, Report):
        db.execute(delete(model).where(model.scan_id == scan.id))
    db.delete(scan)
    db.commit()
    get_storage().delete_scan(auth.org_id, scan_id)


@router.get("/{scan_id}/comparison", response_model=ComparisonOut)
def comparison(scan_id: uuid.UUID, auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return compare(db, get_owned_scan(db, auth, scan_id))


@router.get("/{scan_id}/corrected", response_model=list[CorrectedFile])
def corrected_files(scan_id: uuid.UUID, auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    """Full corrected versions of Dockerfiles and Kubernetes manifests with secure defaults applied."""
    scan = get_owned_scan(db, auth, scan_id)
    storage = get_storage()
    out = []
    for a in scan.artifacts:
        if not a.storage_key:
            fixed = None
            note = "Scanned in your own environment by the CloudGuard CLI; the file was not uploaded."
        elif a.kind in (ArtifactKind.DOCKERFILE, ArtifactKind.KUBERNETES):
            text = storage.read(a.storage_key).decode("utf-8-sig", errors="replace")
            fixed = corrected_configuration(a.kind, text)
            note = (
                "Secure defaults applied. Review values marked by CloudGuard before use."
                if fixed
                else "No automatic changes were necessary."
            )
        else:
            fixed = None
            note = "Use the per-finding suggested configuration snippets for this file type."
        out.append(CorrectedFile(artifact_id=a.id, original_name=a.original_name, kind=a.kind, corrected=fixed, note=note))
    return out


def report_branding(org) -> Branding | None:
    """White-label branding for plans that include it; otherwise reports carry CloudGuard branding."""
    if not limits_for(org.plan).white_label or not (org.brand_name or org.brand_logo_key):
        return None
    storage = get_storage()
    logo = storage.read(org.brand_logo_key) if org.brand_logo_key and storage.exists(org.brand_logo_key) else None
    return Branding(name=org.brand_name or org.name, color=org.brand_color, logo=logo)


@router.get("/{scan_id}/report")
def download_report(scan_id: uuid.UUID, auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    scan = get_owned_scan(db, auth, scan_id)
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(status.HTTP_409_CONFLICT, "The report is available once the scan has completed")
    if not limits_for(auth.organization.plan).pdf_reports:
        raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED, "PDF reports are not included in your plan")
    project = repo.get_project(db, auth.org_id, scan.project_id)
    findings = sort_findings(repo.list_findings(db, scan.id))
    pdf = build_report(
        scan=scan,
        project=project,
        organization=auth.organization,
        findings=findings,
        comparison=compare(db, scan),
        branding=report_branding(auth.organization),
        client_name=project.client_name,
        profile=scan.profile,
    )

    storage = get_storage()
    report = repo.get_report(db, scan.id)
    key = report.storage_key if report else storage.new_key(auth.org_id, scan.id, "reports", ".pdf")
    storage.save(key, pdf)
    if report is None:
        db.add(Report(scan_id=scan.id, storage_key=key))
        db.commit()

    safe_project = re.sub(r"[^A-Za-z0-9_-]+", "-", project.name).strip("-") or "project"
    filename = f"cloudguard-{safe_project}-{scan.created_at:%Y%m%d}-{str(scan.id)[:8]}.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"},
    )
