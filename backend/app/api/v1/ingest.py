"""Ingestion of results produced by the CloudGuard CLI in the customer's CI or laptop.

Only normalised findings and metadata are received; source files never leave the
customer's environment. Everything is re-validated, redacted and re-scored here: the
client is not trusted to compute the score or fingerprints.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import get_api_key
from app.db import get_db
from app.models import ApiKey, Artifact, Project, Scan, ScannerRun
from app.models.enums import ScannerRunStatus, ScanSource, ScanStatus, ScanType
from app.scanners.base import NormalizedFinding
from app.scanners.normalizer import fingerprint, sanitize
from app.schemas import IngestRequest, IngestResponse
from app.services.scan_service import check_quota
from app.services.scoring import compute_score, grade
from app.workers.scan_worker import apply_counts, finding_row

router = APIRouter(prefix="/ingest", tags=["ingest"])


def _http_url(value: str | None) -> str | None:
    # Rendered as links in the dashboard and PDF: anything but http(s) (e.g. javascript:) is dropped.
    return value if value and value.lower().startswith(("https://", "http://")) else None


def _clean(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    value = "".join(ch for ch in value if ch.isprintable()).strip()
    return value[:limit] or None


@router.post("/scans", response_model=IngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_scan(body: IngestRequest, api_key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    org = api_key.organization
    check_quota(db, org)

    name = _clean(body.project, 200) or "default"
    project = repo.get_project_by_name(db, org.id, name)
    if project is None:
        project = Project(organization_id=org.id, name=name, description="Created by the CloudGuard CLI")
        db.add(project)
        db.flush()

    now = datetime.now(UTC)
    scan = Scan(
        organization_id=org.id,
        project_id=project.id,
        created_by_id=api_key.created_by_id,
        scan_type=ScanType.AUTO,
        status=ScanStatus.RUNNING,
        source=ScanSource.CLI,
        repository=_clean(body.source.repository, 300),
        branch=_clean(body.source.branch, 200),
        commit_sha=_clean(body.source.commit, 64),
        ci_url=_http_url(_clean(body.source.ci_url, 1000)),
        started_at=now,
    )
    db.add(scan)
    db.flush()

    for a in body.artifacts:
        db.add(
            Artifact(
                scan_id=scan.id,
                original_name=_clean(a.path, 255) or "unknown",
                kind=a.kind,
                storage_key="",  # scanned in the customer's environment, content not stored
                sha256=a.sha256 if all(c in "0123456789abcdef" for c in a.sha256) else "",
                file_size=a.size,
            )
        )

    runs: dict[str, ScannerRun] = {}
    for r in body.scanner_runs:
        row = ScannerRun(
            scan_id=scan.id,
            scanner_name=_clean(r.scanner_name, 50) or "unknown",
            scanner_version=_clean(r.scanner_version, 50),
            status=r.status,
            started_at=now,
            completed_at=now,
            error_message=_clean(r.error_message, 1000),
        )
        db.add(row)
        runs[row.scanner_name] = row
    db.flush()

    findings, seen = [], set()
    for item in body.findings:
        data = item.model_dump()
        data["compliance"] = [c[:100] for c in item.compliance]
        data["reference_url"] = _http_url(item.reference_url)
        nf = sanitize(NormalizedFinding(**data))
        fp = fingerprint(nf)
        if fp in seen:
            continue
        seen.add(fp)
        run = runs.get(nf.scanner)
        findings.append(finding_row(scan.id, run.id if run else None, nf, fp))
    db.add_all(findings)
    for row in runs.values():
        row.findings_count = sum(1 for f in findings if f.scanner == row.scanner_name)

    completed = not body.scanner_runs or any(r.status == ScannerRunStatus.COMPLETED for r in body.scanner_runs)
    scan.status = ScanStatus.COMPLETED if completed else ScanStatus.FAILED
    scan.security_score = compute_score(findings) if completed else None
    scan.error_message = None if completed else "No scanner completed successfully."
    apply_counts(scan, findings)
    scan.completed_at = now
    db.commit()

    return IngestResponse(
        scan_id=scan.id,
        project_id=project.id,
        security_score=scan.security_score,
        grade=grade(scan.security_score),
        total_findings=scan.total_findings,
        dashboard_path=f"/scans/{scan.id}",
    )
