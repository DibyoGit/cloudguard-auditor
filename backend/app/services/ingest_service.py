"""Store results produced by the CloudGuard CLI. Used by the ingestion API and the demo seed.

Nothing from the client is trusted: fields are re-validated by the schema, cleaned,
redacted, de-duplicated, fingerprinted and scored here.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app import repositories as repo
from app.models import Artifact, Organization, Project, Repository, Scan, ScannerRun
from app.models.enums import ScannerRunStatus, ScanSource, ScanStatus, ScanType
from app.scanners.base import NormalizedFinding
from app.scanners.normalizer import fingerprint, sanitize
from app.schemas import IngestRequest
from app.services.pipeline import apply_counts, finalize, finding_from


def _http_url(value: str | None) -> str | None:
    # Rendered as links in the dashboard and PDF: anything but http(s) (e.g. javascript:) is dropped.
    return value if value and value.lower().startswith(("https://", "http://")) else None


def _clean(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    value = "".join(ch for ch in value if ch.isprintable()).strip()
    return value[:limit] or None


def record_cli_scan(db: Session, org: Organization, body: IngestRequest, created_by_id: uuid.UUID | None = None) -> Scan:
    """Stores a CLI result document as a completed scan. Callers check the plan quota."""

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
        created_by_id=created_by_id,
        scan_type=ScanType.AUTO,
        status=ScanStatus.RUNNING,
        source=ScanSource.CLI,
        profile=body.profile,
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
        findings.append(finding_from(scan, nf, fp, run.id if run else None))
    for row in runs.values():
        row.findings_count = sum(1 for f in findings if f.scanner == row.scanner_name)

    completed = not body.scanner_runs or any(r.status == ScannerRunStatus.COMPLETED for r in body.scanner_runs)
    scan.status = ScanStatus.COMPLETED if completed else ScanStatus.FAILED
    scan.error_message = None if completed else "No scanner completed successfully."
    scan.completed_at = now
    if completed:
        finalize(db, scan, findings)
    else:
        db.add_all(findings)
        apply_counts(scan, findings)
    register_repository(db, org, project, scan)
    db.commit()

    return scan


def register_repository(db: Session, org: Organization, project: Project, scan: Scan) -> None:
    """Keeps the repository register (DevSecOps inventory) in step with CLI scans. No code is stored."""
    if not scan.repository:
        return
    from sqlalchemy import select

    repo_row = db.scalar(select(Repository).where(Repository.organization_id == org.id, Repository.full_name == scan.repository))
    if repo_row is None:
        provider = "GITHUB" if "github" in (scan.ci_url or "") else "GITLAB" if "gitlab" in (scan.ci_url or "") else "OTHER"
        repo_row = Repository(organization_id=org.id, project_id=project.id, full_name=scan.repository, provider=provider)
        db.add(repo_row)
    repo_row.default_branch = repo_row.default_branch or scan.branch
    repo_row.last_scan_id, repo_row.last_scan_at = scan.id, scan.completed_at
