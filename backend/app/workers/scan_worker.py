"""Background scan execution.

Run with RQ (Linux/macOS/Docker):   rq worker scans --url redis://localhost:6379/0
or locally via QUEUE_MODE=inline (thread inside the API process).

The worker copies the uploaded artifacts into a fresh temporary workspace, runs every
enabled scanner against it, normalizes and stores the findings, then deletes the
workspace. Scanner processes receive a minimal environment (no DB/Redis/JWT secrets).
"""

from __future__ import annotations

import logging
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import delete, select

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db import SessionLocal
from app.models import Artifact, Finding, Scan, ScannerRun
from app.models.enums import ArtifactKind, ScannerRunStatus, ScanStatus, Severity
from app.scanners.base import NormalizedFinding, ScanContext, ScanFile, ScannerUnavailable
from app.scanners.normalizer import fingerprint, sanitize
from app.scanners.registry import enabled_scanners
from app.services.scoring import compute_score
from app.services.storage import get_storage

log = logging.getLogger("cloudguard.worker")


def _now() -> datetime:
    return datetime.now(UTC)


def _materialize(artifacts: list[Artifact], workdir: Path) -> list[ScanFile]:
    storage = get_storage()
    files: list[ScanFile] = []
    root = workdir.resolve()
    for a in artifacts:
        target = (root / a.original_name).resolve()
        if root not in target.parents:  # defence in depth; names are sanitised on upload
            raise ValueError("unsafe artifact path")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(storage.read(a.storage_key))
        target.chmod(0o444)
        files.append(ScanFile(relative_path=a.original_name, absolute_path=target, kind=ArtifactKind(a.kind)))
    return files


def run_scan_job(scan_id: str) -> str:
    configure_logging()
    sid = uuid.UUID(scan_id)
    with SessionLocal() as db:
        scan = db.get(Scan, sid)
        if scan is None:
            log.warning("scan %s not found", scan_id)
            return "missing"
        if scan.status not in (ScanStatus.QUEUED, ScanStatus.PENDING, ScanStatus.RUNNING):
            return scan.status
        scan.status = ScanStatus.RUNNING
        scan.started_at = _now()
        scan.error_message = None
        # a retried job starts from a clean slate
        db.execute(delete(Finding).where(Finding.scan_id == sid))
        db.execute(delete(ScannerRun).where(ScannerRun.scan_id == sid))
        db.commit()

        try:
            _execute(db, scan)
        except Exception as exc:  # noqa: BLE001
            log.exception("scan %s failed", scan_id)
            db.rollback()
            scan = db.get(Scan, sid)
            scan.status = ScanStatus.FAILED
            scan.error_message = "The scan could not be completed. Please retry; contact support if it keeps failing."
            scan.completed_at = _now()
            db.commit()
            if get_settings().environment == "test":
                raise exc
        return scan.status


def _execute(db, scan: Scan) -> None:
    settings = get_settings()
    artifacts = list(db.scalars(select(Artifact).where(Artifact.scan_id == scan.id)))
    collected: list[tuple[ScannerRun, NormalizedFinding]] = []
    runs: list[ScannerRun] = []

    with tempfile.TemporaryDirectory(prefix="cloudguard-scan-") as tmp:
        workdir = Path(tmp)
        files = _materialize([a for a in artifacts if a.kind != ArtifactKind.UNKNOWN], workdir)
        ctx = ScanContext(workdir=workdir, files=files, timeout_seconds=settings.scanner_timeout_seconds)

        for scanner in enabled_scanners():
            run = ScannerRun(scan_id=scan.id, scanner_name=scanner.name, status=ScannerRunStatus.PENDING)
            db.add(run)
            runs.append(run)
            if not scanner.applies_to(ctx):
                run.status = ScannerRunStatus.SKIPPED
                run.error_message = "No applicable files in this scan"
                continue
            if not scanner.is_available():
                run.status = ScannerRunStatus.SKIPPED
                run.error_message = f"{scanner.name} is not installed on this worker"
                continue
            run.status = ScannerRunStatus.RUNNING
            run.started_at = _now()
            run.scanner_version = (scanner.version() or "")[:50] or None
            db.commit()
            try:
                results = scanner.run(ctx)
            except ScannerUnavailable as exc:
                run.status = ScannerRunStatus.SKIPPED
                run.error_message = str(exc)
            except Exception as exc:  # noqa: BLE001
                log.warning("scanner %s failed for scan %s: %s", scanner.name, scan.id, exc)
                run.status = ScannerRunStatus.FAILED
                run.error_message = str(exc)[:1000]
            else:
                run.status = ScannerRunStatus.COMPLETED
                run.findings_count = len(results)
                collected.extend((run, f) for f in results)
            run.completed_at = _now()
            db.commit()

    seen: set[str] = set()
    findings: list[Finding] = []
    for run, nf in collected:
        nf = sanitize(nf)
        fp = fingerprint(nf)
        if fp in seen:
            continue
        seen.add(fp)
        findings.append(
            Finding(
                scan_id=scan.id,
                scanner_run_id=run.id,
                rule_id=nf.rule_id,
                scanner=nf.scanner,
                category=nf.category,
                severity=nf.severity,
                title=nf.title,
                description=nf.description,
                resource=nf.resource,
                file_path=nf.file_path,
                line_number=nf.line_number,
                remediation=nf.remediation,
                evidence=nf.evidence,
                fix_snippet=nf.fix_snippet,
                compliance=", ".join(nf.compliance)[:300] or None,
                reference_url=nf.reference_url,
                fingerprint=fp,
            )
        )
    db.add_all(findings)

    succeeded = [r for r in runs if r.status == ScannerRunStatus.COMPLETED]
    if not succeeded:
        scan.status = ScanStatus.FAILED
        scan.error_message = "No scanner completed successfully."
    else:
        scan.status = ScanStatus.COMPLETED
        scan.security_score = compute_score(findings)
    counts = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
    scan.total_findings = len(findings)
    scan.critical_count = counts[Severity.CRITICAL]
    scan.high_count = counts[Severity.HIGH]
    scan.medium_count = counts[Severity.MEDIUM]
    scan.low_count = counts[Severity.LOW]
    scan.info_count = counts[Severity.INFO]
    scan.completed_at = _now()
    db.commit()
    log.info("scan %s %s: %d findings, score %s", scan.id, scan.status, len(findings), scan.security_score)
