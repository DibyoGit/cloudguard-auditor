from __future__ import annotations

import logging
from collections import Counter

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app import repositories as repo
from app.core.config import get_settings
from app.core.plans import limits_for
from app.models import Artifact, Finding, Project, Scan
from app.models.enums import SEVERITY_RANK, ScanStatus, ScanType
from app.schemas import (
    ArtifactOut,
    ComparisonOut,
    FindingOut,
    PlanUsage,
    ScanDetail,
    ScannerRunOut,
    ScanOut,
    SeverityCounts,
)
from app.services.queue import enqueue_scan
from app.services.scoring import grade
from app.services.storage import get_storage
from app.services.uploads import ValidatedFile

log = logging.getLogger(__name__)


def plan_usage(db: Session, org) -> PlanUsage:
    limits = limits_for(org.plan)
    return PlanUsage(
        plan=org.plan,
        plan_name=limits.name,
        scans_used=repo.scans_this_month(db, org.id),
        scans_limit=limits.scans_per_month,
        pdf_reports=limits.pdf_reports,
        white_label=limits.white_label,
    )


def check_quota(db: Session, org) -> None:
    if not get_settings().enforce_plan_limits:
        return
    limits = limits_for(org.plan)
    if limits.scans_per_month is not None and repo.scans_this_month(db, org.id) >= limits.scans_per_month:
        raise HTTPException(
            status.HTTP_402_PAYMENT_REQUIRED,
            f"The {limits.name} plan includes {limits.scans_per_month} scans per month. Upgrade to run more scans.",
        )


def create_scan(
    db: Session, *, org, user, project: Project, scan_type: ScanType, files: list[ValidatedFile], profile: str = "full"
) -> Scan:
    check_quota(db, org)
    storage = get_storage()
    scan = Scan(
        organization_id=org.id,
        project_id=project.id,
        created_by_id=user.id,
        scan_type=scan_type,
        profile=profile,
        status=ScanStatus.QUEUED,
    )
    db.add(scan)
    db.flush()
    for f in files:
        key = storage.new_key(org.id, scan.id)
        storage.save(key, f.content)
        db.add(
            Artifact(
                scan_id=scan.id,
                original_name=f.name,
                kind=f.kind,
                storage_key=key,
                sha256=f.sha256,
                file_size=len(f.content),
            )
        )
    db.commit()
    try:
        enqueue_scan(scan.id)
    except Exception:
        log.exception("could not enqueue scan %s", scan.id)
        db.refresh(scan)
        scan.status = ScanStatus.FAILED
        scan.error_message = "The scan could not be queued. Please try again."
        db.commit()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Scan queue is unavailable") from None
    db.refresh(scan)
    return scan


def severity_counts(scan: Scan) -> SeverityCounts:
    return SeverityCounts(
        CRITICAL=scan.critical_count, HIGH=scan.high_count, MEDIUM=scan.medium_count, LOW=scan.low_count, INFO=scan.info_count
    )


def scan_out(scan: Scan, project_name: str | None = None) -> ScanOut:
    return ScanOut(
        id=scan.id,
        project_id=scan.project_id,
        account_id=scan.account_id,
        module=scan.module or "devsecops",
        coverage=scan.coverage,
        project_name=project_name if project_name is not None else (scan.project.name if scan.project else None),
        scan_type=scan.scan_type,
        status=scan.status,
        security_score=scan.security_score,
        grade=grade(scan.security_score),
        total_findings=scan.total_findings,
        severity_counts=severity_counts(scan),
        created_at=scan.created_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        error_message=scan.error_message,
        source=scan.source or "UPLOAD",
        profile=scan.profile or "full",
        repository=scan.repository,
        branch=scan.branch,
        commit_sha=scan.commit_sha,
        ci_url=scan.ci_url,
    )


def scan_detail(db: Session, scan: Scan) -> ScanDetail:
    base = scan_out(scan)
    cats = Counter(f.category for f in repo.list_findings(db, scan.id))
    return ScanDetail(
        **base.model_dump(),
        artifacts=[ArtifactOut.model_validate(a) for a in scan.artifacts],
        scanner_runs=[ScannerRunOut.model_validate(r) for r in sorted(scan.scanner_runs, key=lambda r: r.scanner_name)],
        category_counts=dict(cats),
        has_report=scan.status == ScanStatus.COMPLETED,
    )


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.category, f.file_path or "", f.line_number or 0))


def compare(db: Session, scan: Scan) -> ComparisonOut:
    prev = repo.previous_completed_scan(db, scan)
    current = repo.list_findings(db, scan.id)
    if prev is None:
        return ComparisonOut(
            previous_scan_id=None, previous_score=None, current_score=scan.security_score, score_delta=None,
            new=[], resolved=[], unchanged_count=len(current),
        )
    previous = repo.list_findings(db, prev.id)
    cur_fp = {f.fingerprint for f in current}
    prev_fp = {f.fingerprint for f in previous}
    return ComparisonOut(
        previous_scan_id=prev.id,
        previous_score=prev.security_score,
        current_score=scan.security_score,
        score_delta=(scan.security_score - prev.security_score)
        if scan.security_score is not None and prev.security_score is not None
        else None,
        new=[FindingOut.model_validate(f) for f in sort_findings([f for f in current if f.fingerprint not in prev_fp])],
        resolved=[FindingOut.model_validate(f) for f in sort_findings([f for f in previous if f.fingerprint not in cur_fp])],
        unchanged_count=len(cur_fp & prev_fp),
    )
