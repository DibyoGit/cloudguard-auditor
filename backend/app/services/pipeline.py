"""Common completion steps for every assessment (upload scan, CLI ingest, AWS, collector, demo).

finalize() stamps tenant/module/risk on findings, applies remembered triage, scores the
scan, syncs remediation items, records automated evidence and sends alerts for new
critical findings. All modules therefore share one findings model and one history.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.cloud.common import CloudFinding
from app.models import Evidence, Finding, Membership, Organization, Scan, User
from app.models.enums import EvidenceSource, MembershipRole, Module, Severity
from app.scanners.base import NormalizedFinding
from app.scanners.normalizer import fingerprint, sanitize
from app.services import remediation
from app.services.notifications import send_email
from app.services.risk import risk_score
from app.services.scoring import compute_score

log = logging.getLogger("cloudguard.pipeline")


def cloud_fingerprint(nf: NormalizedFinding) -> str:
    """Cloud titles contain changing values (ages, amounts), so the key is scanner + rule + resource only."""
    parts = [nf.scanner, nf.rule_id, (nf.resource or "").lower()]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def finding_from(scan: Scan, nf: NormalizedFinding, fp: str | None = None, scanner_run_id: uuid.UUID | None = None,
                 environment: str | None = None) -> Finding:
    nf = sanitize(nf)
    is_cloud = isinstance(nf, CloudFinding)
    savings = getattr(nf, "estimated_monthly_savings", None)
    return Finding(
        organization_id=scan.organization_id,
        scan_id=scan.id,
        module=scan.module,
        account_id=scan.account_id,
        scanner_run_id=scanner_run_id,
        rule_id=nf.rule_id,
        scanner=nf.scanner,
        category=str(nf.category),
        severity=str(nf.severity),
        title=nf.title,
        description=nf.description,
        resource=nf.resource,
        resource_type=getattr(nf, "resource_type", None),
        region=getattr(nf, "region", None),
        file_path=nf.file_path,
        line_number=nf.line_number,
        remediation=nf.remediation,
        evidence=nf.evidence,
        fix_snippet=nf.fix_snippet,
        compliance=", ".join(nf.compliance)[:300] or None,
        reference_url=nf.reference_url,
        estimated_monthly_savings=savings,
        risk_score=risk_score(str(nf.severity), module=scan.module, is_public=getattr(nf, "is_public", False),
                              environment=environment, savings=savings),
        fingerprint=fp or (cloud_fingerprint(nf) if is_cloud else fingerprint(nf)),
    )


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            out.append(f)
    return out


def apply_counts(scan: Scan, findings) -> None:
    counts = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
    scan.total_findings = len(findings)
    scan.critical_count = counts[Severity.CRITICAL]
    scan.high_count = counts[Severity.HIGH]
    scan.medium_count = counts[Severity.MEDIUM]
    scan.low_count = counts[Severity.LOW]
    scan.info_count = counts[Severity.INFO]


def finalize(db: Session, scan: Scan, findings: list[Finding], *, score: bool = True, evidence: list[dict] | None = None) -> dict:
    """Stores findings for a scan whose status the caller sets. Returns remediation delta."""
    for f in findings:
        f.organization_id, f.module, f.account_id = scan.organization_id, scan.module, scan.account_id
    db.add_all(findings)
    db.flush()
    remediation.apply_triage_memory(db, scan, findings)
    if score:
        scan.security_score = compute_score(findings) if scan.module != Module.FINOPS else None
    apply_counts(scan, findings)
    delta = remediation.sync(db, scan, findings)
    for item in evidence or []:
        record_evidence(db, scan.organization_id, item["key"], item["title"], item["content"], scan=scan)
    if scan.module == Module.DEVSECOPS:
        record_devsecops_evidence(db, scan, findings)
    notify_new_criticals(db, scan, findings, delta)
    return delta


def record_evidence(db: Session, org_id: uuid.UUID, key: str, title: str, content: dict, *, scan: Scan | None = None,
                    control_ids: list[str] | None = None, collected_at: datetime | None = None) -> Evidence:
    version = (db.scalar(select(func.max(Evidence.version)).where(Evidence.organization_id == org_id, Evidence.evidence_key == key)) or 0) + 1
    row = Evidence(
        organization_id=org_id, evidence_key=key, title=title, source=EvidenceSource.AUTOMATED, control_ids=control_ids or [],
        account_id=scan.account_id if scan else None, scan_id=scan.id if scan else None, version=version,
        content={**content, "_generated_by": "CloudGuard", "_scan_source": scan.source if scan else None},
        collected_at=collected_at or (scan.completed_at if scan and scan.completed_at else datetime.now(UTC)),
    )
    db.add(row)
    return row


def record_devsecops_evidence(db: Session, scan: Scan, findings: list[Finding]) -> None:
    vuln = [f for f in findings if f.category in ("DEPENDENCIES", "CONTAINER_IMAGE")]
    by_sev = {s.value: sum(1 for f in findings if f.severity == s) for s in Severity}
    record_evidence(db, scan.organization_id, "devsecops.vulnerability_scan_summary", "Vulnerability scan results", {
        "scan_id": str(scan.id), "repository": scan.repository, "branch": scan.branch, "commit": scan.commit_sha, "profile": scan.profile,
        "findings_by_severity": by_sev, "vulnerabilities": len(vuln), "security_score": scan.security_score,
        "scanners": sorted({f.scanner for f in findings}),
    }, scan=scan)
    ci = [f for f in findings if f.category in ("GITHUB_ACTIONS", "GITLAB_CI")]
    if ci or scan.profile in ("cicd", "full"):
        record_evidence(db, scan.organization_id, "devsecops.pipeline_security", "CI/CD pipeline security review", {
            "scan_id": str(scan.id), "repository": scan.repository, "pipeline_findings": len(ci),
            "open_critical_high": sum(1 for f in ci if f.severity in ("CRITICAL", "HIGH")),
        }, scan=scan)


def notify_new_criticals(db: Session, scan: Scan, findings: list[Finding], delta: dict) -> None:
    if not delta.get("new") or scan.source == "DEMO":
        return
    critical = [f for f in findings if f.severity == Severity.CRITICAL and f.status == "OPEN"]
    if not critical:
        return
    org = db.get(Organization, scan.organization_id)
    admins = db.scalars(
        select(User).join(Membership, Membership.user_id == User.id).where(
            Membership.organization_id == scan.organization_id, Membership.role.in_([MembershipRole.OWNER, MembershipRole.ADMIN]),
            User.is_active.is_(True))
    ).all()
    lines = "\n".join(f"- {f.title}" for f in critical[:10])
    for user in admins:
        send_email(db, to=user.email, org_id=scan.organization_id, kind="critical_findings",
                   subject=f"[CloudGuard] {len(critical)} critical finding(s) in {org.name if org else 'your organization'}",
                   body=f"The {scan.module} assessment completed with critical findings:\n\n{lines}\n\nReview them in the CloudGuard dashboard.")
