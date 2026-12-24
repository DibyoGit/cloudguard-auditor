"""Remediation tracking across assessments.

A remediation item is keyed by (tenant, scope, fingerprint): the same problem on the same
project or account keeps one item across scans, with owner, due date and status.

- New finding                 -> item created (OPEN)
- Finding seen again          -> item updated; if it was RESOLVED it is re-opened (regression)
- Finding no longer reported  -> OPEN / IN_PROGRESS items become RESOLVED (verified by rescan)
- Item marked RISK_ACCEPTED / FALSE_POSITIVE -> later findings with that fingerprint inherit
  the triage status, so they stop counting in scores and reports.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding, Remediation, Scan
from app.models.enums import OPEN_REMEDIATION, FindingStatus, RemediationStatus
from app.services.posture import scope_key

TRIAGE_MAP = {
    RemediationStatus.RISK_ACCEPTED: FindingStatus.ACCEPTED_RISK,
    RemediationStatus.FALSE_POSITIVE: FindingStatus.FALSE_POSITIVE,
}


def _items(db: Session, scan: Scan) -> dict[str, Remediation]:
    rows = db.scalars(
        select(Remediation).where(
            Remediation.organization_id == scan.organization_id,
            Remediation.scope_key == scope_key(scan),
            Remediation.module == scan.module,
        )
    )
    return {r.fingerprint: r for r in rows}


def apply_triage_memory(db: Session, scan: Scan, findings: list[Finding]) -> None:
    """Carry RISK_ACCEPTED / FALSE_POSITIVE decisions forward to new scans (before scoring)."""
    items = _items(db, scan)
    for f in findings:
        item = items.get(f.fingerprint)
        if item is not None and item.status in TRIAGE_MAP and f.status == FindingStatus.OPEN:
            f.status = TRIAGE_MAP[item.status]


def sync(db: Session, scan: Scan, findings: list[Finding]) -> dict:
    """Upserts remediation items for a completed scan. Returns counts of new / resolved / reopened."""
    now = datetime.now(UTC)
    items = _items(db, scan)
    seen: set[str] = set()
    new = reopened = 0
    for f in findings:
        if f.severity == "INFO" or f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        item = items.get(f.fingerprint)
        if item is None:
            item = Remediation(
                organization_id=scan.organization_id, scope_key=scope_key(scan), fingerprint=f.fingerprint, module=scan.module,
                rule_id=f.rule_id, title=f.title, severity=f.severity, status=RemediationStatus.OPEN, first_seen_at=scan.created_at or now,
            )
            db.add(item)
            items[f.fingerprint] = item
            new += 1
        elif item.status == RemediationStatus.RESOLVED:
            item.status, item.resolved_at = RemediationStatus.OPEN, None
            reopened += 1
        item.title, item.severity, item.resource = f.title, f.severity, f.resource
        item.risk_score = f.risk_score
        item.estimated_monthly_savings = f.estimated_monthly_savings
        item.latest_finding_id, item.latest_scan_id = f.id, scan.id
        item.last_seen_at = now
        item.updated_at = now
    resolved = 0
    for fp, item in items.items():
        if fp not in seen and item.status in OPEN_REMEDIATION:
            item.status, item.resolved_at, item.updated_at = RemediationStatus.RESOLVED, now, now
            resolved += 1
    return {"new": new, "resolved": resolved, "reopened": reopened}
