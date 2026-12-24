"""Computes SOC 2 control status from the latest assessments and the evidence register.

Status rules (unless a manual override is set):
  NOT_ASSESSED         no relevant assessment ran and no evidence exists
  NON_COMPLIANT        an open CRITICAL or HIGH finding is mapped to the control
  PARTIALLY_COMPLIANT  open MEDIUM/LOW mapped findings, or required evidence missing or stale
  COMPLIANT            relevant checks ran without open mapped findings and all evidence is fresh
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from fnmatch import fnmatchcase

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.compliance.soc2 import CONTROLS, DISCLAIMER, EVIDENCE, Control
from app.models import ControlState, Evidence, Finding
from app.models.enums import ControlStatus
from app.services.posture import latest_scans, open_findings


@dataclass
class EvidenceStatus:
    key: str
    title: str
    automated: bool
    freshness_days: int
    latest_id: uuid.UUID | None = None
    collected_at: datetime | None = None
    version: int | None = None
    age_days: int | None = None
    state: str = "MISSING"  # MISSING / FRESH / STALE
    guidance: str = ""


@dataclass
class ControlResult:
    id: str
    category: str
    title: str
    description: str
    status: str
    computed_status: str
    assessed: bool
    findings: list[dict] = field(default_factory=list)
    evidence: list[EvidenceStatus] = field(default_factory=list)
    owner_id: uuid.UUID | None = None
    owner_name: str | None = None
    override_reason: str | None = None
    notes: str | None = None
    guidance: str = ""


def maps(control: Control, f: Finding) -> bool:
    rid = (f.rule_id or "").lower()
    if control.categories and f.category in control.categories:
        return True
    return any(fnmatchcase(rid, p.lower()) for p in control.rule_patterns)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def latest_evidence(db: Session, org_id: uuid.UUID) -> dict[str, Evidence]:
    latest: dict[str, Evidence] = {}
    for e in db.scalars(select(Evidence).where(Evidence.organization_id == org_id).order_by(Evidence.collected_at.desc())):
        latest.setdefault(e.evidence_key, e)
    return latest


def evaluate(db: Session, org_id: uuid.UUID) -> list[ControlResult]:
    now = datetime.now(UTC)
    scans = latest_scans(db, org_id)
    modules_run = {s.module for s in scans}
    findings = open_findings(db, scans)
    evidence = latest_evidence(db, org_id)
    states = {s.control_id: s for s in db.scalars(select(ControlState).where(ControlState.organization_id == org_id))}

    results = []
    for control in CONTROLS:
        mapped = [f for f in findings if maps(control, f)]
        ev_rows = []
        for key in control.evidence:
            req = EVIDENCE[key]
            # Provider-neutral requirements (cloud.*) are met by AWS or GCP evidence: take the freshest.
            candidates = [evidence[k] for k in req.satisfied_by() if k in evidence]
            row = max(candidates, key=lambda e: _aware(e.collected_at)) if candidates else None
            st = EvidenceStatus(key, req.title, req.automated, req.freshness_days, guidance=req.guidance)
            if row is not None:
                age = (now - _aware(row.collected_at)).days
                st.latest_id, st.collected_at, st.version, st.age_days = row.id, row.collected_at, row.version, age
                st.state = "FRESH" if age <= req.freshness_days else "STALE"
            ev_rows.append(st)
        assessed = bool(set(control.modules) & modules_run) or any(e.state != "MISSING" for e in ev_rows)
        severities = {f.severity for f in mapped}
        if not assessed:
            computed = ControlStatus.NOT_ASSESSED
        elif severities & {"CRITICAL", "HIGH"}:
            computed = ControlStatus.NON_COMPLIANT
        elif mapped or any(e.state != "FRESH" for e in ev_rows):
            computed = ControlStatus.PARTIALLY_COMPLIANT
        else:
            computed = ControlStatus.COMPLIANT
        state = states.get(control.id)
        results.append(ControlResult(
            id=control.id, category=control.category, title=control.title, description=control.description,
            status=(state.status_override if state and state.status_override else computed), computed_status=computed, assessed=assessed,
            findings=[{"id": str(f.id), "rule_id": f.rule_id, "severity": f.severity, "title": f.title, "module": f.module,
                       "resource": f.resource, "scan_id": str(f.scan_id)} for f in sorted(mapped, key=lambda f: f.severity)[:200]],
            evidence=ev_rows, owner_id=state.owner_id if state else None, owner_name=state.owner_name if state else None,
            override_reason=state.override_reason if state else None, notes=state.notes if state else None, guidance=control.guidance,
        ))
    return results


def summary(results: list[ControlResult]) -> dict:
    counts = {s.value: 0 for s in ControlStatus}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    assessed = [r for r in results if r.status != ControlStatus.NOT_ASSESSED]
    score = (
        round(100 * sum(1 if r.status == ControlStatus.COMPLIANT else 0.5 if r.status == ControlStatus.PARTIALLY_COMPLIANT else 0
                        for r in assessed) / len(results))
        if results else None
    )
    missing = sorted({e.key for r in results for e in r.evidence if e.state == "MISSING"})
    stale = sorted({e.key for r in results for e in r.evidence if e.state == "STALE"})
    return {"framework": "SOC2", "controls": len(results), "status_counts": counts, "readiness_pct": score,
            "missing_evidence": missing, "stale_evidence": stale, "disclaimer": DISCLAIMER}
