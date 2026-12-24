"""Module overviews and the unified posture dashboard.

Every number here is computed from stored assessments, findings, remediation items and cost
records. `data_sources` lists where the underlying assessments came from; the UI shows a
"demo data" banner when any of them is DEMO.
"""

from __future__ import annotations

import uuid
from collections import Counter, defaultdict
from datetime import UTC, date, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_auth, require_module
from app.compliance import engine as compliance_engine
from app.db import get_db
from app.models import Budget, CloudResource, CostRecord, CustomerAccount, Finding, Project, Remediation, Repository, Scan
from app.models.enums import OPEN_REMEDIATION, Module, Provider, ScanStatus
from app.services import audit
from app.services.posture import latest_scans, open_findings
from app.services.risk import overall_posture
from app.services.scan_service import plan_usage, scan_out

router = APIRouter(tags=["overview"])
SEVS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _sev_counts(findings) -> dict:
    c = Counter(f.severity for f in findings)
    return {s: c.get(s, 0) for s in SEVS}


def _avg(values) -> int | None:
    vals = [v for v in values if v is not None]
    return round(sum(vals) / len(vals)) if vals else None


def _names(db: Session, org_id: uuid.UUID) -> tuple[dict, dict]:
    accounts = {a.id: a for a in db.scalars(select(CustomerAccount).where(CustomerAccount.organization_id == org_id))}
    projects = {p.id: p.name for p in db.scalars(select(Project).where(Project.organization_id == org_id))}
    return accounts, projects


def _top(findings, n=8) -> list[dict]:
    return [{"id": str(f.id), "rule_id": f.rule_id, "severity": f.severity, "title": f.title, "resource": f.resource, "module": f.module,
             "risk_score": f.risk_score, "scan_id": str(f.scan_id), "account_id": str(f.account_id) if f.account_id else None}
            for f in sorted(findings, key=lambda f: -(f.risk_score or 0))[:n]]


def _score_history(db: Session, org_id: uuid.UUID, module: str | None, weeks: int = 12) -> list[dict]:
    """Weekly posture: for each week end, the mean of the latest score per scope up to that date."""
    stmt = select(Scan.module, Scan.account_id, Scan.project_id, Scan.scan_type, Scan.created_at, Scan.security_score).where(
        Scan.organization_id == org_id, Scan.status == ScanStatus.COMPLETED, Scan.security_score.is_not(None))
    if module:
        stmt = stmt.where(Scan.module == module)
    rows = sorted(db.execute(stmt).all(), key=lambda r: r.created_at)
    if not rows:
        return []
    out = []
    today = datetime.now(UTC)
    for w in range(weeks - 1, -1, -1):
        end = today - timedelta(weeks=w)
        latest: dict = {}
        for r in rows:
            created = r.created_at if r.created_at.tzinfo else r.created_at.replace(tzinfo=UTC)
            if created <= end:
                latest[(r.module, r.account_id, r.project_id, r.scan_type)] = r
        if not latest:
            continue
        by_module: dict[str, list[int]] = defaultdict(list)
        for r in latest.values():
            by_module[r.module].append(r.security_score)
        scores = {m: _avg(v) for m, v in by_module.items()}
        out.append({"date": end.date().isoformat(), "score": scores.get(module) if module else overall_posture(scores), "modules": scores})
    return out


# --- unified dashboard --------------------------------------------------------------------
@router.get("/overview")
def overview(auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    org_id = auth.org_id
    pkg = auth.package
    scans = latest_scans(db, org_id)
    findings = open_findings(db, scans)
    accounts, projects = _names(db, org_id)
    by_module: dict[str, list[Scan]] = defaultdict(list)
    for s in scans:
        by_module[s.module].append(s)
    module_scores = {m: _avg(s.security_score for s in by_module.get(m, [])) for m in (Module.CSPM, Module.DEVSECOPS, Module.CLOUDOPS)}

    compliance = None
    if pkg.has_module(Module.COMPLIANCE):
        compliance = compliance_engine.summary(compliance_engine.evaluate(db, org_id))

    finops = None
    if pkg.has_module(Module.FINOPS):
        finops = _finops_summary(db, org_id, scans)

    rem = db.execute(select(Remediation.status, Remediation.severity, Remediation.due_date).where(Remediation.organization_id == org_id)).all()
    open_rem = [r for r in rem if r.status in OPEN_REMEDIATION]
    since = datetime.now(UTC) - timedelta(days=30)
    recent = list(db.scalars(select(Scan).where(Scan.organization_id == org_id).order_by(Scan.created_at.desc()).limit(10)))
    resolved_30d = db.scalar(select(func.count()).select_from(Remediation).where(
        Remediation.organization_id == org_id, Remediation.resolved_at >= since)) or 0
    new_30d = db.scalar(select(func.count()).select_from(Remediation).where(
        Remediation.organization_id == org_id, Remediation.first_seen_at >= since)) or 0

    cloudops = None
    if pkg.has_module(Module.CLOUDOPS):
        cl = by_module.get(Module.CLOUDOPS, [])
        cloudops = {"clusters": sum(1 for a in accounts.values() if a.provider == Provider.KUBERNETES), "score": module_scores[Module.CLOUDOPS],
                    "open_findings": _sev_counts([f for f in findings if f.module == Module.CLOUDOPS]),
                    "health": [s.coverage.get("cluster") for s in cl if s.coverage and s.coverage.get("cluster")]}

    return {
        "organization": {"id": str(org_id), "name": auth.organization.name, "package": pkg.name},
        "modules": list(pkg.modules),
        "posture_score": overall_posture(module_scores),
        "module_scores": module_scores,
        "open_findings": _sev_counts(findings),
        "open_findings_by_module": {m: _sev_counts([f for f in findings if f.module == m]) for m in pkg.modules},
        "top_risks": _top([f for f in findings if f.module != Module.FINOPS]),
        "cloud": {"accounts": sum(1 for a in accounts.values() if a.provider != Provider.KUBERNETES), "score": module_scores[Module.CSPM],
                  "public_resources": db.scalar(select(func.count()).select_from(CloudResource).where(
                      CloudResource.organization_id == org_id, CloudResource.is_public.is_(True), CloudResource.deleted_at.is_(None))) or 0,
                  "open_findings": _sev_counts([f for f in findings if f.module == Module.CSPM])}
        if pkg.has_module(Module.CSPM) else None,
        "devsecops": {"projects": len(projects), "repositories": db.scalar(select(func.count()).select_from(Repository).where(
            Repository.organization_id == org_id)) or 0, "score": module_scores[Module.DEVSECOPS],
                      "open_findings": _sev_counts([f for f in findings if f.module == Module.DEVSECOPS])}
        if pkg.has_module(Module.DEVSECOPS) else None,
        "compliance": compliance,
        "finops": finops,
        "cloudops": cloudops,
        "remediation": {"open": len(open_rem), "overdue": sum(1 for r in open_rem if r.due_date and r.due_date < date.today()),
                        "by_severity": {s: sum(1 for r in open_rem if r.severity == s) for s in SEVS[:4]},
                        "new_30d": new_30d, "resolved_30d": resolved_30d},
        "history": _score_history(db, org_id, None),
        "recent_assessments": [scan_out(s, projects.get(s.project_id) if s.project_id else (accounts[s.account_id].name if s.account_id in accounts else None))
                               for s in recent],
        "data_sources": sorted({s.source for s in scans}),
        "demo_data": any(s.source == "DEMO" for s in scans) or auth.organization.is_demo,
        "usage": plan_usage(db, auth.organization),
    }


# --- Cloud security ----------------------------------------------------------------------------
@router.get("/cloud/overview")
def cloud_overview(auth: AuthContext = Depends(require_module(Module.CSPM)), db: Session = Depends(get_db)):
    scans = latest_scans(db, auth.org_id, Module.CSPM)
    findings = open_findings(db, scans)
    accounts, _ = _names(db, auth.org_id)
    categories = Counter(f.category for f in findings)
    coverage: dict[str, set] = defaultdict(set)
    for s in scans:
        for svc, state in ((s.coverage or {}).get("services") or {}).items():
            coverage[svc].add(state)
    return {
        "score": _avg(s.security_score for s in scans),
        "accounts": [{"id": str(a.id), "name": a.name, "provider": a.provider, "status": a.status, "mode": a.integration_mode,
                      "environment": a.environment, "last_assessed_at": a.last_assessed_at,
                      "score": next((s.security_score for s in scans if s.account_id == a.id), None)}
                     for a in accounts.values() if a.provider != Provider.KUBERNETES],
        "open_findings": _sev_counts(findings),
        "by_category": dict(categories.most_common()),
        "top_risks": _top(findings, 10),
        "coverage": {k: ("not_assessed" if "not_assessed" in v else "partial" if "partial" in v else "assessed") for k, v in coverage.items()},
        "history": _score_history(db, auth.org_id, Module.CSPM),
        "demo_data": any(s.source == "DEMO" for s in scans),
    }


# --- DevSecOps -------------------------------------------------------------------------------------
@router.get("/devsecops/overview")
def devsecops_overview(auth: AuthContext = Depends(require_module(Module.DEVSECOPS)), db: Session = Depends(get_db)):
    scans = latest_scans(db, auth.org_id, Module.DEVSECOPS)
    findings = open_findings(db, scans)
    _, projects = _names(db, auth.org_id)
    repos = list(db.scalars(select(Repository).where(Repository.organization_id == auth.org_id).order_by(Repository.full_name)))
    weekly: dict[str, Counter] = defaultdict(Counter)
    for s in db.scalars(select(Scan).where(Scan.organization_id == auth.org_id, Scan.module == Module.DEVSECOPS,
                                            Scan.status == ScanStatus.COMPLETED, Scan.created_at >= datetime.now(UTC) - timedelta(days=90))):
        week = (s.created_at.date() - timedelta(days=s.created_at.weekday())).isoformat()
        weekly[week].update({"CRITICAL": s.critical_count, "HIGH": s.high_count, "MEDIUM": s.medium_count, "LOW": s.low_count})
    return {
        "score": _avg(s.security_score for s in scans),
        "projects": [{"id": str(p), "name": n, "score": next((s.security_score for s in scans if s.project_id == p), None)} for p, n in projects.items()],
        "repositories": [{"id": str(r.id), "full_name": r.full_name, "provider": r.provider, "owner_name": r.owner_name,
                          "last_scan_id": str(r.last_scan_id) if r.last_scan_id else None, "last_scan_at": r.last_scan_at} for r in repos],
        "open_findings": _sev_counts(findings),
        "by_category": dict(Counter(f.category for f in findings).most_common()),
        "by_scanner": dict(Counter(f.scanner for f in findings).most_common()),
        "top_risks": _top(findings, 10),
        "severity_trend": [{"week": w, **dict(c)} for w, c in sorted(weekly.items())],
        "history": _score_history(db, auth.org_id, Module.DEVSECOPS),
    }


# --- CloudOps ---------------------------------------------------------------------------------------
@router.get("/cloudops/overview")
def cloudops_overview(auth: AuthContext = Depends(require_module(Module.CLOUDOPS)), db: Session = Depends(get_db)):
    scans = latest_scans(db, auth.org_id, Module.CLOUDOPS)
    findings = open_findings(db, scans)
    accounts, _ = _names(db, auth.org_id)
    clusters = []
    for a in accounts.values():
        if a.provider != Provider.KUBERNETES:
            continue
        s = next((x for x in scans if x.account_id == a.id and x.scan_type == "KUBERNETES_CLUSTER"), None)
        clusters.append({"id": str(a.id), "name": a.name, "status": a.status, "mode": a.integration_mode, "score": s.security_score if s else None,
                         "last_assessed_at": a.last_assessed_at, "cluster": (s.coverage or {}).get("cluster") if s else None,
                         "scan_id": str(s.id) if s else None})
    health = {}
    for s in scans:
        if s.scan_type != "KUBERNETES_CLUSTER":
            continue
        ev = [f for f in findings if f.scan_id == s.id]
        health[str(s.account_id)] = {
            "nodes_not_ready": sum(1 for f in ev if f.rule_id == "CG-K8S-OPS-001"),
            "failing_containers": sum(1 for f in ev if f.rule_id == "CG-K8S-OPS-003"),
            "restarting_containers": sum(1 for f in ev if f.rule_id == "CG-K8S-OPS-004"),
            "unavailable_workloads": sum(1 for f in ev if f.rule_id == "CG-K8S-OPS-008"),
            "missing_limits": sum(1 for f in ev if f.rule_id in ("CG-K8S-OPS-006", "CG-K8S-OPS-007")),
            "storage_issues": sum(1 for f in ev if f.rule_id == "CG-K8S-OPS-011"),
        }
    return {
        "score": _avg(s.security_score for s in scans), "clusters": clusters, "health": health, "open_findings": _sev_counts(findings),
        "terraform_drift": [{"account_id": str(s.account_id), "scan_id": str(s.id), **(s.coverage or {})} for s in scans if s.scan_type == "TERRAFORM_STATE"],
        "top_risks": _top(findings, 10), "history": _score_history(db, auth.org_id, Module.CLOUDOPS),
        "scope_note": "Point-in-time reliability assessment. CloudGuard is not a 24/7 monitoring, APM or SIEM system.",
        "demo_data": any(s.source == "DEMO" for s in scans),
    }


# --- FinOps -------------------------------------------------------------------------------------------
def _finops_summary(db: Session, org_id: uuid.UUID, scans: list[Scan] | None = None) -> dict:
    scans = scans if scans is not None else latest_scans(db, org_id, Module.FINOPS)
    fin_scans = [s for s in scans if s.module == Module.FINOPS]
    monthly = db.execute(select(CostRecord.period_start, func.sum(CostRecord.amount)).where(
        CostRecord.organization_id == org_id, CostRecord.granularity == "MONTHLY").group_by(CostRecord.period_start)
        .order_by(CostRecord.period_start)).all()
    forecast = sum(float(((s.coverage or {}).get("cost_summary") or {}).get("forecast_month_end") or 0) for s in fin_scans) or None
    savings = db.scalar(select(func.sum(Remediation.estimated_monthly_savings)).where(
        Remediation.organization_id == org_id, Remediation.module == Module.FINOPS, Remediation.status.in_(list(OPEN_REMEDIATION)))) or 0
    return {"monthly_totals": [{"month": p.isoformat(), "amount": round(float(a), 2)} for p, a in monthly][-12:],
            "forecast_month_end": round(forecast, 2) if forecast else None, "potential_monthly_savings": round(float(savings), 2),
            "currency": "USD"}


@router.get("/finops/overview")
def finops_overview(auth: AuthContext = Depends(require_module(Module.FINOPS)), db: Session = Depends(get_db)):
    org_id = auth.org_id
    scans = latest_scans(db, org_id, Module.FINOPS)
    accounts, _ = _names(db, org_id)
    summary = _finops_summary(db, org_id, scans)
    months = [m["month"] for m in summary["monthly_totals"]]
    current = date.today().replace(day=1).isoformat()
    complete = [m for m in months if m < current]
    last_complete = complete[-1] if complete else None
    by_service = []
    if last_complete:
        rows = db.execute(select(CostRecord.service, func.sum(CostRecord.amount)).where(
            CostRecord.organization_id == org_id, CostRecord.granularity == "MONTHLY",
            CostRecord.period_start == date.fromisoformat(last_complete)).group_by(CostRecord.service)).all()
        by_service = sorted(({"service": s, "amount": round(float(a), 2)} for s, a in rows), key=lambda r: -r["amount"])
    service_trend: dict[str, dict[str, float]] = defaultdict(dict)
    for svc, period, amount in db.execute(select(CostRecord.service, CostRecord.period_start, func.sum(CostRecord.amount)).where(
            CostRecord.organization_id == org_id, CostRecord.granularity == "MONTHLY").group_by(CostRecord.service, CostRecord.period_start)).all():
        service_trend[svc][period.isoformat()] = round(float(amount), 2)
    by_account = []
    for acc_id, amount in db.execute(select(CostRecord.account_id, func.sum(CostRecord.amount)).where(
            CostRecord.organization_id == org_id, CostRecord.granularity == "MONTHLY",
            CostRecord.period_start == (date.fromisoformat(last_complete) if last_complete else date.today())).group_by(CostRecord.account_id)).all():
        by_account.append({"account_id": str(acc_id), "name": accounts[acc_id].name if acc_id in accounts else "?", "amount": round(float(amount), 2)})
    daily = db.execute(select(CostRecord.period_start, func.sum(CostRecord.amount)).where(
        CostRecord.organization_id == org_id, CostRecord.granularity == "DAILY",
        CostRecord.period_start >= date.today() - timedelta(days=45)).group_by(CostRecord.period_start).order_by(CostRecord.period_start)).all()
    recs = list(db.scalars(select(Remediation).where(Remediation.organization_id == org_id, Remediation.module == Module.FINOPS,
                                                     Remediation.status.in_(list(OPEN_REMEDIATION)))
                           .order_by(Remediation.estimated_monthly_savings.desc().nulls_last()).limit(200)))
    mtd = sum(float(((s.coverage or {}).get("cost_summary") or {}).get("month_to_date") or 0) for s in scans)
    return {
        **summary,
        "month_to_date": round(mtd, 2),
        "last_complete_month": last_complete,
        "by_service": by_service,
        "service_trend": [{"service": s, "months": v} for s, v in sorted(service_trend.items(), key=lambda kv: -sum(kv[1].values()))[:12]],
        "by_account": by_account,
        "daily": [{"date": d.isoformat(), "amount": round(float(a), 2)} for d, a in daily],
        "budgets": _budget_status(db, org_id, summary, scans),
        "recommendations": [{"id": str(r.id), "rule_id": r.rule_id, "title": r.title, "severity": r.severity, "resource": r.resource,
                             "estimated_monthly_savings": float(r.estimated_monthly_savings) if r.estimated_monthly_savings is not None else None,
                             "status": r.status, "owner_name": r.owner_name, "latest_finding_id": str(r.latest_finding_id) if r.latest_finding_id else None}
                            for r in recs],
        "notes": ["Savings are estimates based on approximate on-demand list prices before discounts; they are not additive when "
                  "several recommendations apply to the same resource.",
                  "CloudGuard never stops, resizes or deletes resources. Apply recommendations through your own change process."],
        "demo_data": any(s.source == "DEMO" for s in scans),
    }


def _budget_status(db: Session, org_id: uuid.UUID, summary: dict, scans: list[Scan]) -> list[dict]:
    per_account = {s.account_id: (s.coverage or {}).get("cost_summary") or {} for s in scans}
    out = []
    for b in db.scalars(select(Budget).where(Budget.organization_id == org_id).order_by(Budget.name)):
        cs = [per_account.get(b.account_id, {})] if b.account_id else list(per_account.values())
        mtd = sum(float(c.get("month_to_date") or 0) for c in cs)
        fc = sum(float(c.get("forecast_month_end") or c.get("month_to_date") or 0) for c in cs)
        out.append({"id": str(b.id), "name": b.name, "account_id": str(b.account_id) if b.account_id else None,
                    "monthly_limit": float(b.monthly_limit), "alert_threshold_pct": b.alert_threshold_pct, "month_to_date": round(mtd, 2),
                    "forecast": round(fc, 2), "forecast_pct": round(100 * fc / float(b.monthly_limit)) if b.monthly_limit else None})
    return out


class BudgetIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    account_id: uuid.UUID | None = None
    monthly_limit: float = Field(gt=0, le=10_000_000)
    alert_threshold_pct: int = Field(default=80, ge=1, le=200)


class BudgetOut(BudgetIn):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID


@router.get("/finops/budgets", response_model=list[BudgetOut])
def list_budgets(auth: AuthContext = Depends(require_module(Module.FINOPS)), db: Session = Depends(get_db)):
    return list(db.scalars(select(Budget).where(Budget.organization_id == auth.org_id).order_by(Budget.name)))


@router.post("/finops/budgets", response_model=BudgetOut, status_code=status.HTTP_201_CREATED)
def create_budget(body: BudgetIn, request: Request, auth: AuthContext = Depends(require_module(Module.FINOPS, write=True)),
                  db: Session = Depends(get_db)):
    if body.account_id and db.scalar(select(CustomerAccount).where(CustomerAccount.id == body.account_id,
                                                                    CustomerAccount.organization_id == auth.org_id)) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Account not found")
    b = Budget(organization_id=auth.org_id, **body.model_dump())
    db.add(b)
    db.flush()
    audit.record(db, "budget.created", org_id=auth.org_id, user=auth.user, request=request, target_type="budget", target_id=b.id)
    db.commit()
    return b


@router.delete("/finops/budgets/{budget_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_budget(budget_id: uuid.UUID, request: Request, auth: AuthContext = Depends(require_module(Module.FINOPS, write=True)),
                  db: Session = Depends(get_db)):
    b = db.scalar(select(Budget).where(Budget.id == budget_id, Budget.organization_id == auth.org_id))
    if b is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Budget not found")
    db.delete(b)
    audit.record(db, "budget.deleted", org_id=auth.org_id, user=auth.user, request=request, target_type="budget", target_id=budget_id)
    db.commit()


__all__ = ["router", "Finding"]
