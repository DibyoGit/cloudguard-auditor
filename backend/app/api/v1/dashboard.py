from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, get_auth
from app.db import get_db
from app.models import Finding, Scan
from app.models.enums import FindingStatus, ScanStatus
from app.schemas import DashboardOut, SeverityCounts, TrendPoint
from app.services.scan_service import plan_usage, scan_out

router = APIRouter(tags=["dashboard"])


@router.get("/dashboard", response_model=DashboardOut)
def dashboard(auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    org_id = auth.org_id
    projects = {p.id: p.name for p in repo.list_projects(db, org_id)}
    scan_count = db.scalar(select(func.count()).select_from(Scan).where(Scan.organization_id == org_id, Scan.module == "devsecops")) or 0

    # latest completed scan per project = current posture
    completed = list(
        db.scalars(
            select(Scan)
            .where(Scan.organization_id == org_id, Scan.status == ScanStatus.COMPLETED, Scan.module == "devsecops")
            .order_by(Scan.created_at.desc())
            .limit(500)
        )
    )
    latest_by_project: dict = {}
    for s in completed:
        latest_by_project.setdefault(s.project_id, s)
    latest = list(latest_by_project.values())
    scores = [s.security_score for s in latest if s.security_score is not None]

    open_counts = SeverityCounts()
    rule_counter: Counter = Counter()
    titles: dict[str, str] = {}
    if latest:
        rows = db.execute(
            select(Finding.severity, Finding.rule_id, Finding.title).where(
                Finding.scan_id.in_([s.id for s in latest]), Finding.status == FindingStatus.OPEN
            )
        ).all()
        for severity, rule_id, title in rows:
            setattr(open_counts, severity, getattr(open_counts, severity) + 1)
            rule_counter[(rule_id, severity)] += 1
            titles.setdefault(rule_id, title)

    trend = [
        TrendPoint(scan_id=s.id, created_at=s.created_at, score=s.security_score, project_name=projects.get(s.project_id))
        for s in reversed(completed[:30])
    ]
    recent = [scan_out(s, projects.get(s.project_id)) for s in repo.list_scans(db, org_id, limit=8, module="devsecops")]
    top_rules = [
        {"rule_id": rid, "severity": sev, "title": titles.get(rid, rid), "count": n}
        for (rid, sev), n in rule_counter.most_common(8)
    ]
    return DashboardOut(
        project_count=len(projects),
        scan_count=scan_count,
        average_score=round(sum(scores) / len(scores)) if scores else None,
        open_findings=open_counts,
        recent_scans=recent,
        trend=trend,
        top_rules=top_rules,
        usage=plan_usage(db, auth.organization),
    )

