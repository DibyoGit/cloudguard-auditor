"""Monthly executive report (PDF) across all purchased modules.

Written for CTOs, founders and management: plain-language summary first, technical detail
in the appendix. Every figure is computed from stored assessments; demo data is labelled
on the cover and in the footer.
"""

from __future__ import annotations

import io
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.compliance import engine as compliance_engine
from app.compliance.soc2 import DISCLAIMER
from app.core.plans import limits_for
from app.models import CostRecord, CustomerAccount, Organization, Project, Remediation, Scan
from app.models.enums import OPEN_REMEDIATION, Module, ScanStatus
from app.services.posture import latest_scans, open_findings
from app.services.report_pdf import RULE, SEVERITY_COLORS, Branding, _logo_flowable, _p, _score_color, _styles
from app.services.risk import overall_posture
from app.services.scoring import grade

MODULE_LABELS = {
    Module.CSPM: "Cloud security posture (AWS, GCP, Kubernetes)",
    Module.DEVSECOPS: "DevSecOps (code, pipelines, containers)",
    Module.COMPLIANCE: "SOC 2 technical readiness",
    Module.FINOPS: "Cloud cost (FinOps)",
    Module.CLOUDOPS: "Infrastructure reliability (CloudOps)",
}


@dataclass
class ReportData:
    org: Organization
    period_start: date
    period_end: date
    modules: list[str]
    posture: int | None
    posture_prev: int | None
    module_scores: dict
    findings: list
    new_items: list
    resolved_items: list
    open_items: list
    compliance: dict | None
    controls: list
    cost_months: list[tuple[str, float]]
    top_services: list[tuple[str, float]]
    savings: float
    cloudops: list[Scan]
    sources: set[str]
    coverage_gaps: list[str]
    names: dict


def _avg(vals) -> int | None:
    vals = [v for v in vals if v is not None]
    return round(sum(vals) / len(vals)) if vals else None


def _scores_at(db: Session, org_id, at: datetime) -> dict:
    latest: dict = {}
    for s in db.scalars(select(Scan).where(Scan.organization_id == org_id, Scan.status == ScanStatus.COMPLETED,
                                           Scan.security_score.is_not(None), Scan.created_at <= at).order_by(Scan.created_at)):
        latest[(s.module, s.account_id, s.project_id, s.scan_type)] = s
    by_mod: dict[str, list] = {}
    for s in latest.values():
        by_mod.setdefault(s.module, []).append(s.security_score)
    return {m: _avg(v) for m, v in by_mod.items()}


def collect(db: Session, org: Organization, period_start: date, period_end: date) -> ReportData:
    pkg = limits_for(org.plan)
    start_dt = datetime.combine(period_start, time.min, tzinfo=UTC)
    end_dt = datetime.combine(period_end, time.max, tzinfo=UTC)
    scans = [s for s in latest_scans(db, org.id) if s.module in pkg.modules]
    findings = [f for f in open_findings(db, scans)]
    module_scores = {m: _avg(s.security_score for s in scans if s.module == m) for m in (Module.CSPM, Module.DEVSECOPS, Module.CLOUDOPS)
                     if m in pkg.modules}
    prev = _scores_at(db, org.id, start_dt)
    rem = list(db.scalars(select(Remediation).where(Remediation.organization_id == org.id)))
    names = {f"project:{p.id}": p.name for p in db.scalars(select(Project).where(Project.organization_id == org.id))}
    names.update({f"account:{a.id}": a.name for a in db.scalars(select(CustomerAccount).where(CustomerAccount.organization_id == org.id))})

    def _in(dt):
        if dt is None:
            return False
        dt = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        return start_dt <= dt <= end_dt

    compliance, controls = None, []
    if Module.COMPLIANCE in pkg.modules:
        controls = compliance_engine.evaluate(db, org.id)
        compliance = compliance_engine.summary(controls)
    cost_months, top_services, savings = [], [], 0.0
    if Module.FINOPS in pkg.modules:
        monthly: dict[str, float] = {}
        by_service: Counter = Counter()
        last_month = (period_end.replace(day=1) - timedelta(days=1)).replace(day=1) if period_end.day < 28 else period_end.replace(day=1)
        for c in db.scalars(select(CostRecord).where(CostRecord.organization_id == org.id, CostRecord.granularity == "MONTHLY")):
            monthly[c.period_start.isoformat()[:7]] = monthly.get(c.period_start.isoformat()[:7], 0) + float(c.amount)
            if c.period_start == last_month:
                by_service[c.service] += float(c.amount)
        cost_months = sorted(monthly.items())[-6:]
        top_services = by_service.most_common(6)
        savings = sum(float(r.estimated_monthly_savings or 0) for r in rem if r.module == Module.FINOPS and r.status in OPEN_REMEDIATION)
    gaps = []
    for s in scans:
        for svc, state in ((s.coverage or {}).get("services") or {}).items():
            if state != "assessed":
                gaps.append(f"{names.get(f'account:{s.account_id}', 'account')}: {svc} ({state.replace('_', ' ')})")
    return ReportData(
        org=org, period_start=period_start, period_end=period_end, modules=list(pkg.modules),
        posture=overall_posture(module_scores), posture_prev=overall_posture({m: v for m, v in prev.items() if m in module_scores}),
        module_scores=module_scores, findings=findings,
        new_items=[r for r in rem if _in(r.first_seen_at) and r.module in pkg.modules],
        resolved_items=[r for r in rem if _in(r.resolved_at) and r.module in pkg.modules],
        open_items=[r for r in rem if r.status in OPEN_REMEDIATION and r.module in pkg.modules],
        compliance=compliance, controls=controls, cost_months=cost_months, top_services=top_services, savings=savings,
        cloudops=[s for s in scans if s.module == Module.CLOUDOPS], sources={s.source for s in scans}, coverage_gaps=sorted(set(gaps))[:20],
        names=names,
    )


def _table(rows, widths, header=True, zebra=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("FONTSIZE", (0, 0), (-1, -1), 8.5), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE),
             ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    if header:
        style += [("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9"))]
    t.setStyle(TableStyle(style))
    return t


def _key_messages(d: ReportData) -> list[str]:
    msgs = []
    crit = sum(1 for f in d.findings if f.severity == "CRITICAL" and f.module != Module.FINOPS)
    high = sum(1 for f in d.findings if f.severity == "HIGH" and f.module != Module.FINOPS)
    if d.posture is not None:
        trend = ""
        if d.posture_prev is not None and d.posture_prev != d.posture:
            trend = f", {'up' if d.posture > d.posture_prev else 'down'} from {d.posture_prev} at the start of the period"
        msgs.append(f"Overall security posture is <b>{d.posture}/100 (grade {grade(d.posture)})</b>{trend}.")
    if crit or high:
        msgs.append(f"<b>{crit} critical</b> and <b>{high} high</b> severity issues are open. Critical issues are typically exploitable "
                    "from the internet or give full control of an account, and should be fixed within days.")
    else:
        msgs.append("No critical or high severity security issues are open.")
    msgs.append(f"{len(d.resolved_items)} issues were fixed and verified during the period; {len(d.new_items)} new issues were found.")
    overdue = sum(1 for r in d.open_items if r.due_date and r.due_date < date.today())
    if overdue:
        msgs.append(f"{overdue} remediation action{'' if overdue == 1 else 's'} {'is' if overdue == 1 else 'are'} past {'its' if overdue == 1 else 'their'} due date.")
    if d.compliance:
        msgs.append(f"SOC 2 technical readiness indicator: <b>{d.compliance['readiness_pct']}%</b> "
                    f"({d.compliance['status_counts'].get('COMPLIANT', 0)} of {d.compliance['controls']} controls fully met; "
                    f"{len(d.compliance['missing_evidence'])} evidence items missing).")
    complete = [(m, v) for m, v in d.cost_months if m < date.today().strftime("%Y-%m")]
    if complete:
        last_m, last_v = complete[-1]
        msgs.append(f"Cloud spend was ${last_v:,.0f} in {last_m}. Identified potential savings: <b>${d.savings:,.0f}/month</b> (estimate).")
    return msgs


def build_pdf(d: ReportData, branding: Branding | None = None) -> bytes:
    s = _styles()
    demo = "DEMO" in d.sources or d.org.is_demo
    label = (branding.name if branding else "CloudGuard") + (" — DEMO DATA" if demo else "")
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
                            title=f"Executive security & cloud report — {d.org.name}", author=branding.name if branding else "CloudGuard")
    if branding and branding.color:
        try:
            s["title"].textColor = colors.HexColor(branding.color)
        except ValueError:
            pass
    story: list = []
    if branding and branding.logo:
        try:
            story += [_logo_flowable(branding.logo), Spacer(1, 8)]
        except Exception:  # noqa: BLE001, S110 - a broken logo must never break the report
            pass
    story += [_p("Executive Security & Cloud Report", s["title"]),
              _p(f"{d.org.name} · {d.period_start:%d %b %Y} – {d.period_end:%d %b %Y} · prepared by {branding.name if branding else 'CloudGuard'}",
                 s["subtitle"])]
    if demo:
        story.append(_p("<b>DEMO DATA.</b> This report was generated from synthetic demonstration data, not from a customer environment.",
                        s["body"], escape_text=False))
        story.append(Spacer(1, 6))

    score_cell = [_p(str(d.posture) if d.posture is not None else "–", s["score"]), _p(f"Posture score · grade {grade(d.posture)}", s["center"])]
    s["score"].textColor = _score_color(d.posture)
    msgs = [_p("• " + m, s["body"], escape_text=False) for m in _key_messages(d)]
    t = Table([[score_cell, msgs]], colWidths=[45 * mm, 129 * mm])
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("BOX", (0, 0), (0, 0), 0.5, RULE)]))
    story += [_p("Summary", s["h1"]), t, Spacer(1, 10)]

    rows = [["Area", "Score", "Open critical / high", "Comment"]]
    for m in d.modules:
        mf = [f for f in d.findings if f.module == m]
        ch = f"{sum(1 for f in mf if f.severity == 'CRITICAL')} / {sum(1 for f in mf if f.severity == 'HIGH')}"
        if m == Module.COMPLIANCE:
            rows.append([MODULE_LABELS[m], f"{d.compliance['readiness_pct']}%" if d.compliance else "–", "–", "readiness indicator, not certification"])
        elif m == Module.FINOPS:
            rows.append([MODULE_LABELS[m], "–", "–", f"${d.savings:,.0f}/month potential savings"])
        else:
            score = d.module_scores.get(m)
            rows.append([MODULE_LABELS[m], f"{score} ({grade(score)})" if score is not None else "not assessed", ch,
                         "" if score is not None else "no assessment in this period"])
    story += [_p("Scorecard", s["h2"]), _table(rows, [62 * mm, 28 * mm, 32 * mm, 52 * mm])]

    top = sorted([f for f in d.findings if f.module != Module.FINOPS and f.severity in ("CRITICAL", "HIGH")], key=lambda f: -(f.risk_score or 0))[:8]
    story += [_p("Top risks and what to do", s["h1"])]
    if not top:
        story.append(_p("No critical or high severity issues are open.", s["body"]))
    for f in top:
        why = (f.description or "").split(". ")[0].rstrip(".")
        action = (f.remediation or "").split(". ")[0].rstrip(".")
        block = [_p(f'<font color="{SEVERITY_COLORS[f.severity].hexval().replace("0x", "#")}"><b>{f.severity}</b></font> · '
                    f"<b>{escape(f.title)}</b>", s["body"], escape_text=False)]
        if why:
            block.append(_p(f"Why it matters: {why}.", s["small"]))
        if action:
            block.append(_p(f"Action: {action}.", s["small"]))
        story += [KeepTogether(block), Spacer(1, 5)]

    story += [_p("Progress this period", s["h1"])]
    mods = sorted({r.module for r in d.new_items + d.resolved_items + d.open_items})
    rows = [["Module", "New", "Resolved", "Open", "Overdue"]]
    for m in mods:
        rows.append([MODULE_LABELS.get(m, m), sum(1 for r in d.new_items if r.module == m), sum(1 for r in d.resolved_items if r.module == m),
                     sum(1 for r in d.open_items if r.module == m),
                     sum(1 for r in d.open_items if r.module == m and r.due_date and r.due_date < date.today())])
    story.append(_table(rows, [70 * mm, 25 * mm, 25 * mm, 25 * mm, 25 * mm]))
    if d.resolved_items:
        story += [_p("Fixed and verified", s["h2"])] + [_p(f"✓ {escape(r.title)}", s["small"]) for r in d.resolved_items[:12]]
    owned = sorted([r for r in d.open_items if r.severity in ("CRITICAL", "HIGH")], key=lambda r: -(r.risk_score or 0))[:12]
    if owned:
        story += [_p("Outstanding priority actions", s["h2"]),
                  _table([["Severity", "Action", "Owner", "Due"]] + [[r.severity, _p(r.title, s["small"]), r.owner_name or "unassigned",
                                                                         r.due_date.isoformat() if r.due_date else "–"] for r in owned],
                         [20 * mm, 104 * mm, 30 * mm, 20 * mm])]

    if Module.FINOPS in d.modules:
        story += [_p("Cloud cost", s["h1"])]
        if d.cost_months:
            story.append(_table([["Month", "Spend (USD)"]] + [[m, f"${v:,.2f}"] for m, v in d.cost_months], [40 * mm, 40 * mm]))
            if d.top_services:
                story += [_p("Largest services (last complete month)", s["h2"]),
                          _table([["Service", "USD"]] + [[svc, f"${v:,.2f}"] for svc, v in d.top_services], [110 * mm, 40 * mm])]
            recs = sorted([r for r in d.open_items if r.module == Module.FINOPS], key=lambda r: -float(r.estimated_monthly_savings or 0))[:10]
            if recs:
                story += [_p("Savings opportunities (require your approval; CloudGuard never changes resources)", s["h2"]),
                          _table([["Recommendation", "Est. saving / month"]] + [
                              [_p(r.title, s["small"]), f"${float(r.estimated_monthly_savings):,.0f}" if r.estimated_monthly_savings else "–"]
                              for r in recs], [130 * mm, 40 * mm])]
            story.append(_p("Savings are estimates from on-demand list prices before discounts.", s["small"]))
        else:
            story.append(_p("No cost data was collected in this period.", s["body"]))

    if d.compliance:
        story += [PageBreak(), _p("SOC 2 technical readiness", s["h1"]), _p(DISCLAIMER, s["small"]), Spacer(1, 6),
                  _table([["Control", "Title", "Status", "Owner"]] + [[c.id, _p(c.title, s["small"]), c.status.replace("_", " ").title(),
                                                                       c.owner_name or "–"] for c in d.controls],
                         [18 * mm, 92 * mm, 38 * mm, 26 * mm])]
        if d.compliance["missing_evidence"]:
            story += [_p("Missing evidence", s["h2"]), _p(", ".join(d.compliance["missing_evidence"]), s["small"])]

    if Module.CLOUDOPS in d.modules and d.cloudops:
        story += [_p("Infrastructure reliability", s["h1"])]
        for sc in d.cloudops:
            cl = (sc.coverage or {}).get("cluster") or {}
            story.append(_p(f"<b>{escape(str(cl.get('name') or d.names.get(f'account:{sc.account_id}', 'cluster')))}</b> "
                            f"(Kubernetes {escape(str(cl.get('version') or '?'))}): score {sc.security_score}, "
                            f"{sc.critical_count + sc.high_count} critical/high reliability findings.", s["body"], escape_text=False))
        story.append(_p("Point-in-time assessment; not a replacement for continuous monitoring and alerting.", s["small"]))

    story += [PageBreak(), _p("Appendix A — Technical findings", s["h1"])]
    for f in sorted([f for f in d.findings if f.severity in ("CRITICAL", "HIGH", "MEDIUM")], key=lambda f: -(f.risk_score or 0))[:40]:
        story.append(KeepTogether([
            _p(f"<b>[{f.severity}] {escape(f.title)}</b> · {escape(f.rule_id)} · risk {f.risk_score}", s["body"], escape_text=False),
            _p(f"Resource: {f.resource or f.file_path or '–'}", s["small"]),
            _p(f"Remediation: {f.remediation or '–'}", s["small"]),
            Spacer(1, 4),
        ]))
    story += [_p("Appendix B — Scope and method", s["h1"]),
              _p("Data sources: " + ", ".join(sorted(d.sources)) + ". Assessments are read-only. Scores: 100 minus weighted, capped "
                 "penalties per severity; the overall posture is a weighted mean of cloud (40%), DevSecOps (35%) and CloudOps (25%) scores "
                 "where assessed. Automated checks cannot detect every issue and do not replace penetration testing or an audit.", s["small"])]
    if d.coverage_gaps:
        story += [_p("Not assessed (missing permissions or services not visible):", s["small"])] + [_p("– " + g, s["small"]) for g in d.coverage_gaps]

    def _footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#718096"))
        canvas.drawString(18 * mm, 10 * mm, f"{label} — Confidential")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc_.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()


def summary_dict(d: ReportData) -> dict:
    return {"posture": d.posture, "posture_prev": d.posture_prev, "module_scores": d.module_scores,
            "open_critical": sum(1 for f in d.findings if f.severity == "CRITICAL"), "open_high": sum(1 for f in d.findings if f.severity == "HIGH"),
            "new": len(d.new_items), "resolved": len(d.resolved_items), "open_actions": len(d.open_items),
            "compliance_readiness": d.compliance["readiness_pct"] if d.compliance else None, "potential_savings": round(d.savings, 2),
            "demo": "DEMO" in d.sources or d.org.is_demo}
