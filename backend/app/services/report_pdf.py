"""PDF audit report (ReportLab)."""

from __future__ import annotations

import io
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.models import Finding, Organization, Project, Scan
from app.models.enums import SEVERITY_ORDER
from app.scanners.profiles import get_profile
from app.schemas import ComparisonOut
from app.services.scoring import grade

SEVERITY_COLORS = {
    "CRITICAL": colors.HexColor("#b42318"),
    "HIGH": colors.HexColor("#d9480f"),
    "MEDIUM": colors.HexColor("#b7791f"),
    "LOW": colors.HexColor("#2b6cb0"),
    "INFO": colors.HexColor("#4a5568"),
}
CATEGORY_LABELS = {
    "DOCKERFILE": "Docker",
    "KUBERNETES": "Kubernetes",
    "TERRAFORM": "Terraform",
    "GITLAB_CI": "GitLab CI/CD",
    "GITHUB_ACTIONS": "GitHub Actions",
    "DEPENDENCIES": "Dependencies",
    "CONTAINER_IMAGE": "Container image",
    "UNKNOWN": "Other",
}
INK = colors.HexColor("#1a202c")
MUTED = colors.HexColor("#718096")
RULE = colors.HexColor("#e2e8f0")


def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=base["Title"], fontSize=24, leading=28, textColor=INK, spaceAfter=4),
        "subtitle": ParagraphStyle("st", parent=base["Normal"], fontSize=11, textColor=MUTED, spaceAfter=18),
        "h1": ParagraphStyle("h1", parent=base["Heading1"], fontSize=16, textColor=INK, spaceBefore=6, spaceAfter=8),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=12, textColor=INK, spaceBefore=10, spaceAfter=4),
        "body": ParagraphStyle("b", parent=base["Normal"], fontSize=9.5, leading=13, textColor=INK),
        "small": ParagraphStyle("s", parent=base["Normal"], fontSize=8, leading=10.5, textColor=MUTED),
        "label": ParagraphStyle("l", parent=base["Normal"], fontSize=8, leading=10, textColor=MUTED, fontName="Helvetica-Bold"),
        "score": ParagraphStyle("sc", parent=base["Normal"], fontSize=44, leading=48, alignment=TA_CENTER, fontName="Helvetica-Bold"),
        "center": ParagraphStyle("c", parent=base["Normal"], fontSize=10, alignment=TA_CENTER, textColor=MUTED),
        "code": ParagraphStyle("code", parent=base["Code"], fontSize=7.5, leading=9.5, backColor=colors.HexColor("#f7fafc"),
                               borderColor=RULE, borderWidth=0.5, borderPadding=4, textColor=INK),
    }


def _p(text: str | None, style, escape_text: bool = True) -> Paragraph:
    body = escape(text or "") if escape_text else (text or "")
    return Paragraph(body.replace("\n", "<br/>"), style)


def _score_color(score: int | None):
    if score is None:
        return MUTED
    if score >= 75:
        return colors.HexColor("#2f855a")
    if score >= 50:
        return colors.HexColor("#b7791f")
    return colors.HexColor("#b42318")


@dataclass
class Branding:
    """White-label settings: the consultancy's name, accent colour and logo replace CloudGuard's."""

    name: str
    color: str | None = None  # "#RRGGBB"
    logo: bytes | None = None  # PNG or JPEG


def _make_footer(label: str):
    def _footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, f"{label} — Confidential security assessment")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    return _footer


def _logo_flowable(data: bytes, max_w: float = 45 * mm, max_h: float = 16 * mm):
    img = Image(io.BytesIO(data))
    ratio = min(max_w / img.imageWidth, max_h / img.imageHeight, 1.0)
    img.drawWidth, img.drawHeight = img.imageWidth * ratio, img.imageHeight * ratio
    img.hAlign = "LEFT"
    return img


def build_report(
    *,
    scan: Scan,
    project: Project,
    organization: Organization,
    findings: list[Finding],
    comparison: ComparisonOut | None,
    branding: Branding | None = None,
    client_name: str | None = None,
    profile: str | None = None,
) -> bytes:
    """Objects are duck-typed: ORM rows (API) or simple namespaces (CLI) both work."""
    s = _styles()
    prof = get_profile(profile or getattr(scan, "profile", None))
    if branding and branding.color:
        try:
            s["title"].textColor = colors.HexColor(branding.color)
        except ValueError:
            pass
    author = branding.name if branding else "CloudGuard Auditor"
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
        title=f"{prof.report_title} — {project.name}", author=author,
    )
    story: list = []
    generated = datetime.now(UTC).strftime("%d %b %Y %H:%M UTC")

    # --- cover / executive summary ---------------------------------------------
    if branding and branding.logo:
        try:
            story += [_logo_flowable(branding.logo), Spacer(1, 8)]
        except Exception:  # noqa: BLE001, S110 - a broken logo must never break the report
            pass
    story.append(_p(prof.report_title, s["title"]))
    if branding:
        who = f"Prepared for {client_name or organization.name} by {branding.name}"
    else:
        who = f"{client_name or organization.name}"
    story.append(_p(f"{who} · Project: {project.name} · Generated {generated}", s["subtitle"]))

    score = scan.security_score
    score_style = ParagraphStyle("sc2", parent=s["score"], textColor=_score_color(score))
    score_cell = [Paragraph(str(score) if score is not None else "–", score_style), _p(f"Security score / 100 · Grade {grade(score)}", s["center"])]
    counts = [
        ("Critical", scan.critical_count, "CRITICAL"), ("High", scan.high_count, "HIGH"), ("Medium", scan.medium_count, "MEDIUM"),
        ("Low", scan.low_count, "LOW"), ("Info", scan.info_count, "INFO"),
    ]
    sev_table = Table(
        [[label for label, _, _ in counts], [str(n) for _, n, _ in counts]],
        colWidths=[22 * mm] * 5,
    )
    sev_style = [
        ("FONT", (0, 0), (-1, 0), "Helvetica", 8),
        ("TEXTCOLOR", (0, 0), (-1, 0), MUTED),
        ("FONT", (0, 1), (-1, 1), "Helvetica-Bold", 18),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 1), (-1, 1), 6),
        ("LINEBELOW", (0, 0), (-1, 0), 0.5, RULE),
    ]
    for i, (_, _, key) in enumerate(counts):
        sev_style.append(("TEXTCOLOR", (i, 1), (i, 1), SEVERITY_COLORS[key]))
    sev_table.setStyle(TableStyle(sev_style))
    summary = Table([[score_cell, sev_table]], colWidths=[55 * mm, 119 * mm])
    summary.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("BOX", (0, 0), (-1, -1), 0.5, RULE),
                                 ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10)]))
    story += [summary, Spacer(1, 10)]

    open_crit_high = scan.critical_count + scan.high_count
    if open_crit_high:
        verdict = (
            f"The assessment identified {scan.total_findings} findings, of which {open_crit_high} are critical or high "
            "severity. These should be remediated before the affected configuration is deployed to production."
        )
    elif scan.total_findings:
        verdict = f"No critical or high severity issues were found. {scan.total_findings} lower-severity improvements are recommended."
    else:
        verdict = "No security issues were identified in the assessed configuration."
    story.append(_p(verdict, s["body"]))
    story.append(Spacer(1, 8))

    if comparison and comparison.previous_scan_id:
        delta = comparison.score_delta
        trend = "unchanged" if not delta else (f"improved by {delta}" if delta > 0 else f"declined by {abs(delta)}")
        story.append(_p(
            f"Compared with the previous assessment of this project the score {trend} points: "
            f"{len(comparison.new)} new findings, {len(comparison.resolved)} resolved, {comparison.unchanged_count} unchanged.",
            s["body"],
        ))
        story.append(Spacer(1, 8))

    # --- breakdown by module ---------------------------------------------------
    story.append(_p("Findings by module", s["h2"]))
    by_cat: dict[str, Counter] = {}
    for f in findings:
        by_cat.setdefault(f.category, Counter())[f.severity] += 1
    rows = [["Module"] + [x.title() for x in SEVERITY_ORDER] + ["Total"]]
    for cat, c in sorted(by_cat.items()):
        rows.append([CATEGORY_LABELS.get(cat, cat)] + [str(c.get(x, 0)) for x in SEVERITY_ORDER] + [str(sum(c.values()))])
    if len(rows) == 1:
        rows.append(["—"] + ["0"] * 6)
    t = Table(rows, colWidths=[44 * mm] + [20 * mm] * 6)
    t.setStyle(TableStyle([
        ("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8.5), ("FONT", (0, 1), (-1, -1), "Helvetica", 8.5),
        ("TEXTCOLOR", (0, 0), (-1, 0), MUTED), ("LINEBELOW", (0, 0), (-1, 0), 0.5, RULE),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7fafc")]),
    ]))
    story += [t, Spacer(1, 10)]

    # --- scope ----------------------------------------------------------------------
    story.append(_p("Scope", s["h2"]))
    story.append(_p(f"Assessment profile: {prof.name}. Intended for: {prof.audience}.", s["body"]))
    story.append(Spacer(1, 4))
    story.append(_p("<b>Covered</b>", s["body"], escape_text=False))
    story += [_p(f"• {item}", s["body"]) for item in prof.covers]
    story.append(Spacer(1, 4))
    story.append(_p("<b>Not covered by this assessment</b>", s["body"], escape_text=False))
    story += [_p(f"• {item}", s["body"]) for item in prof.not_covered]
    story.append(Spacer(1, 8))
    in_scope = [a for a in scan.artifacts if a.kind in prof.kinds]
    scope_rows = [["File", "Type", "SHA-256"]] + [
        [_p(a.original_name, s["body"]), CATEGORY_LABELS.get(a.kind, a.kind), _p((a.sha256[:16] + "…") if a.sha256 else "—", s["small"])]
        for a in in_scope
    ]
    st = Table(scope_rows, colWidths=[85 * mm, 35 * mm, 54 * mm])
    st.setStyle(TableStyle([("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8.5), ("TEXTCOLOR", (0, 0), (-1, 0), MUTED),
                            ("LINEBELOW", (0, 0), (-1, 0), 0.5, RULE), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [st, Spacer(1, 6)]
    excluded = len(scan.artifacts) - len(in_scope)
    if excluded:
        story.append(_p(f"{excluded} supplied file(s) are outside the {prof.name} profile and were not assessed.", s["small"]))
    engines = ", ".join(
        f"{r.scanner_name}{' ' + r.scanner_version if r.scanner_version else ''} ({r.status.lower()})" for r in scan.scanner_runs
    )
    story.append(_p(f"Scanning engines: {engines}", s["small"]))

    # --- detailed findings ---------------------------------------------------------
    story.append(PageBreak())
    story.append(_p("Detailed findings", s["h1"]))
    if not findings:
        story.append(_p("No findings.", s["body"]))
    for idx, f in enumerate(findings, start=1):
        color = SEVERITY_COLORS.get(f.severity, MUTED)
        head = Paragraph(
            f'<font color="#{color.hexval()[2:]}"><b>{escape(f.severity)}</b></font>&nbsp;&nbsp;<b>{idx}. {escape(f.title)}</b>',
            s["body"],
        )
        location = f.file_path or "—"
        if f.line_number:
            location += f":{f.line_number}"
        meta = f"{CATEGORY_LABELS.get(f.category, f.category)} · {location} · {f.rule_id} ({f.scanner})"
        if f.resource:
            meta += f" · {f.resource}"
        if f.compliance:
            meta += f" · {f.compliance}"
        block = [head, _p(meta, s["small"]), Spacer(1, 3)]
        if f.description:
            block += [_p(f.description, s["body"]), Spacer(1, 3)]
        if f.evidence:
            block += [_p("EVIDENCE", s["label"]), Preformatted(f.evidence[:800], s["code"]), Spacer(1, 3)]
        if f.remediation:
            block += [_p("REMEDIATION", s["label"]), _p(f.remediation, s["body"]), Spacer(1, 3)]
        if f.fix_snippet:
            block += [_p("SUGGESTED CONFIGURATION", s["label"]), Preformatted(f.fix_snippet[:1500], s["code"])]
        if f.reference_url:
            block += [_p(f"Reference: {f.reference_url}", s["small"])]
        block.append(Spacer(1, 6))
        line = Table([[""]], colWidths=[174 * mm], rowHeights=[0.5])
        line.setStyle(TableStyle([("LINEABOVE", (0, 0), (-1, -1), 0.5, RULE)]))
        block.append(line)
        block.append(Spacer(1, 6))
        story.append(KeepTogether(block[:6]))
        story.extend(block[6:])

    story.append(Spacer(1, 12))
    story.append(_p(
        "This report is an automated assessment of the configuration files supplied. It does not test running systems and "
        "is not a certification of compliance with any standard. CIS and OWASP references indicate related controls only.",
        s["small"],
    ))
    footer = _make_footer(author)
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
