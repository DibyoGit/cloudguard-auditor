"""Executive report generation and scheduling helpers."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta

from sqlalchemy.orm import Session

from app.core.plans import limits_for
from app.models import ExecutiveReport, Organization
from app.models.enums import Frequency
from app.services import executive_report
from app.services.notifications import send_email
from app.services.pipeline import record_evidence
from app.services.report_pdf import Branding
from app.services.storage import get_storage


def previous_month(today: date | None = None) -> tuple[date, date]:
    today = today or date.today()
    end = today.replace(day=1) - timedelta(days=1)
    return end.replace(day=1), end


def branding_for(org: Organization) -> Branding | None:
    if not limits_for(org.plan).white_label or not (org.brand_name or org.brand_logo_key):
        return None
    logo = None
    if org.brand_logo_key and get_storage().exists(org.brand_logo_key):
        logo = get_storage().read(org.brand_logo_key)
    return Branding(name=org.brand_name or org.name, color=org.brand_color, logo=logo)


def generate(db: Session, org: Organization, period_start: date, period_end: date, user_id: uuid.UUID | None = None,
             email_to: list[str] | None = None) -> ExecutiveReport:
    data = executive_report.collect(db, org, period_start, period_end)
    pdf = executive_report.build_pdf(data, branding_for(org))
    key = f"{org.id}/reports/executive-{period_start:%Y%m%d}-{uuid.uuid4().hex[:8]}.pdf"
    get_storage().save(key, pdf)
    summary = executive_report.summary_dict(data)
    row = ExecutiveReport(organization_id=org.id, period_start=period_start, period_end=period_end, storage_key=key, summary=summary,
                          created_by_id=user_id)
    db.add(row)
    db.flush()
    record_evidence(db, org.id, "platform.risk_assessment", "Periodic risk assessment report",
                    {"report_id": str(row.id), "period_start": period_start.isoformat(), "period_end": period_end.isoformat(), **summary})
    for to in email_to or []:
        send_email(db, to=to, org_id=org.id, kind="executive_report",
                   subject=f"CloudGuard executive report {period_start:%B %Y} - {org.name}",
                   body=(f"Attached is the executive security and cloud report for {org.name} ({period_start} to {period_end}).\n\n"
                         f"Posture score: {summary['posture']}; open critical: {summary['open_critical']}; "
                         f"resolved this period: {summary['resolved']}."),
                   attachments=[(f"cloudguard-executive-{period_start:%Y-%m}.pdf", pdf, "application/pdf")])
    return row


def next_run(frequency: str, after: datetime | None = None) -> datetime:
    """Next 06:00 UTC slot: daily, Mondays (weekly) or the 1st of the month (monthly)."""
    after = after or datetime.now(UTC)
    base = after.replace(hour=6, minute=0, second=0, microsecond=0)
    if frequency == Frequency.DAILY:
        return base + timedelta(days=1) if base <= after else base
    if frequency == Frequency.WEEKLY:
        days = (7 - base.weekday()) % 7
        candidate = base + timedelta(days=days)
        return candidate + timedelta(days=7) if candidate <= after else candidate
    candidate = base.replace(day=1)
    if candidate <= after:
        candidate = (candidate + timedelta(days=32)).replace(day=1)
    return candidate
