"""Scheduler: runs due assessment schedules, monthly executive reports and the daily retention purge.

    python -m app.workers.scheduler          (SCHEDULER_MODE=external, recommended; one instance)

or SCHEDULER_MODE=inline to run it as a thread inside a single API instance (development).
Each schedule is claimed with a compare-and-set update of next_run_at, so running two
schedulers by mistake does not execute a schedule twice.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import UTC, date, datetime

from sqlalchemy import select, update

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db import system_session
from app.models import CustomerAccount, Membership, Organization, Schedule, User
from app.models.enums import MembershipRole, OrgStatus, ScheduleKind
from app.services import audit, reports
from app.services.assessment_service import start_assessment
from app.services.retention import purge_expired

log = logging.getLogger("cloudguard.scheduler")
_last_purge: date | None = None


def _claim(db, row: Schedule) -> bool:
    new_next = reports.next_run(row.frequency, datetime.now(UTC))
    res = db.execute(update(Schedule).where(Schedule.id == row.id, Schedule.next_run_at == row.next_run_at)
                     .values(next_run_at=new_next, last_run_at=datetime.now(UTC)))
    db.commit()
    return res.rowcount == 1


def run_schedule(db, row: Schedule) -> str:
    org = db.get(Organization, row.organization_id)
    if org is None or org.status == OrgStatus.SUSPENDED:
        return "skipped: organization inactive"
    if row.kind == ScheduleKind.ASSESSMENT:
        acc = db.get(CustomerAccount, row.account_id) if row.account_id else None
        if acc is None:
            return "skipped: account missing"
        scans = start_assessment(db, org, acc)
        return f"queued {len(scans)} assessment(s)"
    start, end = reports.previous_month()
    recipients = list(row.recipients or [])
    if not recipients:
        recipients = list(db.scalars(select(User.email).join(Membership, Membership.user_id == User.id).where(
            Membership.organization_id == org.id, Membership.role.in_([MembershipRole.OWNER, MembershipRole.ADMIN]), User.is_active.is_(True))))
    report = reports.generate(db, org, start, end, None, email_to=recipients)
    audit.record(db, "report.scheduled", org_id=org.id, actor_type="SYSTEM", actor_label="scheduler", target_type="executive_report",
                 target_id=report.id)
    db.commit()
    return f"report generated, sent to {len(recipients)} recipient(s)"


def tick() -> int:
    global _last_purge
    ran = 0
    with system_session() as db:
        due = list(db.scalars(select(Schedule).where(Schedule.enabled.is_(True), Schedule.next_run_at <= datetime.now(UTC))
                              .order_by(Schedule.next_run_at).limit(50)))
        for row in due:
            if not _claim(db, row):
                continue
            try:
                result = run_schedule(db, row)
            except Exception as exc:  # noqa: BLE001 - one failing tenant must not stop the others
                db.rollback()
                log.exception("schedule %s failed", row.id)
                result = f"failed: {getattr(exc, 'detail', type(exc).__name__)}"[:200]
            db.execute(update(Schedule).where(Schedule.id == row.id).values(last_status=result[:200]))
            db.commit()
            ran += 1
        if _last_purge != date.today():
            purge_expired(db)
            _last_purge = date.today()
    return ran


def loop(stop: threading.Event | None = None) -> None:
    interval = get_settings().scheduler_interval_seconds
    log.info("scheduler started (every %ss)", interval)
    while not (stop and stop.is_set()):
        try:
            tick()
        except Exception:  # noqa: BLE001
            log.exception("scheduler tick failed")
        if stop:
            stop.wait(interval)
        else:
            time.sleep(interval)


def start_inline() -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=loop, args=(stop,), name="cloudguard-scheduler", daemon=True).start()
    return stop


if __name__ == "__main__":
    configure_logging()
    loop()
