"""Executive reports and schedules (assessments and monthly reports)."""

from __future__ import annotations

import uuid
from datetime import date, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_auth, require_admin, require_writer
from app.db import get_db
from app.models import CustomerAccount, ExecutiveReport, Schedule
from app.models.enums import Frequency, IntegrationMode, ScheduleKind
from app.services import audit, reports
from app.services.storage import get_storage

router = APIRouter(tags=["reports"])


class ExecutiveReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    period_start: date
    period_end: date
    summary: dict
    created_at: datetime


class ReportRequest(BaseModel):
    period_start: date | None = None
    period_end: date | None = None


@router.get("/reports/executive", response_model=list[ExecutiveReportOut])
def list_reports(auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return list(db.scalars(select(ExecutiveReport).where(ExecutiveReport.organization_id == auth.org_id)
                           .order_by(ExecutiveReport.created_at.desc()).limit(100)))


@router.post("/reports/executive", response_model=ExecutiveReportOut, status_code=status.HTTP_201_CREATED)
def create_report(body: ReportRequest, request: Request, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)):
    if not auth.package.feature("executive_reports"):
        raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED, f"Executive reports are not included in the {auth.package.name} package")
    start, end = reports.previous_month()
    start, end = body.period_start or start, body.period_end or (end if not body.period_start else date.today())
    if start > end or (end - start).days > 366:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Choose a period of at most one year")
    row = reports.generate(db, auth.organization, start, end, auth.user.id)
    audit.record(db, "report.generated", org_id=auth.org_id, user=auth.user, request=request, target_type="executive_report", target_id=row.id)
    db.commit()
    return row


@router.get("/reports/executive/{report_id}/download")
def download_report(report_id: uuid.UUID, request: Request, auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    row = db.scalar(select(ExecutiveReport).where(ExecutiveReport.id == report_id, ExecutiveReport.organization_id == auth.org_id))
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Report not found")
    audit.record(db, "report.downloaded", org_id=auth.org_id, user=auth.user, request=request, target_type="executive_report",
                 target_id=row.id, commit=True)
    return Response(get_storage().read(row.storage_key), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="cloudguard-executive-{row.period_start:%Y-%m}.pdf"'})


class ScheduleIn(BaseModel):
    kind: ScheduleKind
    account_id: uuid.UUID | None = None
    frequency: Frequency
    enabled: bool = True
    recipients: list[EmailStr] = Field(default_factory=list, max_length=20)


class ScheduleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    kind: str
    account_id: uuid.UUID | None
    frequency: str
    enabled: bool
    recipients: list[str]
    next_run_at: datetime
    last_run_at: datetime | None
    last_status: str | None


def _check_frequency(auth: AuthContext, frequency: str) -> None:
    allowed = auth.package.feature("schedule_frequencies", [])
    if not auth.package.feature("scheduled_assessments") or frequency not in allowed:
        raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED,
                            f"The {auth.package.name} package allows schedules: {', '.join(allowed) or 'none'}")


@router.get("/schedules", response_model=list[ScheduleOut])
def list_schedules(auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return list(db.scalars(select(Schedule).where(Schedule.organization_id == auth.org_id).order_by(Schedule.created_at)))


@router.post("/schedules", response_model=ScheduleOut, status_code=status.HTTP_201_CREATED)
def create_schedule(body: ScheduleIn, request: Request, auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    if body.kind == ScheduleKind.EXECUTIVE_REPORT:
        if not auth.package.feature("executive_reports"):
            raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED, "Executive reports are not included in your package")
        if body.frequency != Frequency.MONTHLY:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Executive reports are monthly")
    else:
        _check_frequency(auth, body.frequency)
        acc = db.scalar(select(CustomerAccount).where(CustomerAccount.id == body.account_id, CustomerAccount.organization_id == auth.org_id)) \
            if body.account_id else None
        if acc is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Choose an account to assess")
        if acc.integration_mode == IntegrationMode.COLLECTOR:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                "Collector accounts are scheduled in your own CI (e.g. a weekly pipeline running `cloudguard collect`)")
    row = Schedule(organization_id=auth.org_id, kind=body.kind, account_id=body.account_id, frequency=body.frequency, enabled=body.enabled,
                   recipients=[str(r) for r in body.recipients], next_run_at=reports.next_run(body.frequency))
    db.add(row)
    db.flush()
    audit.record(db, "schedule.created", org_id=auth.org_id, user=auth.user, request=request, target_type="schedule", target_id=row.id,
                 details={"kind": body.kind, "frequency": body.frequency})
    db.commit()
    return row


class ScheduleUpdate(BaseModel):
    enabled: bool | None = None
    frequency: Frequency | None = None
    recipients: list[EmailStr] | None = Field(default=None, max_length=20)


@router.patch("/schedules/{schedule_id}", response_model=ScheduleOut)
def update_schedule(schedule_id: uuid.UUID, body: ScheduleUpdate, request: Request, auth: AuthContext = Depends(require_admin),
                    db: Session = Depends(get_db)):
    row = db.scalar(select(Schedule).where(Schedule.id == schedule_id, Schedule.organization_id == auth.org_id))
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    if body.frequency is not None and body.frequency != row.frequency:
        if row.kind == ScheduleKind.ASSESSMENT:
            _check_frequency(auth, body.frequency)
        elif body.frequency != Frequency.MONTHLY:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Executive reports are monthly")
        row.frequency, row.next_run_at = body.frequency, reports.next_run(body.frequency)
    if body.enabled is not None:
        row.enabled = body.enabled
    if body.recipients is not None:
        row.recipients = [str(r) for r in body.recipients]
    audit.record(db, "schedule.updated", org_id=auth.org_id, user=auth.user, request=request, target_type="schedule", target_id=row.id)
    db.commit()
    return row


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(schedule_id: uuid.UUID, request: Request, auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    row = db.scalar(select(Schedule).where(Schedule.id == schedule_id, Schedule.organization_id == auth.org_id))
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    db.delete(row)
    audit.record(db, "schedule.deleted", org_id=auth.org_id, user=auth.user, request=request, target_type="schedule", target_id=schedule_id)
    db.commit()
