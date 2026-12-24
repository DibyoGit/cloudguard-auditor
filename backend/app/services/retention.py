"""Data retention and deletion.

- purge_expired(): daily job. Deletes assessments (scans, findings, artifacts, reports),
  automated evidence versions (keeping the latest per key), cost records and notifications
  older than the tenant's retention period (organization override, else package default).
  Manual evidence uploads are kept until deleted by the customer, because auditors may need them.
- purge_tenant(): permanent deletion of a tenant and all its data and files (platform admin).
"""

from __future__ import annotations

import logging
import shutil
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.plans import limits_for
from app.models import (
    ApiKey,
    Artifact,
    AuditEvent,
    Budget,
    CloudResource,
    ControlState,
    CostRecord,
    CustomerAccount,
    Evidence,
    ExecutiveReport,
    Finding,
    Membership,
    Notification,
    Organization,
    Project,
    Remediation,
    Report,
    Repository,
    Scan,
    ScannerRun,
    Schedule,
    UserToken,
)
from app.models.enums import EvidenceSource
from app.services.storage import get_storage

log = logging.getLogger("cloudguard.retention")


def delete_scans(db: Session, org_id: uuid.UUID, scan_ids: list[uuid.UUID]) -> int:
    storage = get_storage()
    for i in range(0, len(scan_ids), 500):
        chunk = scan_ids[i : i + 500]
        db.execute(update(Remediation).where(Remediation.latest_scan_id.in_(chunk)).values(latest_scan_id=None, latest_finding_id=None))
        db.execute(update(Evidence).where(Evidence.scan_id.in_(chunk)).values(scan_id=None))
        db.execute(update(CostRecord).where(CostRecord.scan_id.in_(chunk)).values(scan_id=None))
        db.execute(update(CloudResource).where(CloudResource.last_scan_id.in_(chunk)).values(last_scan_id=None))
        db.execute(update(Repository).where(Repository.last_scan_id.in_(chunk)).values(last_scan_id=None))
        db.execute(delete(Finding).where(Finding.scan_id.in_(chunk)))
        db.execute(delete(ScannerRun).where(ScannerRun.scan_id.in_(chunk)))
        db.execute(delete(Artifact).where(Artifact.scan_id.in_(chunk)))
        db.execute(delete(Report).where(Report.scan_id.in_(chunk)))
        db.execute(delete(Scan).where(Scan.id.in_(chunk)))
        for sid in chunk:
            storage.delete_scan(org_id, sid)
    return len(scan_ids)


def retention_days(org: Organization) -> int:
    return org.retention_days or limits_for(org.plan).limit("retention_days") or get_settings().default_retention_days


def purge_expired(db: Session, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    totals = {"scans": 0, "evidence": 0, "cost_records": 0, "notifications": 0}
    for org in db.scalars(select(Organization)):
        cutoff = now - timedelta(days=retention_days(org))
        old = list(db.scalars(select(Scan.id).where(Scan.organization_id == org.id, Scan.created_at < cutoff)))
        totals["scans"] += delete_scans(db, org.id, old)
        # keep the newest version of each automated evidence key, delete older expired versions
        latest = dict(db.execute(select(Evidence.evidence_key, func.max(Evidence.collected_at)).where(
            Evidence.organization_id == org.id).group_by(Evidence.evidence_key)).all())
        for e in db.scalars(select(Evidence).where(Evidence.organization_id == org.id, Evidence.source == EvidenceSource.AUTOMATED,
                                                   Evidence.collected_at < cutoff)):
            if e.collected_at != latest.get(e.evidence_key):
                db.delete(e)
                totals["evidence"] += 1
        totals["cost_records"] += db.execute(delete(CostRecord).where(CostRecord.organization_id == org.id,
                                                                      CostRecord.period_start < cutoff.date())).rowcount or 0
        totals["notifications"] += db.execute(delete(Notification).where(Notification.organization_id == org.id,
                                                                        Notification.created_at < cutoff)).rowcount or 0
    db.execute(delete(UserToken).where(UserToken.expires_at < now - timedelta(days=30)))
    db.commit()
    log.info("retention purge: %s", totals)
    return totals


def purge_tenant(db: Session, org_id: uuid.UUID) -> None:
    """Irreversibly deletes a tenant: database rows and stored files. Users without other memberships are kept but lose access."""
    scan_ids = list(db.scalars(select(Scan.id).where(Scan.organization_id == org_id)))
    delete_scans(db, org_id, scan_ids)
    for model in (Remediation, Evidence, ControlState, CostRecord, Budget, Schedule, CloudResource, ExecutiveReport, Notification,
                  Repository, ApiKey, UserToken):
        db.execute(delete(model).where(model.organization_id == org_id))
    db.execute(delete(Finding).where(Finding.organization_id == org_id))
    db.execute(delete(CustomerAccount).where(CustomerAccount.organization_id == org_id))
    db.execute(delete(Project).where(Project.organization_id == org_id))
    db.execute(delete(Membership).where(Membership.organization_id == org_id))
    db.execute(update(AuditEvent).where(AuditEvent.organization_id == org_id).values(organization_id=None))
    org = db.get(Organization, org_id)
    if org is not None:
        db.delete(org)
    db.commit()
    shutil.rmtree(get_storage().root / str(org_id), ignore_errors=True)
