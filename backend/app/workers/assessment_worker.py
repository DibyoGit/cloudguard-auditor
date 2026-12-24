"""Background execution of server-side account assessments (AWS assume-role, GCP service-account
impersonation and demo fixtures).

Temporary cloud credentials exist only in this process's memory for the duration of the job.
"""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import func, select

from app.cloud.aws.collector import collect_snapshot
from app.cloud.aws.session import AwsAccessError, assume_role
from app.cloud.common import CloudAccessError
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db import system_session
from app.demo import fixtures
from app.models import CustomerAccount, Organization, Scan
from app.models.enums import AccountStatus, IntegrationMode, Module, ScanStatus
from app.services.assessment_service import fail_scans, kind_for, process_snapshot

log = logging.getLogger("cloudguard.assessment_worker")


def _demo_stage(db, account: CustomerAccount, kind: str) -> int:
    done = db.scalar(select(func.count()).select_from(Scan).where(
        Scan.account_id == account.id, Scan.status == ScanStatus.COMPLETED,
        Scan.module == (Module.CLOUDOPS if kind == "kubernetes" else Module.CSPM))) or 0
    return min(done, 2)


def _collect_gcp(account: CustomerAccount) -> dict:
    from app.cloud.gcp.collector import collect_snapshot as collect_gcp
    from app.cloud.gcp.session import GcpAccessError, check_service_account, impersonate

    client = impersonate(account.service_account or "")
    check_service_account(client, account.service_account or "", account.external_id or "")
    snapshot = collect_gcp(client, account.external_account_id or "")
    if snapshot["project"]["id"] != account.external_account_id:
        raise GcpAccessError("ProjectMismatch", "The collected project differs from the one registered.")
    return snapshot


def run_assessment_job(scan_ids: list[str]) -> str:
    configure_logging()
    with system_session() as db:
        scans = [s for s in (db.get(Scan, uuid.UUID(i)) for i in scan_ids) if s is not None]
        scans = [s for s in scans if s.status in (ScanStatus.QUEUED, ScanStatus.PENDING)]
        if not scans:
            return "nothing to do"
        account = db.get(CustomerAccount, scans[0].account_id)
        org = db.get(Organization, scans[0].organization_id)
        if account is None or org is None:
            fail_scans(db, scans, "The account no longer exists.")
            return "missing"
        for s in scans:
            s.status = ScanStatus.RUNNING
        db.commit()
        try:
            kind = kind_for(account)
            if account.integration_mode == IntegrationMode.DEMO:
                stage = _demo_stage(db, account, kind)
                snapshot = {"kubernetes": fixtures.k8s_snapshot, "gcp": fixtures.gcp_snapshot}.get(kind, fixtures.aws_snapshot)(stage)
            elif kind == "gcp":
                snapshot = _collect_gcp(account)
            else:
                session = assume_role(account.role_arn or "", account.external_id or "", f"CloudGuard-{str(account.id)[:8]}")
                include_costs = any(s.module == Module.FINOPS for s in scans)
                snapshot = collect_snapshot(session, account.regions or None, include_costs=include_costs)
                if account.external_account_id and snapshot.get("account_id") and snapshot["account_id"] != account.external_account_id:
                    raise AwsAccessError("AccountMismatch", "The role belongs to a different AWS account than the one registered.")
            process_snapshot(db, account, kind, snapshot, scans)
            return "completed"
        except CloudAccessError as exc:
            log.warning("assessment for account %s failed: %s", account.id, exc.code)
            db.rollback()
            account = db.get(CustomerAccount, account.id)
            account.status, account.status_message = AccountStatus.ERROR, f"{exc.code}: {exc}"
            fail_scans(db, [db.get(Scan, s.id) for s in scans], f"Could not access the {account.provider} account ({exc.code}).")
            return "failed"
        except Exception:
            log.exception("assessment for account %s failed", account.id)
            db.rollback()
            fail_scans(db, [db.get(Scan, s.id) for s in scans], "The assessment could not be completed. Please retry.")
            if get_settings().environment == "test":
                raise
            return "failed"
