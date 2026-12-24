"""Cloud, Kubernetes, Terraform-drift and FinOps assessments of customer accounts.

Three ways to obtain a snapshot, one way to evaluate it:
  ASSUME_ROLE  the worker assumes the customer's read-only role (AWS) and collects with boto3
  COLLECTOR    the customer runs `cloudguard collect ...` and pushes the snapshot (/ingest/snapshots)
  DEMO         labelled demo fixtures (app/demo/fixtures.py)
The snapshot is then evaluated by the pure rule modules and stored through services.pipeline.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, date, datetime

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.cloud.aws import cspm_rules, finops
from app.cloud.common import CloudFinding, Evaluation
from app.cloud.gcp import cspm_rules as gcp_rules
from app.cloud.kubernetes import rules as k8s_rules
from app.cloud.kubernetes import security as k8s_security
from app.core.config import get_settings
from app.core.plans import limits_for
from app.models import Budget, CloudResource, CostRecord, CustomerAccount, Organization, Scan
from app.models.enums import AccountStatus, IntegrationMode, Module, Provider, ScanSource, ScanStatus, Severity
from app.services.pipeline import dedupe, finalize, finding_from
from app.services.scan_service import check_quota

log = logging.getLogger("cloudguard.assessments")

# scan_type values used for account assessments (scope = account + kind)
KIND_SCAN_TYPE = {"aws": "AWS_ACCOUNT", "gcp": "GCP_PROJECT", "kubernetes": "KUBERNETES_CLUSTER", "terraform": "TERRAFORM_STATE"}
# snapshot kind assessed for an account of each provider (adapters: app/cloud/<provider>/)
PROVIDER_KIND = {Provider.AWS: "aws", Provider.GCP: "gcp", Provider.KUBERNETES: "kubernetes"}
# modules each snapshot kind can produce, in run order; account.modules and the package narrow this down
KIND_MODULES = {"aws": (Module.CSPM, Module.FINOPS), "gcp": (Module.CSPM,), "kubernetes": (Module.CLOUDOPS, Module.CSPM),
                "terraform": (Module.CLOUDOPS,)}
DEFAULT_MODULES = {"aws": [Module.CSPM], "gcp": [Module.CSPM], "kubernetes": [Module.CLOUDOPS], "terraform": [Module.CLOUDOPS]}
HOSTED_SOURCE = {"aws": ScanSource.AWS_API, "gcp": ScanSource.GCP_API}
DRIFT_TYPES = {"AWS::EC2::SecurityGroup", "AWS::S3::Bucket", "AWS::IAM::Role", "AWS::IAM::User", "AWS::RDS::DBInstance", "AWS::EC2::Instance",
               "GCP::Compute::Firewall", "GCP::Storage::Bucket", "GCP::IAM::ServiceAccount", "GCP::SQL::Instance", "GCP::Compute::Instance",
               "GCP::Container::Cluster"}
DRIFT_RULE = {Provider.AWS: ("CG-AWS-DRIFT-001", "cloudguard-aws", "AWS_DRIFT"), Provider.GCP: ("CG-GCP-DRIFT-001", "cloudguard-gcp", "GCP_DRIFT")}


def kind_for(account: CustomerAccount) -> str:
    kind = PROVIDER_KIND.get(account.provider)
    if kind is None:
        raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED, f"{account.provider} assessments are not available yet")
    return kind


def _now() -> datetime:
    return datetime.now(UTC)


def modules_for(account: CustomerAccount, org: Organization, kind: str) -> list[str]:
    pkg = limits_for(org.plan)
    if kind == "terraform":
        wanted = [Module.CLOUDOPS]
    else:
        enabled = account.modules or DEFAULT_MODULES[kind]
        wanted = [m for m in KIND_MODULES[kind] if m in enabled]
    return [m for m in wanted if pkg.has_module(m)]


def check_account_limit(db: Session, org: Organization, provider: str) -> None:
    pkg = limits_for(org.plan)
    limit_name = "max_clusters" if provider == Provider.KUBERNETES else "max_cloud_accounts"
    limit = pkg.limit(limit_name)
    if limit is None or not get_settings().enforce_plan_limits:
        return
    q = select(func.count()).select_from(CustomerAccount).where(CustomerAccount.organization_id == org.id)
    q = q.where(CustomerAccount.provider == Provider.KUBERNETES) if provider == Provider.KUBERNETES else q.where(
        CustomerAccount.provider != Provider.KUBERNETES)
    if (db.scalar(q) or 0) >= limit:
        raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED,
                            f"The {pkg.name} package includes {limit} {'clusters' if provider == Provider.KUBERNETES else 'cloud accounts'}.")


def create_scans(db: Session, org: Organization, account: CustomerAccount, kind: str, source: str,
                 user_id: uuid.UUID | None = None, status_: str = ScanStatus.QUEUED) -> list[Scan]:
    modules = modules_for(account, org, kind)
    if not modules:
        raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED, "Your package does not include a module for this assessment.")
    check_quota(db, org)
    scans = []
    for module in modules:
        scan = Scan(organization_id=org.id, account_id=account.id, project_id=None, module=module, created_by_id=user_id,
                    scan_type=KIND_SCAN_TYPE[kind], status=status_, source=source, profile=kind)
        db.add(scan)
        scans.append(scan)
    db.flush()
    return scans


def start_assessment(db: Session, org: Organization, account: CustomerAccount, user_id: uuid.UUID | None = None) -> list[Scan]:
    """Queues a server-side assessment (ASSUME_ROLE or DEMO accounts)."""
    from app.services.queue import enqueue_job

    if account.integration_mode == IntegrationMode.COLLECTOR:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            "This account uses the customer-side collector. Run `cloudguard collect` in your environment to assess it.")
    if account.status == AccountStatus.DISABLED:
        raise HTTPException(status.HTTP_409_CONFLICT, "The account is disabled")
    kind = kind_for(account)
    if kind not in HOSTED_SOURCE and account.integration_mode != IntegrationMode.DEMO:
        raise HTTPException(status.HTTP_409_CONFLICT, "Kubernetes clusters are assessed with the customer-side collector")
    source = ScanSource.DEMO if account.integration_mode == IntegrationMode.DEMO else HOSTED_SOURCE[kind]
    scans = create_scans(db, org, account, kind, source, user_id)
    db.commit()
    enqueue_job("app.workers.assessment_worker.run_assessment_job", [str(s.id) for s in scans], job_id=f"assess-{scans[0].id}")
    for s in scans:
        db.refresh(s)
    return scans


# --- evaluation and storage ------------------------------------------------------------------
def _upsert_resources(db: Session, scan: Scan, account: CustomerAccount, ev: Evaluation) -> list[CloudFinding]:
    """Stores the inventory and returns drift findings for security-relevant configuration changes."""
    existing = {r.resource_id: r for r in db.scalars(select(CloudResource).where(CloudResource.account_id == account.id))}
    now = _now()
    drift: list[CloudFinding] = []
    seen: set[str] = set()
    types_seen = {r.resource_type for r in ev.resources}
    for r in ev.resources:
        if r.resource_id in seen:
            continue
        seen.add(r.resource_id)
        attrs = dict(r.attributes)
        h = attrs.pop("_hash", None)
        row = existing.get(r.resource_id)
        if row is None:
            row = CloudResource(organization_id=account.organization_id, account_id=account.id, provider=account.provider,
                                resource_type=r.resource_type, resource_id=r.resource_id[:500], first_seen_at=now)
            db.add(row)
        elif h and row.config_hash and row.config_hash != h and row.deleted_at is None and r.resource_type in DRIFT_TYPES:
            old = row.attributes or {}
            changed = sorted(k for k in set(old) | set(attrs) if old.get(k) != attrs.get(k))
            rule_id, scanner, category = DRIFT_RULE.get(account.provider, DRIFT_RULE[Provider.AWS])
            drift.append(CloudFinding(
                rule_id=rule_id, scanner=scanner, severity=Severity.LOW, category=category,
                title=f"Configuration of {r.name or r.resource_id} changed since the previous assessment",
                resource=f"{r.resource_id}/drift", resource_type=r.resource_type, region=r.region,
                evidence="changed: " + ", ".join(changed[:20]),
                description="Detected by comparing this assessment's inventory with the previous one. Confirm the change was approved.",
                remediation="Match the change to an approved change request or pull request; revert it if it was not authorised.",
                compliance=["SOC 2 CC7.1", "SOC 2 CC8.1"],
            ))
        row.name, row.region, row.is_public = (r.name or "")[:300] or None, r.region, r.is_public
        row.attributes, row.config_hash = attrs, h
        row.last_scan_id, row.last_seen_at, row.deleted_at = scan.id, now, None
    for rid, row in existing.items():
        if rid not in seen and row.deleted_at is None and row.resource_type in types_seen:
            row.deleted_at = now
    return drift


def _store_costs(db: Session, scan: Scan, account: CustomerAccount, costs: dict | None, source: str) -> None:
    if not costs:
        return
    existing = {(c.granularity, c.period_start, c.service): c for c in db.scalars(select(CostRecord).where(CostRecord.account_id == account.id))}
    def _put(gran: str, period: str, service: str, amount: float) -> None:
        try:
            d = date.fromisoformat(str(period)[:10])
        except ValueError:
            return
        key = (gran, d, service[:200])
        row = existing.get(key)
        if row is None:
            row = CostRecord(organization_id=account.organization_id, account_id=account.id, granularity=gran, period_start=d,
                             service=service[:200], amount=0, source=source)
            db.add(row)
            existing[key] = row
        row.amount, row.scan_id, row.source = round(float(amount or 0), 4), scan.id, source
        row.currency = str(costs.get("currency") or "USD")[:3]
    for r in costs.get("monthly") or []:
        if isinstance(r, dict) and r.get("service"):
            _put("MONTHLY", r.get("period"), str(r["service"]), r.get("amount"))
    for r in costs.get("daily") or []:
        if isinstance(r, dict):
            _put("DAILY", r.get("period"), "Total", r.get("amount"))


def process_snapshot(db: Session, account: CustomerAccount, kind: str, snapshot: dict, scans: list[Scan]) -> list[Scan]:
    """Evaluates a validated snapshot for each scan (one per module) and completes them."""
    now = _now()
    env = account.environment
    for scan in scans:
        scan.status, scan.started_at = ScanStatus.RUNNING, scan.started_at or now
        if kind == "aws" and scan.module == Module.CSPM:
            ev = cspm_rules.evaluate(snapshot)
            ev.findings += _upsert_resources(db, scan, account, ev)
            evidence = ev.evidence
            scan.coverage = {"services": ev.coverage, "regions": snapshot.get("regions"), "errors": snapshot.get("errors") or [],
                             "resources": len(ev.resources), "collected_at": snapshot.get("collected_at")}
        elif kind == "aws" and scan.module == Module.FINOPS:
            budgets = [(b.name, float(b.monthly_limit), b.alert_threshold_pct) for b in db.scalars(
                select(Budget).where(Budget.organization_id == account.organization_id,
                                     (Budget.account_id == account.id) | (Budget.account_id.is_(None))))]
            ev, summary = finops.evaluate(snapshot, budgets)
            _store_costs(db, scan, account, snapshot.get("costs"), scan.source)
            evidence = []
            scan.coverage = {"services": ev.coverage, "cost_summary": summary, "collected_at": snapshot.get("collected_at")}
        elif kind == "gcp" and scan.module == Module.CSPM:
            ev = gcp_rules.evaluate(snapshot)
            ev.findings += _upsert_resources(db, scan, account, ev)
            evidence = ev.evidence
            scan.coverage = {"services": ev.coverage, "project": snapshot.get("project"), "errors": snapshot.get("errors") or [],
                             "resources": len(ev.resources), "collected_at": snapshot.get("collected_at")}
        elif kind == "kubernetes" and scan.module == Module.CSPM:
            ev = k8s_security.evaluate(snapshot)
            evidence = ev.evidence
            scan.coverage = {"services": ev.coverage, "cluster": snapshot.get("cluster"), "collected_at": snapshot.get("collected_at")}
        elif kind == "kubernetes":
            ev = k8s_rules.evaluate(snapshot)
            _upsert_resources(db, scan, account, ev)
            evidence = ev.evidence
            health = next((e["content"] for e in ev.evidence if e.get("key") == "k8s.cluster_health_summary"), {})
            scan.coverage = {"services": ev.coverage, "cluster": {**(snapshot.get("cluster") or {}), **{k: v for k, v in health.items() if k != "cluster"}}, "resources": len(ev.resources),
                             "collected_at": snapshot.get("collected_at")}
        elif kind == "terraform":
            ev = k8s_rules.evaluate_terraform_drift(snapshot)
            evidence = []
            scan.coverage = {"workspace": snapshot.get("workspace"), "drifted": len(snapshot.get("drift") or []),
                             "pending_changes": len(snapshot.get("changes") or [])}
        else:
            raise ValueError(f"unsupported {kind}/{scan.module}")
        findings = dedupe([finding_from(scan, nf, environment=env) for nf in ev.findings])
        scan.completed_at = _now()
        scan.status = ScanStatus.COMPLETED
        finalize(db, scan, findings, evidence=evidence)
    account.last_assessed_at = now
    if account.status in (AccountStatus.PENDING, AccountStatus.ERROR):
        account.status, account.status_message = AccountStatus.CONNECTED, None
    db.commit()
    log.info("account %s %s assessment: %s", account.id, kind, ", ".join(f"{s.module}={s.total_findings}" for s in scans))
    return scans


def fail_scans(db: Session, scans: list[Scan], message: str) -> None:
    for s in scans:
        s.status, s.error_message, s.completed_at = ScanStatus.FAILED, message, _now()
    db.commit()
