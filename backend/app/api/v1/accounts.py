"""Customer accounts (AWS accounts, GCP projects, Kubernetes clusters), onboarding, verification and assessments."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_auth, require_admin, require_writer
from app.cloud.aws.onboarding import onboarding_bundle
from app.cloud.aws.session import REGION_RE, ROLE_ARN_RE, account_id_from_arn, new_external_id, verify_role
from app.cloud.common import CloudAccessError
from app.cloud.gcp import onboarding as gcp_onboarding
from app.cloud.gcp import session as gcp_session
from app.core.config import get_settings
from app.db import get_db
from app.models import CloudResource, CostRecord, CustomerAccount, Evidence, Finding, Remediation, Scan, Schedule
from app.models.enums import AccountStatus, IntegrationMode, Module, Provider
from app.schemas import ScanOut
from app.services import audit
from app.services.assessment_service import KIND_MODULES, PROVIDER_KIND, check_account_limit, start_assessment
from app.services.scan_service import scan_out

router = APIRouter(prefix="/accounts", tags=["accounts"])

ACCOUNT_MODULES = {Module.CSPM, Module.FINOPS, Module.CLOUDOPS}


class AccountCreate(BaseModel):
    provider: Provider = Provider.AWS
    name: str = Field(min_length=1, max_length=200)
    environment: str | None = Field(default=None, max_length=30)
    integration_mode: IntegrationMode = IntegrationMode.ASSUME_ROLE
    role_arn: str | None = Field(default=None, max_length=300)
    service_account: str | None = Field(default=None, max_length=320, description="GCP: read-only service account to impersonate")
    external_account_id: str | None = Field(default=None, max_length=64, description="AWS account id, GCP project id or cluster name")
    regions: list[str] = Field(default_factory=list, max_length=20)
    modules: list[str] = Field(default_factory=lambda: [Module.CSPM, Module.FINOPS], max_length=5)

    @field_validator("service_account")
    @classmethod
    def _sa(cls, v: str | None) -> str | None:
        if v and not gcp_session.SA_EMAIL_RE.match(v.strip().lower()):
            raise ValueError("service_account must look like cloudguard-reader@my-project.iam.gserviceaccount.com")
        return v.strip().lower() if v else None

    @field_validator("role_arn")
    @classmethod
    def _arn(cls, v: str | None) -> str | None:
        if v and not ROLE_ARN_RE.match(v):
            raise ValueError("role_arn must look like arn:aws:iam::123456789012:role/CloudGuardReadOnly")
        return v or None

    @field_validator("regions")
    @classmethod
    def _regions(cls, v: list[str]) -> list[str]:
        bad = [r for r in v if not REGION_RE.match(r)]
        if bad:
            raise ValueError(f"invalid region(s): {', '.join(bad)}")
        return sorted(set(v))

    @field_validator("modules")
    @classmethod
    def _modules(cls, v: list[str]) -> list[str]:
        bad = [m for m in v if m not in ACCOUNT_MODULES]
        if bad:
            raise ValueError(f"modules must be among {', '.join(sorted(ACCOUNT_MODULES))}")
        return sorted(set(v))

    @field_validator("environment")
    @classmethod
    def _env(cls, v: str | None) -> str | None:
        return v.strip().lower() if v else None


class AccountUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    environment: str | None = Field(default=None, max_length=30)
    role_arn: str | None = Field(default=None, max_length=300)
    service_account: str | None = Field(default=None, max_length=320)
    regions: list[str] | None = Field(default=None, max_length=20)
    modules: list[str] | None = Field(default=None, max_length=5)
    disabled: bool | None = None

    @field_validator("role_arn")
    @classmethod
    def _arn(cls, v: str | None) -> str | None:
        return AccountCreate._arn(v)

    @field_validator("service_account")
    @classmethod
    def _sa(cls, v: str | None) -> str | None:
        return AccountCreate._sa(v)

    @field_validator("regions")
    @classmethod
    def _regions(cls, v: list[str] | None) -> list[str] | None:
        return AccountCreate._regions(v) if v is not None else None

    @field_validator("modules")
    @classmethod
    def _modules(cls, v: list[str] | None) -> list[str] | None:
        return AccountCreate._modules(v) if v is not None else None


class AccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    provider: str
    integration_mode: str
    name: str
    environment: str | None
    external_account_id: str | None
    role_arn: str | None
    service_account: str | None = None
    external_id: str | None
    regions: list[str]
    modules: list[str]
    status: str
    status_message: str | None
    last_verified_at: datetime | None
    last_assessed_at: datetime | None
    created_at: datetime
    is_demo: bool = False
    latest: dict = {}


def get_owned_account(db: Session, auth: AuthContext, account_id: uuid.UUID) -> CustomerAccount:
    acc = db.scalar(select(CustomerAccount).where(CustomerAccount.id == account_id, CustomerAccount.organization_id == auth.org_id))
    if acc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Account not found")
    return acc


def account_out(db: Session, acc: CustomerAccount) -> AccountOut:
    latest: dict = {}
    for s in db.scalars(select(Scan).where(Scan.account_id == acc.id).order_by(Scan.created_at.desc()).limit(10)):
        if s.module not in latest:
            latest[s.module] = {"scan_id": str(s.id), "status": s.status, "score": s.security_score, "created_at": s.created_at.isoformat(),
                                "critical": s.critical_count, "high": s.high_count, "total": s.total_findings, "source": s.source}
    out = AccountOut.model_validate(acc)
    out.is_demo = acc.integration_mode == IntegrationMode.DEMO
    out.latest = latest
    return out


@router.get("", response_model=list[AccountOut])
def list_accounts(provider: str | None = None, auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    stmt = select(CustomerAccount).where(CustomerAccount.organization_id == auth.org_id)
    if provider:
        stmt = stmt.where(CustomerAccount.provider == provider.upper())
    return [account_out(db, a) for a in db.scalars(stmt.order_by(CustomerAccount.name))]


def _modules_for_provider(provider: str, requested: list[str]) -> list[str]:
    """Modules an account of this provider can run (GCP: Cloud security only; FinOps for GCP is not implemented)."""
    if provider == Provider.KUBERNETES:  # reliability always; security posture unless explicitly left out
        return [Module.CLOUDOPS] + ([Module.CSPM] if Module.CSPM in requested else [])
    supported = KIND_MODULES[PROVIDER_KIND[provider]]
    return [m for m in supported if m in requested] or [Module.CSPM]


@router.post("", response_model=AccountOut, status_code=status.HTTP_201_CREATED)
def create_account(body: AccountCreate, request: Request, auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    if body.provider not in PROVIDER_KIND:
        raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED, f"{body.provider} support is on the roadmap; the data model already accepts it.")
    if body.role_arn and body.provider != Provider.AWS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "role_arn is only used for AWS accounts")
    if body.service_account and body.provider != Provider.GCP:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "service_account is only used for GCP projects")
    if body.provider == Provider.GCP and body.integration_mode != IntegrationMode.DEMO and not gcp_session.PROJECT_ID_RE.match(
            body.external_account_id or ""):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "external_account_id must be the GCP project id (e.g. acme-prod-123)")
    if body.integration_mode == IntegrationMode.DEMO and not (auth.organization.is_demo or auth.user.is_platform_admin):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Demo accounts can only be created in demo organizations")
    if body.provider == Provider.KUBERNETES and body.integration_mode == IntegrationMode.ASSUME_ROLE:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Kubernetes clusters use the customer-side collector (integration_mode COLLECTOR)")
    check_account_limit(db, auth.organization, body.provider)
    if db.scalar(select(CustomerAccount).where(CustomerAccount.organization_id == auth.org_id, CustomerAccount.name == body.name.strip())):
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this name already exists")
    modules = _modules_for_provider(body.provider, body.modules)
    acc = CustomerAccount(
        organization_id=auth.org_id, provider=body.provider, integration_mode=body.integration_mode, name=body.name.strip(),
        environment=body.environment, role_arn=body.role_arn, service_account=body.service_account,
        external_account_id=account_id_from_arn(body.role_arn) if body.role_arn else body.external_account_id,
        external_id=new_external_id() if body.provider in (Provider.AWS, Provider.GCP) else None,
        regions=body.regions or (get_settings().aws_default_regions if body.provider == Provider.AWS else []),
        modules=modules, status=AccountStatus.CONNECTED if body.integration_mode == IntegrationMode.DEMO else AccountStatus.PENDING,
        created_by_id=auth.user.id,
    )
    db.add(acc)
    db.flush()
    audit.record(db, "account.created", org_id=auth.org_id, user=auth.user, request=request, target_type="account", target_id=acc.id,
                 details={"provider": acc.provider, "mode": acc.integration_mode})
    db.commit()
    return account_out(db, acc)


@router.get("/{account_id}", response_model=AccountOut)
def get_account(account_id: uuid.UUID, auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return account_out(db, get_owned_account(db, auth, account_id))


@router.patch("/{account_id}", response_model=AccountOut)
def update_account(account_id: uuid.UUID, body: AccountUpdate, request: Request, auth: AuthContext = Depends(require_admin),
                   db: Session = Depends(get_db)):
    acc = get_owned_account(db, auth, account_id)
    changes = body.model_dump(exclude_unset=True)
    if "name" in changes:
        acc.name = body.name.strip()
    if "environment" in changes:
        acc.environment = (body.environment or "").strip().lower() or None
    if "role_arn" in changes and acc.provider == Provider.AWS:
        acc.role_arn = body.role_arn
        acc.external_account_id = account_id_from_arn(body.role_arn) if body.role_arn else acc.external_account_id
        acc.status, acc.last_verified_at = AccountStatus.PENDING, None
    if "service_account" in changes and acc.provider == Provider.GCP:
        acc.service_account = body.service_account
        acc.status, acc.last_verified_at = AccountStatus.PENDING, None
    if body.regions is not None and acc.provider == Provider.AWS:
        acc.regions = body.regions
    if body.modules is not None and acc.provider in PROVIDER_KIND:
        acc.modules = _modules_for_provider(acc.provider, body.modules)
    if body.disabled is not None:
        acc.status = AccountStatus.DISABLED if body.disabled else AccountStatus.PENDING
    audit.record(db, "account.updated", org_id=auth.org_id, user=auth.user, request=request, target_type="account", target_id=acc.id,
                 details={"fields": sorted(changes)})
    db.commit()
    return account_out(db, acc)


@router.delete("/{account_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_account(account_id: uuid.UUID, request: Request, auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    """Deletes the account and all of its assessments, findings, inventory and cost data."""
    acc = get_owned_account(db, auth, account_id)
    purge_account(db, acc)
    audit.record(db, "account.deleted", org_id=auth.org_id, user=auth.user, request=request, target_type="account", target_id=account_id,
                 details={"name": acc.name})
    db.commit()


def purge_account(db: Session, acc: CustomerAccount) -> None:
    from app.services.retention import delete_scans

    scan_ids = list(db.scalars(select(Scan.id).where(Scan.account_id == acc.id)))
    db.execute(update(Evidence).where(Evidence.account_id == acc.id).values(account_id=None))
    db.execute(delete(Remediation).where(Remediation.organization_id == acc.organization_id, Remediation.scope_key.like(f"account:{acc.id}%")))
    db.execute(delete(CloudResource).where(CloudResource.account_id == acc.id))
    db.execute(delete(CostRecord).where(CostRecord.account_id == acc.id))
    db.execute(delete(Schedule).where(Schedule.account_id == acc.id))
    delete_scans(db, acc.organization_id, scan_ids)
    db.execute(delete(Finding).where(Finding.account_id == acc.id))
    db.delete(acc)


@router.get("/{account_id}/onboarding")
def onboarding(account_id: uuid.UUID, auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    acc = get_owned_account(db, auth, account_id)
    if acc.provider == Provider.KUBERNETES:
        return {
            "collector_command": f'cloudguard collect k8s --account "{acc.name}" --upload',
            "requirements": ["kubectl configured with a read-only context (e.g. a ClusterRole with get/list on core, apps, policy, "
                             "autoscaling and storage resources; no access to Secrets)", "optional: helm, metrics-server for utilisation",
                             "a CloudGuard API key (Settings > API keys) in CLOUDGUARD_API_KEY"],
            "terraform_drift_command": f'terraform plan -refresh-only -out=drift.tfplan && terraform show -json drift.tfplan > drift.json && '
                                       f'cloudguard collect terraform --plan-json drift.json --account "{acc.name}" --upload',
        }
    if acc.provider == Provider.GCP:
        return gcp_onboarding.onboarding_bundle(acc.external_account_id or "", acc.external_id or "", get_settings().gcp_platform_service_account or None,
                                                acc.name, hosted=acc.integration_mode == IntegrationMode.ASSUME_ROLE)
    return onboarding_bundle(get_settings().aws_platform_account_id, acc.external_id or "")


@router.post("/{account_id}/verify", response_model=AccountOut)
def verify(account_id: uuid.UUID, request: Request, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)):
    acc = get_owned_account(db, auth, account_id)
    if acc.integration_mode != IntegrationMode.ASSUME_ROLE or acc.provider not in (Provider.AWS, Provider.GCP):
        raise HTTPException(status.HTTP_409_CONFLICT, "Only hosted AWS (role) and GCP (impersonation) accounts can be verified from the platform")
    if acc.provider == Provider.AWS and not acc.role_arn:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Set the role ARN first")
    if acc.provider == Provider.GCP and not acc.service_account:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Set the service account first")
    try:
        if acc.provider == Provider.GCP:
            reported = gcp_session.verify(acc.service_account or "", acc.external_id or "", acc.external_account_id or "")
        else:
            reported = verify_role(acc.role_arn or "", acc.external_id or "")
    except CloudAccessError as exc:
        acc.status, acc.status_message = AccountStatus.ERROR, f"{exc.code}: {exc}"
        audit.record(db, "account.verify_failed", org_id=auth.org_id, user=auth.user, request=request, target_type="account",
                     target_id=acc.id, details={"error": exc.code})
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Verification failed ({exc.code}). {exc}") from None
    acc.external_account_id = reported
    acc.status, acc.status_message, acc.last_verified_at = AccountStatus.CONNECTED, None, datetime.now(UTC)
    audit.record(db, "account.verified", org_id=auth.org_id, user=auth.user, request=request, target_type="account", target_id=acc.id)
    db.commit()
    return account_out(db, acc)


@router.post("/{account_id}/assessments", response_model=list[ScanOut], status_code=status.HTTP_202_ACCEPTED)
def run_assessment(account_id: uuid.UUID, request: Request, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)):
    acc = get_owned_account(db, auth, account_id)
    scans = start_assessment(db, auth.organization, acc, auth.user.id)
    audit.record(db, "assessment.started", org_id=auth.org_id, user=auth.user, request=request, target_type="account", target_id=acc.id,
                 details={"modules": [s.module for s in scans]}, commit=True)
    return [scan_out(s) for s in scans]


@router.get("/{account_id}/assessments", response_model=list[ScanOut])
def list_assessments(account_id: uuid.UUID, module: str | None = None, limit: int = Query(50, ge=1, le=200),
                     auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    acc = get_owned_account(db, auth, account_id)
    stmt = select(Scan).where(Scan.account_id == acc.id, Scan.organization_id == auth.org_id)
    if module:
        stmt = stmt.where(Scan.module == module)
    return [scan_out(s) for s in db.scalars(stmt.order_by(Scan.created_at.desc()).limit(limit))]


class ResourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    resource_type: str
    resource_id: str
    name: str | None
    region: str | None
    is_public: bool
    attributes: dict
    first_seen_at: datetime
    last_seen_at: datetime
    deleted_at: datetime | None


@router.get("/{account_id}/resources", response_model=list[ResourceOut])
def list_resources(account_id: uuid.UUID, resource_type: str | None = None, public_only: bool = False, include_deleted: bool = False,
                   limit: int = Query(500, ge=1, le=2000), auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    acc = get_owned_account(db, auth, account_id)
    stmt = select(CloudResource).where(CloudResource.account_id == acc.id, CloudResource.organization_id == auth.org_id)
    if resource_type:
        stmt = stmt.where(CloudResource.resource_type == resource_type)
    if public_only:
        stmt = stmt.where(CloudResource.is_public.is_(True))
    if not include_deleted:
        stmt = stmt.where(CloudResource.deleted_at.is_(None))
    return list(db.scalars(stmt.order_by(CloudResource.resource_type, CloudResource.name).limit(limit)))
