"""Platform administration (the CloudGuard operator): tenants, packages, users, activity.

Every route requires users.is_platform_admin (and MFA when REQUIRE_ADMIN_MFA / production).
Non-admins get 404 so the surface is not advertised. Admin routes bypass row-level security
deliberately and every change is written to the audit log. Admins see metadata (counts,
scores, statuses), not finding details; to work inside a tenant they grant themselves an
audited membership (POST /admin/tenants/{id}/access).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import require_platform_admin
from app.core.config import get_settings
from app.core.plans import ALL_MODULES, all_packages, invalidate_cache, limits_for
from app.core.security import new_url_token
from app.db import get_db
from app.models import AuditEvent, CustomerAccount, Membership, Notification, Organization, Package, Project, Scan, User, UserToken
from app.models.enums import MembershipRole, OrgStatus, TokenPurpose
from app.services import audit
from app.services.notifications import send_email
from app.services.retention import purge_tenant

router = APIRouter(prefix="/admin", tags=["platform-admin"])


def _tenant(db: Session, org: Organization) -> dict:
    since = datetime.now(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    last = db.scalar(select(func.max(Scan.created_at)).where(Scan.organization_id == org.id))
    return {
        "id": str(org.id), "name": org.name, "plan": org.plan, "package": limits_for(org.plan).name, "status": org.status,
        "is_demo": org.is_demo, "require_mfa": org.require_mfa, "retention_days": org.retention_days, "contact_email": org.contact_email, "created_at": org.created_at,
        "members": db.scalar(select(func.count()).select_from(Membership).where(Membership.organization_id == org.id)) or 0,
        "accounts": db.scalar(select(func.count()).select_from(CustomerAccount).where(CustomerAccount.organization_id == org.id)) or 0,
        "projects": db.scalar(select(func.count()).select_from(Project).where(Project.organization_id == org.id)) or 0,
        "assessments_this_month": db.scalar(select(func.count()).select_from(Scan).where(Scan.organization_id == org.id, Scan.created_at >= since)) or 0,
        "last_activity_at": last,
    }


@router.get("/stats")
def stats(admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    week = datetime.now(UTC) - timedelta(days=7)
    by_plan = dict(db.execute(select(Organization.plan, func.count()).group_by(Organization.plan)).all())
    mrr = sum((limits_for(p).monthly_price_usd or 0) * n for p, n in by_plan.items())
    return {
        "tenants": sum(by_plan.values()), "tenants_by_plan": by_plan,
        "active_tenants": db.scalar(select(func.count()).select_from(Organization).where(Organization.status == OrgStatus.ACTIVE)) or 0,
        "users": db.scalar(select(func.count()).select_from(User)) or 0,
        "assessments_7d": db.scalar(select(func.count()).select_from(Scan).where(Scan.created_at >= week)) or 0,
        "failed_assessments_7d": db.scalar(select(func.count()).select_from(Scan).where(Scan.created_at >= week, Scan.status == "FAILED")) or 0,
        "list_price_mrr_usd": mrr,
        "mrr_note": "List-price estimate from package prices; billing is not integrated.",
    }


@router.get("/tenants")
def tenants(admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    return [_tenant(db, o) for o in db.scalars(select(Organization).order_by(Organization.name))]


class TenantCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    plan: str = Field(max_length=30)
    owner_email: EmailStr
    status: OrgStatus = OrgStatus.ACTIVE
    is_demo: bool = False


@router.post("/tenants", status_code=status.HTTP_201_CREATED)
def create_tenant(body: TenantCreate, request: Request, admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    """Customer onboarding: creates the tenant and e-mails an owner invitation."""
    if body.plan not in {p.code for p in all_packages()}:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown package")
    org = Organization(name=body.name.strip(), plan=body.plan, status=body.status, contact_email=body.owner_email.lower(), is_demo=body.is_demo)
    db.add(org)
    db.flush()
    db.add(Project(organization_id=org.id, name="Default", description="Created automatically"))
    token, token_hash = new_url_token()
    settings = get_settings()
    db.add(UserToken(purpose=TokenPurpose.INVITATION, token_hash=token_hash, email=body.owner_email.lower(), organization_id=org.id,
                     role=MembershipRole.OWNER, created_by_id=admin.id, expires_at=datetime.now(UTC) + timedelta(days=settings.invitation_expire_days)))
    send_email(db, to=body.owner_email, org_id=org.id, kind="invitation", sensitive=True, subject=f"Your CloudGuard workspace for {org.name}",
               body=f"Your CloudGuard workspace is ready. Accept the invitation to set up your account:\n"
                    f"{settings.public_app_url.rstrip('/')}/invite?token={token}\n")
    audit.record(db, "admin.tenant_created", org_id=org.id, user=admin, request=request, target_type="organization", target_id=org.id,
                 details={"plan": body.plan})
    db.commit()
    return _tenant(db, org)


class TenantUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    plan: str | None = Field(default=None, max_length=30)
    status: OrgStatus | None = None
    retention_days: int | None = Field(default=None, ge=30, le=3650)
    require_mfa: bool | None = None
    is_demo: bool | None = None


def _org(db: Session, org_id: uuid.UUID) -> Organization:
    org = db.get(Organization, org_id)
    if org is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Tenant not found")
    return org


@router.patch("/tenants/{org_id}")
def update_tenant(org_id: uuid.UUID, body: TenantUpdate, request: Request, admin: User = Depends(require_platform_admin),
                  db: Session = Depends(get_db)):
    org = _org(db, org_id)
    changes = body.model_dump(exclude_unset=True)
    if body.plan and body.plan not in {p.code for p in all_packages()}:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown package")
    for k, v in changes.items():
        setattr(org, k, v)
    audit.record(db, "admin.tenant_updated", org_id=org.id, user=admin, request=request, target_type="organization", target_id=org.id,
                 details={k: str(v) for k, v in changes.items()})
    db.commit()
    return _tenant(db, org)


class TenantDelete(BaseModel):
    confirm_name: str


@router.post("/tenants/{org_id}/delete", status_code=status.HTTP_204_NO_CONTENT)
def delete_tenant(org_id: uuid.UUID, body: TenantDelete, request: Request, admin: User = Depends(require_platform_admin),
                  db: Session = Depends(get_db)):
    """Permanently deletes the tenant's data and files (customer off-boarding / deletion request)."""
    org = _org(db, org_id)
    if body.confirm_name != org.name:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Type the tenant name exactly to confirm")
    audit.record(db, "admin.tenant_deleted", user=admin, request=request, target_type="organization", target_id=org.id,
                 details={"name": org.name}, commit=True)
    purge_tenant(db, org.id)


@router.post("/tenants/{org_id}/access")
def grant_access(org_id: uuid.UUID, request: Request, admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    """Adds the admin to the tenant as ADMIN (managed-service delivery). Visible to the tenant in its member list and audit log."""
    org = _org(db, org_id)
    if repo.get_membership(db, admin.id, org.id) is None:
        db.add(Membership(organization_id=org.id, user_id=admin.id, role=MembershipRole.ADMIN))
    audit.record(db, "admin.tenant_access_granted", org_id=org.id, user=admin, request=request, target_type="organization", target_id=org.id)
    db.commit()
    return {"organization_id": str(org.id)}


@router.get("/packages")
def packages(admin: User = Depends(require_platform_admin)):
    return [p.as_dict() | {"sort_order": p.sort_order} for p in all_packages()]


class PackageIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=2000)
    monthly_price_usd: int | None = Field(default=None, ge=0, le=1_000_000)
    modules: list[str]
    limits: dict[str, int | None] = Field(default_factory=dict)
    features: dict[str, bool | list[str] | int | str] = Field(default_factory=dict)
    is_public: bool = True
    sort_order: int = 0


@router.put("/packages/{code}")
def upsert_package(code: str, body: PackageIn, request: Request, admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    code = code.upper()
    if not code.isidentifier() or len(code) > 30:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Package codes are upper-case identifiers")
    bad = [m for m in body.modules if m not in ALL_MODULES]
    if bad:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Unknown modules: {', '.join(bad)}")
    row = db.get(Package, code) or Package(code=code)
    for k, v in body.model_dump().items():
        setattr(row, k, v)
    row.updated_at = datetime.now(UTC)
    db.add(row)
    audit.record(db, "admin.package_updated", user=admin, request=request, target_type="package", target_id=code)
    db.commit()
    invalidate_cache()
    return limits_for(code).as_dict()


@router.get("/users")
def users(q: str | None = Query(None, max_length=200), admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    stmt = select(User)
    if q:
        stmt = stmt.where(func.lower(User.email).like(f"%{q.lower()}%"))
    out = []
    for u in db.scalars(stmt.order_by(User.email).limit(500)):
        out.append({"id": str(u.id), "email": u.email, "full_name": u.full_name, "is_active": u.is_active, "is_platform_admin": u.is_platform_admin,
                    "mfa_enabled": u.mfa_enabled, "last_login_at": u.last_login_at, "locked": bool(u.locked_until and u.locked_until.replace(
                        tzinfo=u.locked_until.tzinfo or UTC) > datetime.now(UTC)),
                    "organizations": [{"id": str(m.organization_id), "name": m.organization.name, "role": m.role}
                                      for m in repo.list_memberships(db, u.id)]})
    return out


class UserAdminUpdate(BaseModel):
    is_active: bool | None = None
    unlock: bool | None = None
    reset_mfa: bool | None = None


@router.patch("/users/{user_id}")
def update_user(user_id: uuid.UUID, body: UserAdminUpdate, request: Request, admin: User = Depends(require_platform_admin),
                db: Session = Depends(get_db)):
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if u.id == admin.id and body.is_active is False:
        raise HTTPException(status.HTTP_409_CONFLICT, "You cannot deactivate yourself")
    if body.is_active is not None:
        u.is_active = body.is_active
        u.token_version += 1
    if body.unlock:
        u.locked_until, u.failed_logins = None, 0
    if body.reset_mfa:
        u.mfa_enabled, u.mfa_secret_enc, u.mfa_recovery_hashes = False, None, None
        u.token_version += 1
    audit.record(db, "admin.user_updated", user=admin, request=request, target_type="user", target_id=u.id,
                 details=body.model_dump(exclude_unset=True))
    db.commit()
    return {"id": str(u.id), "is_active": u.is_active, "mfa_enabled": u.mfa_enabled}


@router.get("/assessments")
def assessments(limit: int = Query(100, ge=1, le=500), admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    orgs = {o.id: o.name for o in db.scalars(select(Organization))}
    return [{"id": str(s.id), "organization": orgs.get(s.organization_id), "organization_id": str(s.organization_id), "module": s.module,
             "source": s.source, "status": s.status, "score": s.security_score, "findings": s.total_findings, "created_at": s.created_at,
             "error": s.error_message} for s in db.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(limit))]


@router.get("/audit-events")
def admin_audit(action: str | None = Query(None, max_length=80), org_id: uuid.UUID | None = None, limit: int = Query(200, ge=1, le=1000),
                admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    stmt = select(AuditEvent)
    if action:
        stmt = stmt.where(AuditEvent.action.like(f"{action}%"))
    if org_id:
        stmt = stmt.where(AuditEvent.organization_id == org_id)
    return [{"id": str(e.id), "organization_id": str(e.organization_id) if e.organization_id else None, "actor_type": e.actor_type,
             "actor_label": e.actor_label, "action": e.action, "target_type": e.target_type, "target_id": e.target_id,
             "ip_address": e.ip_address, "details": e.details, "created_at": e.created_at}
            for e in db.scalars(stmt.order_by(AuditEvent.created_at.desc()).limit(limit))]


@router.get("/outbox")
def outbox(limit: int = Query(100, ge=1, le=500), admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    """E-mail log. Bodies of sensitive messages (reset links, invitations) are only shown outside production, for local testing."""
    show_sensitive = get_settings().environment != "production"
    return [{"id": str(n.id), "organization_id": str(n.organization_id) if n.organization_id else None, "recipient": n.recipient,
             "subject": n.subject, "kind": n.kind, "status": n.status, "error": n.error, "created_at": n.created_at,
             "body": n.body if (show_sensitive or not n.sensitive) else "(hidden: contains a sign-in link)"}
            for n in db.scalars(select(Notification).order_by(Notification.created_at.desc()).limit(limit))]
