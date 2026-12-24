"""Tenant settings, members, invitations and the tenant audit log."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, get_auth, require_admin
from app.core.config import get_settings
from app.core.security import new_url_token
from app.db import get_db
from app.models import AuditEvent, Membership, User, UserToken
from app.models.enums import MembershipRole, TokenPurpose
from app.services import audit
from app.services.notifications import send_email
from app.services.retention import retention_days
from app.services.scan_service import plan_usage

router = APIRouter(tags=["organization"])


class OrgUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    contact_email: EmailStr | None = None
    require_mfa: bool | None = None
    retention_days: int | None = Field(default=None, ge=30, le=3650)


@router.get("/organization")
def get_org(auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    org, pkg = auth.organization, auth.package
    return {"id": org.id, "name": org.name, "status": org.status, "plan": org.plan, "contact_email": org.contact_email,
            "require_mfa": org.require_mfa, "retention_days": retention_days(org), "retention_override": org.retention_days,
            "is_demo": org.is_demo, "package": pkg.as_dict(), "usage": plan_usage(db, org), "created_at": org.created_at}


@router.patch("/organization")
def update_org(body: OrgUpdate, request: Request, auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    org = auth.organization
    changes = body.model_dump(exclude_unset=True)
    if body.require_mfa and not auth.user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Enable MFA on your own account before requiring it for everyone")
    if "retention_days" in changes and body.retention_days:
        max_days = auth.package.limit("retention_days")
        if max_days and body.retention_days > max_days:
            raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED, f"The {auth.package.name} package retains data for up to {max_days} days")
    for k, v in changes.items():
        setattr(org, k, str(v) if k == "contact_email" and v else v)
    audit.record(db, "organization.updated", org_id=org.id, user=auth.user, request=request, target_type="organization", target_id=org.id,
                 details={"fields": sorted(changes), "require_mfa": org.require_mfa})
    db.commit()
    return get_org(auth, db)


class MemberOut(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    email: str
    full_name: str | None
    role: str
    mfa_enabled: bool
    last_login_at: datetime | None
    created_at: datetime


@router.get("/members", response_model=list[MemberOut])
def list_members(auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    rows = db.execute(select(Membership, User).join(User, User.id == Membership.user_id).where(Membership.organization_id == auth.org_id)
                      .order_by(User.email)).all()
    return [MemberOut(id=m.id, user_id=u.id, email=u.email, full_name=u.full_name, role=m.role, mfa_enabled=u.mfa_enabled,
                      last_login_at=u.last_login_at, created_at=m.created_at) for m, u in rows]


class InviteIn(BaseModel):
    email: EmailStr
    role: MembershipRole = MembershipRole.MEMBER


class InviteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str | None
    role: str | None
    expires_at: datetime
    created_at: datetime


def _active_invites(db: Session, org_id: uuid.UUID) -> list[UserToken]:
    return list(db.scalars(select(UserToken).where(UserToken.organization_id == org_id, UserToken.purpose == TokenPurpose.INVITATION,
                                                   UserToken.used_at.is_(None), UserToken.expires_at > datetime.now(UTC))))


@router.get("/members/invitations", response_model=list[InviteOut])
def list_invitations(auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    return _active_invites(db, auth.org_id)


@router.post("/members/invitations", response_model=InviteOut, status_code=status.HTTP_201_CREATED)
def invite(body: InviteIn, request: Request, auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    settings = get_settings()
    if body.role == MembershipRole.OWNER and auth.membership.role != MembershipRole.OWNER:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only owners can invite owners")
    limit = auth.package.max_members
    members = db.scalar(select(func.count()).select_from(Membership).where(Membership.organization_id == auth.org_id)) or 0
    if limit is not None and settings.enforce_plan_limits and members + len(_active_invites(db, auth.org_id)) >= limit:
        raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED, f"The {auth.package.name} package includes {limit} users")
    existing = repo.get_user_by_email(db, body.email)
    if existing and repo.get_membership(db, existing.id, auth.org_id):
        raise HTTPException(status.HTTP_409_CONFLICT, "This person is already a member")
    token, token_hash = new_url_token()
    row = UserToken(purpose=TokenPurpose.INVITATION, token_hash=token_hash, email=body.email.lower(), organization_id=auth.org_id,
                    role=body.role, created_by_id=auth.user.id, expires_at=datetime.now(UTC) + timedelta(days=settings.invitation_expire_days))
    db.add(row)
    db.flush()
    send_email(db, to=body.email, org_id=auth.org_id, kind="invitation", sensitive=True,
               subject=f"You have been invited to {auth.organization.name} on CloudGuard",
               body=(f"{auth.user.full_name or auth.user.email} invited you to join {auth.organization.name} on CloudGuard as {body.role.lower()}.\n\n"
                     f"Accept within {settings.invitation_expire_days} days:\n{settings.public_app_url.rstrip('/')}/invite?token={token}\n"))
    audit.record(db, "member.invited", org_id=auth.org_id, user=auth.user, request=request, target_type="invitation", target_id=row.id,
                 details={"role": body.role})
    db.commit()
    return row


@router.delete("/members/invitations/{invite_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_invitation(invite_id: uuid.UUID, request: Request, auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    row = db.scalar(select(UserToken).where(UserToken.id == invite_id, UserToken.organization_id == auth.org_id,
                                            UserToken.purpose == TokenPurpose.INVITATION))
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Invitation not found")
    row.used_at = datetime.now(UTC)
    audit.record(db, "member.invitation_revoked", org_id=auth.org_id, user=auth.user, request=request, target_type="invitation", target_id=row.id)
    db.commit()


class RoleUpdate(BaseModel):
    role: MembershipRole


def _owned_membership(db: Session, auth: AuthContext, membership_id: uuid.UUID) -> Membership:
    m = db.scalar(select(Membership).where(Membership.id == membership_id, Membership.organization_id == auth.org_id))
    if m is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found")
    return m


def _owner_count(db: Session, org_id: uuid.UUID) -> int:
    return db.scalar(select(func.count()).select_from(Membership).where(Membership.organization_id == org_id,
                                                                        Membership.role == MembershipRole.OWNER)) or 0


@router.patch("/members/{membership_id}", response_model=MemberOut)
def change_role(membership_id: uuid.UUID, body: RoleUpdate, request: Request, auth: AuthContext = Depends(require_admin),
                db: Session = Depends(get_db)):
    m = _owned_membership(db, auth, membership_id)
    if (body.role == MembershipRole.OWNER or m.role == MembershipRole.OWNER) and auth.membership.role != MembershipRole.OWNER:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only owners can grant or remove the owner role")
    if m.role == MembershipRole.OWNER and body.role != MembershipRole.OWNER and _owner_count(db, auth.org_id) <= 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "An organization needs at least one owner")
    old = m.role
    m.role = body.role
    audit.record(db, "member.role_changed", org_id=auth.org_id, user=auth.user, request=request, target_type="user", target_id=m.user_id,
                 details={"from": old, "to": body.role})
    db.commit()
    u = db.get(User, m.user_id)
    return MemberOut(id=m.id, user_id=u.id, email=u.email, full_name=u.full_name, role=m.role, mfa_enabled=u.mfa_enabled,
                     last_login_at=u.last_login_at, created_at=m.created_at)


@router.delete("/members/{membership_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(membership_id: uuid.UUID, request: Request, auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    m = _owned_membership(db, auth, membership_id)
    if m.role == MembershipRole.OWNER and (auth.membership.role != MembershipRole.OWNER or _owner_count(db, auth.org_id) <= 1):
        raise HTTPException(status.HTTP_409_CONFLICT, "The last owner cannot be removed")
    audit.record(db, "member.removed", org_id=auth.org_id, user=auth.user, request=request, target_type="user", target_id=m.user_id)
    db.delete(m)
    db.commit()


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    actor_type: str
    actor_label: str | None
    action: str
    target_type: str | None
    target_id: str | None
    ip_address: str | None
    details: dict | None
    created_at: datetime


@router.get("/audit-events", response_model=list[AuditEventOut])
def audit_events(action: str | None = Query(None, max_length=80), limit: int = Query(200, ge=1, le=1000),
                 auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    stmt = select(AuditEvent).where(AuditEvent.organization_id == auth.org_id)
    if action:
        stmt = stmt.where(AuditEvent.action.like(f"{action}%"))
    return list(db.scalars(stmt.order_by(AuditEvent.created_at.desc()).limit(limit)))
