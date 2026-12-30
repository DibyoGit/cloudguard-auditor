"""Authentication: registration, login with lockout and TOTP MFA, password reset, sessions."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, client_ip, get_auth, get_current_user, login_limiter, mfa_required_for
from app.core import totp
from app.core.config import get_settings
from app.core.crypto import decrypt, encrypt
from app.core.plans import all_packages
from app.core.security import (
    create_access_token,
    decode_token,
    hash_password,
    hash_url_token,
    new_url_token,
    validate_password_strength,
    verify_password,
)
from app.db import get_db, set_tenant
from app.models import Membership, Organization, Project, User, UserToken
from app.models.enums import MembershipRole, OrgStatus, Plan, TokenPurpose
from app.schemas import LoginRequest, MeResponse, OrganizationOut, RegisterRequest, TokenResponse
from app.services import audit
from app.services.notifications import send_email
from app.services.scan_service import plan_usage

router = APIRouter(prefix="/auth", tags=["auth"])


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:  # SQLite returns naive datetimes
        return dt.replace(tzinfo=UTC)
    return dt


def _set_session(response: Response, token: str, expires_in: int) -> None:
    settings = get_settings()
    response.set_cookie(
        settings.session_cookie_name,
        token,
        max_age=expires_in,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def _issue_session(db: Session, user: User, response: Response) -> TokenResponse:
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = _now()
    token, expires_in = create_access_token(user.id, user.token_version)
    _set_session(response, token, expires_in)
    return TokenResponse(access_token=token, expires_in=expires_in)


class LoginResponse(TokenResponse):
    access_token: str = ""
    mfa_required: bool = False
    mfa_token: str | None = None


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    if get_settings().registration_mode == "invite":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Sign-up is by invitation only. Ask your CloudGuard administrator for an invitation.")
    login_limiter.check(f"register:{client_ip(request)}", get_settings().login_rate_limit_per_minute)
    if repo.get_user_by_email(db, body.email):
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists")
    user = User(email=body.email.lower(), full_name=body.full_name, password_hash=hash_password(body.password))
    org = Organization(name=body.organization_name.strip(), plan=Plan.FREE, status=OrgStatus.TRIAL, contact_email=body.email.lower())
    db.add_all([user, org])
    db.flush()
    set_tenant(db, org.id)
    db.add(Membership(organization_id=org.id, user_id=user.id, role=MembershipRole.OWNER))
    db.add(Project(organization_id=org.id, name="Default", description="Created automatically"))
    audit.record(db, "auth.register", org_id=org.id, user=user, request=request, target_type="organization", target_id=org.id)
    db.commit()
    token, expires_in = create_access_token(user.id, user.token_version)
    _set_session(response, token, expires_in)
    return TokenResponse(access_token=token, expires_in=expires_in)


@router.post("/login", response_model=LoginResponse)
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    settings = get_settings()
    login_limiter.check(f"login:{client_ip(request)}", settings.login_rate_limit_per_minute)
    login_limiter.check(f"login-email:{body.email.lower()}", settings.login_rate_limit_per_minute)
    user = repo.get_user_by_email(db, body.email)
    locked = user is not None and _aware(user.locked_until) is not None and _aware(user.locked_until) > _now()
    password_ok = verify_password(body.password, user.password_hash if user else None)
    if locked or not password_ok or not user or not user.is_active:
        if user is not None and not locked and not password_ok:
            user.failed_logins += 1
            if user.failed_logins >= settings.max_failed_logins:
                user.locked_until = _now() + timedelta(minutes=settings.lockout_minutes)
                user.failed_logins = 0
                audit.record(db, "auth.lockout", user=user, request=request, target_type="user", target_id=user.id)
        audit.record(db, "auth.login_failed", user=user, request=request, details={"locked": locked}, commit=True)
        # Same message for unknown e-mail, wrong password and locked account (no account enumeration).
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")

    if user.mfa_enabled:
        mfa_token, _ = create_access_token(user.id, user.token_version, token_type="mfa", minutes=settings.mfa_token_expire_minutes)
        db.commit()
        return LoginResponse(mfa_required=True, mfa_token=mfa_token, expires_in=settings.mfa_token_expire_minutes * 60)

    result = _issue_session(db, user, response)
    audit.record(db, "auth.login", user=user, request=request)
    db.commit()
    return LoginResponse(**result.model_dump())


class MfaLogin(BaseModel):
    mfa_token: str = Field(max_length=2000)
    code: str = Field(min_length=6, max_length=20)


def _check_mfa_code(user: User, code: str) -> bool:
    """TOTP code (replay-protected) or a single-use recovery code."""
    secret = decrypt(user.mfa_secret_enc) if user.mfa_secret_enc else None
    if secret:
        step = totp.verify(secret, code)
        if step is not None and (user.mfa_last_step is None or step > user.mfa_last_step):
            user.mfa_last_step = step
            return True
    hashed = totp.hash_recovery_code(code)
    codes = list(user.mfa_recovery_hashes or [])
    if hashed in codes:
        codes.remove(hashed)
        user.mfa_recovery_hashes = codes
        return True
    return False


@router.post("/mfa/verify", response_model=TokenResponse)
def mfa_verify(body: MfaLogin, request: Request, response: Response, db: Session = Depends(get_db)):
    login_limiter.check(f"mfa:{client_ip(request)}", get_settings().login_rate_limit_per_minute)
    decoded = decode_token(body.mfa_token, token_type="mfa")
    user = db.get(User, decoded[0]) if decoded else None
    if user is None or not user.is_active or user.token_version != decoded[1] or not user.mfa_enabled:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "The sign-in session expired. Sign in again.")
    login_limiter.check(f"mfa-user:{user.id}", 5)
    if not _check_mfa_code(user, body.code):
        audit.record(db, "auth.mfa_failed", user=user, request=request, commit=True)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid authentication code")
    result = _issue_session(db, user, response)
    audit.record(db, "auth.login", user=user, request=request, details={"mfa": True})
    db.commit()
    return result


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(response: Response):
    response.delete_cookie(get_settings().session_cookie_name, path="/")


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
def logout_all(request: Request, response: Response, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Invalidates every session token of the current user."""
    user.token_version += 1
    audit.record(db, "auth.logout_all", user=user, request=request)
    db.commit()
    response.delete_cookie(get_settings().session_cookie_name, path="/")


class MembershipOut(BaseModel):
    organization_id: uuid.UUID
    organization_name: str
    role: str
    plan: str


@router.get("/me", response_model=MeResponse)
def me(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db), auth: AuthContext = Depends(get_auth)):
    pkg = auth.package
    return MeResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=auth.membership.role,
        organization=OrganizationOut.model_validate(auth.organization),
        usage=plan_usage(db, auth.organization),
        is_platform_admin=user.is_platform_admin,
        mfa_enabled=user.mfa_enabled,
        mfa_required=mfa_required_for(user, auth.organization),
        modules=list(pkg.modules),
        package={"code": pkg.code, "name": pkg.name, "limits": pkg.limits, "features": pkg.features},
        memberships=[
            {"organization_id": m.organization_id, "organization_name": m.organization.name, "role": m.role, "plan": m.organization.plan}
            for m in repo.list_memberships(db, user.id)
        ],
    )


# --- MFA enrolment ------------------------------------------------------------------
class MfaSetupOut(BaseModel):
    secret: str
    otpauth_uri: str


class MfaCode(BaseModel):
    code: str = Field(min_length=6, max_length=20)


class MfaEnabledOut(BaseModel):
    recovery_codes: list[str]


@router.post("/mfa/setup", response_model=MfaSetupOut)
def mfa_setup(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is already enabled")
    secret = totp.new_secret()
    user.mfa_pending_secret_enc = encrypt(secret)
    db.commit()
    return MfaSetupOut(secret=secret, otpauth_uri=totp.provisioning_uri(secret, user.email))


@router.post("/mfa/enable", response_model=MfaEnabledOut)
def mfa_enable(body: MfaCode, request: Request, response: Response, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    secret = decrypt(user.mfa_pending_secret_enc) if user.mfa_pending_secret_enc else None
    step = totp.verify(secret, body.code) if secret else None
    if step is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid code. Check the time on your device and try again.")
    codes = totp.recovery_codes()
    user.mfa_secret_enc, user.mfa_pending_secret_enc = user.mfa_pending_secret_enc, None
    user.mfa_enabled, user.mfa_last_step = True, step
    user.mfa_recovery_hashes = [totp.hash_recovery_code(c) for c in codes]
    user.token_version += 1
    audit.record(db, "auth.mfa_enabled", user=user, request=request)
    _issue_session(db, user, response)  # keep this browser signed in with the new token version
    db.commit()
    return MfaEnabledOut(recovery_codes=codes)


@router.post("/mfa/disable", status_code=status.HTTP_204_NO_CONTENT)
def mfa_disable(body: MfaCode, request: Request, response: Response, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not user.mfa_enabled:
        return
    memberships = repo.list_memberships(db, user.id)
    if any(mfa_required_for(user, m.organization) for m in memberships):
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is required for your account and cannot be disabled")
    if not _check_mfa_code(user, body.code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid authentication code")
    user.mfa_enabled = False
    user.mfa_secret_enc = None
    user.mfa_recovery_hashes = None
    user.token_version += 1
    audit.record(db, "auth.mfa_disabled", user=user, request=request)
    _issue_session(db, user, response)
    db.commit()


# --- password -------------------------------------------------------------------------
class PasswordChange(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=10, max_length=128)

    _strong = field_validator("new_password")(classmethod(lambda cls, v: validate_password_strength(v)))


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    new_password: str = Field(min_length=10, max_length=128)

    _strong = field_validator("new_password")(classmethod(lambda cls, v: validate_password_strength(v)))


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(body: PasswordChange, request: Request, response: Response, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1
    audit.record(db, "auth.password_changed", user=user, request=request)
    _issue_session(db, user, response)
    db.commit()


@router.post("/password-reset/request", status_code=status.HTTP_202_ACCEPTED)
def request_password_reset(body: PasswordResetRequest, request: Request, db: Session = Depends(get_db)):
    """Always returns 202 so the endpoint cannot be used to discover accounts."""
    settings = get_settings()
    login_limiter.check(f"reset:{client_ip(request)}", 5)
    login_limiter.check(f"reset-email:{body.email.lower()}", 3)
    user = repo.get_user_by_email(db, body.email)
    if user is not None and user.is_active:
        token, token_hash = new_url_token()
        db.add(
            UserToken(
                purpose=TokenPurpose.PASSWORD_RESET,
                token_hash=token_hash,
                user_id=user.id,
                expires_at=_now() + timedelta(minutes=settings.password_reset_expire_minutes),
            )
        )
        link = f"{settings.public_app_url.rstrip('/')}/reset-password?token={token}"
        send_email(
            db,
            to=user.email,
            subject="Reset your CloudGuard password",
            body=(
                f"A password reset was requested for your CloudGuard account.\n\nOpen this link within "
                f"{settings.password_reset_expire_minutes} minutes to choose a new password:\n{link}\n\n"
                "If you did not request this, ignore this e-mail; your password is unchanged."
            ),
            kind="password_reset",
            sensitive=True,
        )
        audit.record(db, "auth.password_reset_requested", user=user, request=request)
        db.commit()
    return {"detail": "If an account exists for this e-mail, a reset link has been sent."}


@router.post("/password-reset/confirm", status_code=status.HTTP_204_NO_CONTENT)
def confirm_password_reset(body: PasswordResetConfirm, request: Request, db: Session = Depends(get_db)):
    login_limiter.check(f"reset-confirm:{client_ip(request)}", 10)
    row = db.scalar(select(UserToken).where(UserToken.token_hash == hash_url_token(body.token)))
    if row is None or row.purpose != TokenPurpose.PASSWORD_RESET or row.used_at is not None or _aware(row.expires_at) < _now():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This reset link is invalid or has expired")
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This reset link is invalid or has expired")
    row.used_at = _now()
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1
    user.failed_logins, user.locked_until = 0, None
    audit.record(db, "auth.password_reset", user=user, request=request)
    db.commit()


# --- invitations ----------------------------------------------------------------------
class InvitationAccept(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    full_name: str | None = Field(default=None, max_length=200)
    password: str | None = Field(default=None, max_length=128)  # required for a new account


class InvitationInfo(BaseModel):
    email: str
    organization_name: str
    role: str
    existing_account: bool


def _invitation(db: Session, token: str) -> UserToken:
    row = db.scalar(select(UserToken).where(UserToken.token_hash == hash_url_token(token)))
    if row is None or row.purpose != TokenPurpose.INVITATION or row.used_at is not None or _aware(row.expires_at) < _now():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This invitation is invalid or has expired")
    return row


@router.get("/invitations/{token}", response_model=InvitationInfo)
def invitation_info(token: str, request: Request, db: Session = Depends(get_db)):
    login_limiter.check(f"invite:{client_ip(request)}", 20)
    row = _invitation(db, token)
    org = db.get(Organization, row.organization_id)
    return InvitationInfo(
        email=row.email, organization_name=org.name, role=row.role, existing_account=repo.get_user_by_email(db, row.email) is not None
    )


@router.post("/invitations/accept", response_model=TokenResponse)
def accept_invitation(body: InvitationAccept, request: Request, response: Response, db: Session = Depends(get_db)):
    login_limiter.check(f"invite:{client_ip(request)}", 20)
    row = _invitation(db, body.token)
    user = repo.get_user_by_email(db, row.email)
    if user is None:
        if not body.password:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Choose a password to create your account")
        try:
            validate_password_strength(body.password)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
        user = User(email=row.email, full_name=body.full_name, password_hash=hash_password(body.password))
        db.add(user)
        db.flush()
    elif not body.password or not verify_password(body.password, user.password_hash):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Enter the password of your existing account to accept")
    if repo.get_membership(db, user.id, row.organization_id) is None:
        db.add(Membership(organization_id=row.organization_id, user_id=user.id, role=row.role or MembershipRole.VIEWER))
    row.used_at = _now()
    audit.record(db, "member.joined", org_id=row.organization_id, user=user, request=request, details={"role": row.role})
    result = _issue_session(db, user, response)
    db.commit()
    return result


plans_router = APIRouter(tags=["plans"])


@plans_router.get("/plans")
def plans():
    """Public package catalogue (modules, limits, features)."""
    return [p.as_dict() for p in all_packages() if p.is_public]


# re-exported for tests that build an org without registering
__all__ = ["router", "plans_router", "OrgStatus"]
