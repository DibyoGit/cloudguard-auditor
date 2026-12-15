from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, client_ip, get_auth, login_limiter
from app.core.config import get_settings
from app.core.plans import PLANS
from app.core.security import create_access_token, hash_password, verify_password
from app.db import get_db
from app.models import Membership, Organization, Project, User
from app.models.enums import MembershipRole, Plan
from app.schemas import LoginRequest, MeResponse, OrganizationOut, RegisterRequest, TokenResponse
from app.services.scan_service import plan_usage

router = APIRouter(prefix="/auth", tags=["auth"])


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


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    login_limiter.check(f"register:{client_ip(request)}", get_settings().login_rate_limit_per_minute)
    if repo.get_user_by_email(db, body.email):
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists")
    user = User(email=body.email.lower(), full_name=body.full_name, password_hash=hash_password(body.password))
    org = Organization(name=body.organization_name.strip(), plan=Plan.FREE)
    db.add_all([user, org])
    db.flush()
    db.add(Membership(organization_id=org.id, user_id=user.id, role=MembershipRole.OWNER))
    db.add(Project(organization_id=org.id, name="Default", description="Created automatically"))
    db.commit()
    token, expires_in = create_access_token(user.id)
    _set_session(response, token, expires_in)
    return TokenResponse(access_token=token, expires_in=expires_in)


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    settings = get_settings()
    login_limiter.check(f"login:{client_ip(request)}", settings.login_rate_limit_per_minute)
    login_limiter.check(f"login-email:{body.email.lower()}", settings.login_rate_limit_per_minute)
    user = repo.get_user_by_email(db, body.email)
    if not verify_password(body.password, user.password_hash if user else None) or not user or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    token, expires_in = create_access_token(user.id)
    _set_session(response, token, expires_in)
    return TokenResponse(access_token=token, expires_in=expires_in)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(response: Response):
    response.delete_cookie(get_settings().session_cookie_name, path="/")


@router.get("/me", response_model=MeResponse)
def me(auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return MeResponse(
        id=auth.user.id,
        email=auth.user.email,
        full_name=auth.user.full_name,
        role=auth.membership.role,
        organization=OrganizationOut.model_validate(auth.organization),
        usage=plan_usage(db, auth.organization),
    )


plans_router = APIRouter(tags=["plans"])


@plans_router.get("/plans")
def plans():
    return [{"id": key, **asdict(value)} for key, value in PLANS.items()]
