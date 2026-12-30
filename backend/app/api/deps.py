from __future__ import annotations

import logging
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app import repositories as repo
from app.core.config import get_settings
from app.core.plans import PlanLimits, limits_for
from app.core.security import API_KEY_PREFIX, decode_token, hash_api_key
from app.db import bypass_rls, get_db, set_tenant
from app.models import ApiKey, Membership, Organization, User
from app.models.enums import WRITE_ROLES, MembershipRole, OrgStatus

log = logging.getLogger(__name__)

CSRF_HEADER = "x-cloudguard-csrf"
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
ROLE_RANK = {MembershipRole.VIEWER: 0, MembershipRole.MEMBER: 1, MembershipRole.ADMIN: 2, MembershipRole.OWNER: 3}
# Routes a user who must enrol in MFA can still reach.
_MFA_ENROLMENT_PATHS = ("/api/v1/auth/",)


@dataclass
class AuthContext:
    user: User
    membership: Membership
    organization: Organization

    @property
    def org_id(self) -> uuid.UUID:
        return self.organization.id

    @property
    def can_write(self) -> bool:
        return self.membership.role in WRITE_ROLES

    @property
    def is_admin(self) -> bool:
        return self.membership.role in (MembershipRole.OWNER, MembershipRole.ADMIN)

    @property
    def package(self) -> PlanLimits:
        return limits_for(self.organization.plan)


def _unauthorized() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})


def mfa_required_for(user: User, org: Organization | None) -> bool:
    settings = get_settings()
    return bool((org is not None and org.require_mfa) or (user.is_platform_admin and settings.require_admin_mfa))


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    settings = get_settings()
    token = None
    via_cookie = False
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    else:
        token = request.cookies.get(settings.session_cookie_name)
        via_cookie = token is not None
    if not token or token.startswith(API_KEY_PREFIX):
        raise _unauthorized()

    # Cookie-authenticated state-changing requests must carry a custom header, which a
    # cross-site form or simple request cannot set (CSRF protection, on top of SameSite=Lax).
    if via_cookie and request.method not in _SAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing CSRF header")

    decoded = decode_token(token)
    if decoded is None:
        raise _unauthorized()
    user_id, version = decoded
    user = db.get(User, user_id)
    if user is None or not user.is_active or user.token_version != version:
        raise _unauthorized()
    request.state.user_id = user.id
    return user


def get_auth(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    x_organization_id: uuid.UUID | None = Header(default=None),
) -> AuthContext:
    # The organization is resolved from the user's own memberships; a client-supplied id
    # is only used to choose between organizations the user already belongs to.
    membership = repo.get_membership(db, user.id, x_organization_id)
    if membership is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No access to this organization")
    org = membership.organization
    if org.status == OrgStatus.SUSPENDED and not user.is_platform_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This organization is suspended. Contact your CloudGuard administrator.")
    if mfa_required_for(user, org) and not user.mfa_enabled and not request.url.path.startswith(_MFA_ENROLMENT_PATHS):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "mfa_enrollment_required")
    set_tenant(db, org.id)
    request.state.org_id = org.id
    return AuthContext(user=user, membership=membership, organization=org)


def require_writer(auth: AuthContext = Depends(get_auth)) -> AuthContext:
    if not auth.can_write:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Your role does not allow this action")
    return auth


def require_admin(auth: AuthContext = Depends(get_auth)) -> AuthContext:
    if not auth.is_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only organization owners and admins can do this")
    return auth


def require_module(module: str, write: bool = False) -> Callable[..., AuthContext]:
    """Entitlement check: the tenant's package must include the module."""

    def _dep(auth: AuthContext = Depends(require_writer if write else get_auth)) -> AuthContext:
        if not auth.package.has_module(module):
            raise HTTPException(
                status.HTTP_402_PAYMENT_REQUIRED,
                f"The {module} module is not included in the {auth.package.name} package.",
            )
        return auth

    return _dep


def require_platform_admin(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> User:
    if not user.is_platform_admin:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")  # do not reveal the admin surface
    if get_settings().require_admin_mfa and not user.mfa_enabled:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "mfa_enrollment_required")
    bypass_rls(db)
    request.state.user_id = user.id
    return user


class RateLimiter:
    """Sliding-window limiter. In-process by default; RATE_LIMIT_BACKEND=redis shares state across instances."""

    def __init__(self, name: str = "default") -> None:
        self.name = name
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def _redis_hit(self, key: str, limit: int, window: float) -> bool | None:
        try:
            from redis import Redis

            r = Redis.from_url(get_settings().redis_url, socket_connect_timeout=0.5, socket_timeout=0.5)
            bucket = f"cg:rl:{self.name}:{key}:{int(time.time() // window)}"
            pipe = r.pipeline()
            pipe.incr(bucket)
            pipe.expire(bucket, int(window) + 1)
            count = pipe.execute()[0]
            return int(count) <= limit
        except Exception:  # noqa: BLE001 - fall back to the in-process limiter
            log.warning("redis rate limiter unavailable; using in-process limiter")
            return None

    def check(self, key: str, limit: int, window: float = 60.0) -> None:
        if get_settings().rate_limit_backend == "redis":
            allowed = self._redis_hit(key, limit, window)
            if allowed is not None:
                if not allowed:
                    raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests, try again in a minute")
                return
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > window:
                hits.popleft()
            if len(hits) >= limit:
                raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests, try again in a minute")
            hits.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


login_limiter = RateLimiter("login")
ingest_limiter = RateLimiter("ingest")
api_limiter = RateLimiter("api")


def get_api_key(request: Request, db: Session = Depends(get_db)) -> ApiKey:
    """Authenticates CI/CLI requests by organization API key (Authorization: Bearer cg_...)."""
    auth_header = request.headers.get("authorization", "")
    key = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    if not key.startswith(API_KEY_PREFIX):
        raise _unauthorized()
    api_key = repo.get_api_key_by_hash(db, hash_api_key(key))
    if api_key is None or api_key.revoked_at is not None:
        raise _unauthorized()
    if api_key.organization.status == OrgStatus.SUSPENDED:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This organization is suspended")
    ingest_limiter.check(f"key:{api_key.id}", limit=30)
    api_key.last_used_at = datetime.now(UTC)
    set_tenant(db, api_key.organization_id)
    request.state.org_id = api_key.organization_id
    return api_key


def client_ip(request: Request) -> str:
    # CLIENT_IP_HEADER (e.g. cf-connecting-ip) is only trustworthy when every request must pass through
    # that proxy; the staging frontend enforces this with an origin secret only the proxy adds.
    header = get_settings().client_ip_header
    if header:
        value = (request.headers.get(header) or "").strip()
        if value and len(value) <= 64:
            return value
    return request.client.host if request.client else "unknown"
