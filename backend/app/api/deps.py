from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app import repositories as repo
from app.core.config import get_settings
from app.core.security import API_KEY_PREFIX, decode_access_token, hash_api_key
from app.db import get_db
from app.models import ApiKey, Membership, Organization, User
from app.models.enums import WRITE_ROLES

CSRF_HEADER = "x-cloudguard-csrf"
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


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


def _unauthorized() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})


def get_auth(
    request: Request,
    db: Session = Depends(get_db),
    x_organization_id: uuid.UUID | None = Header(default=None),
) -> AuthContext:
    settings = get_settings()
    token = None
    via_cookie = False
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    else:
        token = request.cookies.get(settings.session_cookie_name)
        via_cookie = token is not None
    if not token:
        raise _unauthorized()

    # Cookie-authenticated state-changing requests must carry a custom header, which a
    # cross-site form or simple request cannot set (CSRF protection, on top of SameSite=Lax).
    if via_cookie and request.method not in _SAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing CSRF header")

    user_id = decode_access_token(token)
    if user_id is None:
        raise _unauthorized()
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise _unauthorized()

    # The organization is resolved from the user's own memberships; a client-supplied id
    # is only used to choose between organizations the user already belongs to.
    membership = repo.get_membership(db, user.id, x_organization_id)
    if membership is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No access to this organization")
    return AuthContext(user=user, membership=membership, organization=membership.organization)


def require_writer(auth: AuthContext = Depends(get_auth)) -> AuthContext:
    if not auth.can_write:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Your role does not allow this action")
    return auth


class RateLimiter:
    """Small in-process sliding-window limiter (per API instance). Use Redis for multi-instance deployments."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str, limit: int, window: float = 60.0) -> None:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > window:
                hits.popleft()
            if len(hits) >= limit:
                raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts, try again in a minute")
            hits.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


login_limiter = RateLimiter()
ingest_limiter = RateLimiter()


def get_api_key(request: Request, db: Session = Depends(get_db)) -> ApiKey:
    """Authenticates CI/CLI requests by organization API key (Authorization: Bearer cg_...)."""
    auth_header = request.headers.get("authorization", "")
    key = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    if not key.startswith(API_KEY_PREFIX):
        raise _unauthorized()
    api_key = repo.get_api_key_by_hash(db, hash_api_key(key))
    if api_key is None or api_key.revoked_at is not None:
        raise _unauthorized()
    ingest_limiter.check(f"key:{api_key.id}", limit=30)
    api_key.last_used_at = datetime.now(UTC)
    return api_key


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"
