import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import bcrypt
import jwt

from app.core.config import get_settings

# Used to equalise timing when a login email does not exist.
_DUMMY_HASH = bcrypt.hashpw(b"cloudguard-dummy-password", bcrypt.gensalt()).decode()


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), (password_hash or _DUMMY_HASH).encode("utf-8")) and bool(
            password_hash
        )
    except ValueError:
        return False


def create_access_token(user_id: uuid.UUID, version: int = 0, token_type: str = "access", minutes: int | None = None) -> tuple[str, int]:
    """Signed session token. `ver` must match users.token_version, so changing the password,
    MFA settings or signing out everywhere invalidates every existing token."""
    settings = get_settings()
    now = datetime.now(UTC)
    expires_in = (minutes if minutes is not None else settings.access_token_expire_minutes) * 60
    payload = {
        "sub": str(user_id),
        "iat": now,
        "exp": now + timedelta(seconds=expires_in),
        "type": token_type,
        "ver": version,
        "jti": secrets.token_hex(8),
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, expires_in


def decode_token(token: str, token_type: str = "access") -> tuple[uuid.UUID, int] | None:
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["exp", "sub", "iat"]},
        )
    except jwt.PyJWTError:
        return None
    if payload.get("type") != token_type:
        return None
    try:
        return uuid.UUID(payload["sub"]), int(payload.get("ver", 0))
    except (ValueError, KeyError, TypeError):
        return None


def decode_access_token(token: str) -> uuid.UUID | None:
    decoded = decode_token(token)
    return decoded[0] if decoded else None


def new_url_token() -> tuple[str, str]:
    """Random single-use token for e-mail links. Returns (token, sha256 hash to store)."""
    token = secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()


def hash_url_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def validate_password_strength(v: str) -> str:
    if len(v) < 10 or v.lower() == v or v.upper() == v or not any(c.isdigit() for c in v):
        raise ValueError("password needs at least 10 characters with upper- and lower-case letters and a digit")
    return v


API_KEY_PREFIX = "cg_"


def generate_api_key() -> tuple[str, str, str]:
    """Returns (key, display prefix, sha256 hash). Only the hash is stored; the key is shown once."""
    key = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return key, key[:10], hash_api_key(key)


def hash_api_key(key: str) -> str:
    # API keys carry 256 bits of entropy, so a fast hash is appropriate (no brute force risk).
    return hashlib.sha256(key.encode("utf-8")).hexdigest()
