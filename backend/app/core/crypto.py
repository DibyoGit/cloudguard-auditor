"""Encryption of sensitive columns (MFA secrets, integration tokens).

Fernet (AES-128-CBC + HMAC-SHA256) with a key from DATA_ENCRYPTION_KEY. In development
and tests, a key is derived from JWT_SECRET so the app works out of the box; production
start-up refuses to run without an explicit key (see Settings._check_production).
"""

from __future__ import annotations

import base64
import hashlib
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings


@lru_cache
def _fernet() -> Fernet:
    settings = get_settings()
    key = settings.data_encryption_key
    if not key:
        key = base64.urlsafe_b64encode(hashlib.sha256(("cloudguard-dev:" + settings.jwt_secret).encode()).digest()).decode()
    return Fernet(key.encode())


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt(token: str) -> str | None:
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None
