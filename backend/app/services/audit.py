"""Security audit trail. Callers commit; pass commit=True for events written on failure paths."""

from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditEvent

log = logging.getLogger("cloudguard.audit")

# Keys whose values must never be written to the audit log.
_SENSITIVE = ("password", "secret", "token", "key", "code", "external_id")


def _clean(details: dict[str, Any] | None) -> dict[str, Any] | None:
    if not details:
        return None
    out: dict[str, Any] = {}
    for k, v in details.items():
        if any(s in k.lower() for s in _SENSITIVE):
            continue
        if isinstance(v, str):
            v = v[:500]
        elif not isinstance(v, int | float | bool | type(None) | list):
            v = str(v)[:500]
        out[k[:50]] = v
    return out


def record(
    db: Session,
    action: str,
    *,
    org_id: uuid.UUID | None = None,
    user=None,
    actor_type: str = "USER",
    actor_label: str | None = None,
    target_type: str | None = None,
    target_id: Any = None,
    request: Request | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditEvent:
    event = AuditEvent(
        organization_id=org_id,
        actor_user_id=getattr(user, "id", None),
        actor_type=actor_type if user is not None or actor_type != "USER" else "ANONYMOUS",
        actor_label=actor_label or getattr(user, "email", None),
        action=action,
        target_type=target_type,
        target_id=str(target_id)[:100] if target_id is not None else None,
        ip_address=(request.client.host if request and request.client else None),
        user_agent=(request.headers.get("user-agent", "")[:300] if request else None),
        details=_clean(details),
    )
    db.add(event)
    log.info("audit action=%s org=%s actor=%s target=%s:%s", action, org_id, event.actor_user_id or event.actor_type, target_type, event.target_id)
    if commit:
        db.commit()
    return event
