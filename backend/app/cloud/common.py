"""Shared types for cloud, Kubernetes and FinOps assessments."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.scanners.base import NormalizedFinding


class CloudAccessError(Exception):
    """The platform or collector could not access a customer cloud (any provider)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class CloudFinding(NormalizedFinding):
    resource_type: str | None = None
    region: str | None = None
    is_public: bool = False
    estimated_monthly_savings: float | None = None


@dataclass
class Resource:
    resource_type: str
    resource_id: str
    name: str | None = None
    region: str | None = None
    is_public: bool = False
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass
class Evaluation:
    findings: list[CloudFinding] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    # service -> "assessed" | "not_assessed" (collection error / not visible)
    coverage: dict[str, str] = field(default_factory=dict)
    evidence: list[dict] = field(default_factory=list)  # [{key, title, content}]


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def age_days(value: Any, now: datetime | None = None) -> int | None:
    dt = parse_time(value)
    if dt is None:
        return None
    return max(0, ((now or datetime.now(UTC)) - dt).days)


def as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def config_hash(attributes: dict) -> str:
    """Stable hash of a resource's security-relevant attributes (drift detection)."""
    import hashlib
    import json

    return hashlib.sha256(json.dumps(attributes, sort_keys=True, default=str).encode()).hexdigest()
