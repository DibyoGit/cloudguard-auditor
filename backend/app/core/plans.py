"""Commercial packages and entitlements.

Package definitions live in the `packages` table so they can be changed without a deploy
(platform admin > Packages). The defaults below seed that table (migration 0004) and are
used as a fallback when a code is missing from it. Prices are hypotheses to validate with
the first customers; nothing here is enforced by a billing provider yet.

limits  (None = unlimited):
  scans_per_month       DevSecOps scans/uploads and cloud assessments counted together
  max_members           users in the tenant
  max_cloud_accounts    AWS accounts (and future GCP/Azure)
  max_clusters          Kubernetes clusters
  max_projects          DevSecOps projects
  retention_days        assessment, finding and evidence retention
features:
  pdf_reports, scan_history, white_label, scheduled_assessments, schedule_frequencies,
  executive_reports, extended_reporting
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from app.models.enums import Module, Plan

ALL_MODULES = [m.value for m in Module]


@dataclass(frozen=True)
class PlanLimits:
    code: str
    name: str
    monthly_price_usd: int | None
    modules: tuple[str, ...]
    limits: dict[str, Any] = field(default_factory=dict)
    features: dict[str, Any] = field(default_factory=dict)
    description: str | None = None
    is_public: bool = True
    sort_order: int = 0

    # --- backwards-compatible accessors (used by the DevSecOps code paths) ---
    @property
    def scans_per_month(self) -> int | None:
        return self.limits.get("scans_per_month")

    @property
    def max_members(self) -> int | None:
        return self.limits.get("max_members")

    @property
    def pdf_reports(self) -> bool:
        return bool(self.features.get("pdf_reports", True))

    @property
    def scan_history(self) -> bool:
        return bool(self.features.get("scan_history", True))

    @property
    def white_label(self) -> bool:
        return bool(self.features.get("white_label", False))

    def has_module(self, module: str) -> bool:
        return module in self.modules

    def limit(self, name: str) -> int | None:
        return self.limits.get(name)

    def feature(self, name: str, default: Any = False) -> Any:
        return self.features.get(name, default)

    def as_dict(self) -> dict:
        return {
            "id": self.code,
            "code": self.code,
            "name": self.name,
            "description": self.description,
            "monthly_price_usd": self.monthly_price_usd,
            "modules": list(self.modules),
            "limits": dict(self.limits),
            "features": dict(self.features),
            "is_public": self.is_public,
            # flat fields kept for older clients
            "scans_per_month": self.scans_per_month,
            "max_members": self.max_members,
            "pdf_reports": self.pdf_reports,
            "scan_history": self.scan_history,
            "white_label": self.white_label,
        }


def _pkg(code, name, price, modules, limits, features, description=None, is_public=True, order=0) -> PlanLimits:
    base_features = {"pdf_reports": True, "scan_history": True}
    return PlanLimits(code, name, price, tuple(modules), limits, {**base_features, **features}, description, is_public, order)


DEFAULT_PACKAGES: dict[str, PlanLimits] = {
    Plan.FREE: _pkg(
        Plan.FREE, "Trial", 0, ["devsecops", "cspm"],
        {"scans_per_month": 5, "max_members": 1, "max_cloud_accounts": 1, "max_clusters": 0, "max_projects": 3, "retention_days": 30},
        {"scheduled_assessments": False, "schedule_frequencies": [], "executive_reports": False},
        "14-day evaluation: DevSecOps scans and one AWS account.", order=0,
    ),
    Plan.ESSENTIAL: _pkg(
        Plan.ESSENTIAL, "Essential", 299, ["cspm", "devsecops"],
        {"scans_per_month": 100, "max_members": 5, "max_cloud_accounts": 2, "max_clusters": 0, "max_projects": 10, "retention_days": 180},
        {"scheduled_assessments": True, "schedule_frequencies": ["MONTHLY"], "executive_reports": True, "white_label": False},
        "Basic cloud security, DevSecOps scans and a monthly report.", order=1,
    ),
    Plan.PROFESSIONAL: _pkg(
        Plan.PROFESSIONAL, "Professional", 799, ["cspm", "devsecops", "compliance", "finops"],
        {"scans_per_month": 500, "max_members": 15, "max_cloud_accounts": 5, "max_clusters": 0, "max_projects": 30, "retention_days": 365},
        {"scheduled_assessments": True, "schedule_frequencies": ["WEEKLY", "MONTHLY"], "executive_reports": True, "white_label": True},
        "Cloud security, DevSecOps, SOC 2 evidence and FinOps with scheduled assessments.", order=2,
    ),
    Plan.ADVANCED: _pkg(
        Plan.ADVANCED, "Advanced", 1499, ALL_MODULES,
        {"scans_per_month": None, "max_members": 50, "max_cloud_accounts": 15, "max_clusters": 10, "max_projects": None, "retention_days": 730},
        {"scheduled_assessments": True, "schedule_frequencies": ["DAILY", "WEEKLY", "MONTHLY"], "executive_reports": True,
         "white_label": True, "extended_reporting": True},
        "All five modules, Kubernetes and CloudOps, extended reporting and higher limits.", order=3,
    ),
    # Legacy self-serve plans from the DevSecOps-only product. Kept so existing tenants keep working.
    Plan.DEVELOPER: _pkg(
        Plan.DEVELOPER, "Developer (legacy)", 9, ["devsecops"],
        {"scans_per_month": 50, "max_members": 1, "max_cloud_accounts": 0, "max_clusters": 0, "max_projects": 10, "retention_days": 180},
        {"scheduled_assessments": False, "schedule_frequencies": []}, is_public=False, order=10,
    ),
    Plan.CONSULTANCY: _pkg(
        Plan.CONSULTANCY, "Consultancy (legacy)", 79, ALL_MODULES,
        {"scans_per_month": None, "max_members": 25, "max_cloud_accounts": 10, "max_clusters": 5, "max_projects": None, "retention_days": 365},
        {"scheduled_assessments": True, "schedule_frequencies": ["DAILY", "WEEKLY", "MONTHLY"], "executive_reports": True,
         "white_label": True, "extended_reporting": True},
        is_public=False, order=11,
    ),
}

# Backwards compatibility for code that imported PLANS.
PLANS = DEFAULT_PACKAGES

_cache: dict[str, PlanLimits] = {}
_cache_at = 0.0
_lock = threading.Lock()
CACHE_SECONDS = 30.0


def _from_row(row) -> PlanLimits:
    return PlanLimits(
        code=row.code,
        name=row.name,
        monthly_price_usd=row.monthly_price_usd,
        modules=tuple(m for m in (row.modules or []) if m in ALL_MODULES),
        limits=dict(row.limits or {}),
        features=dict(row.features or {}),
        description=row.description,
        is_public=row.is_public,
        sort_order=row.sort_order,
    )


def _load() -> dict[str, PlanLimits]:
    global _cache, _cache_at
    now = time.monotonic()
    if _cache and now - _cache_at < CACHE_SECONDS:
        return _cache
    with _lock:
        merged = dict(DEFAULT_PACKAGES)
        try:
            from sqlalchemy import select

            from app.db import SessionLocal
            from app.models import Package

            with SessionLocal() as db:
                db.info["rls_bypass"] = True  # packages are global, not tenant data
                for row in db.scalars(select(Package)):
                    merged[row.code] = _from_row(row)
        except Exception:  # noqa: BLE001 - table missing during first migration / tests
            logging.getLogger(__name__).debug("packages table not readable; using defaults")
        _cache, _cache_at = merged, now
        return merged


def invalidate_cache() -> None:
    global _cache_at
    _cache_at = 0.0


def all_packages() -> list[PlanLimits]:
    return sorted(_load().values(), key=lambda p: (p.sort_order, p.code))


def limits_for(plan: str) -> PlanLimits:
    packages = _load()
    return packages.get(plan) or packages.get(Plan.FREE) or DEFAULT_PACKAGES[Plan.FREE]
