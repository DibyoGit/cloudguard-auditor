"""Risk scoring and prioritisation.

Finding risk (0-100) = severity base + exposure + environment adjustments, so that two HIGH
findings are ordered by how reachable and how important the affected resource is:

    base:        CRITICAL 85, HIGH 65, MEDIUM 40, LOW 15, INFO 0
    +10          resource is internet-exposed / public
    +5           production environment (account or namespace marked production)
    -10          non-production environment
    FinOps findings: 10-60 scaled by estimated monthly savings (cost risk, not security risk)

Module posture scores reuse app.services.scoring.compute_score on the latest assessment of
each scope. The overall posture score is the weighted mean of available security modules.
"""

from __future__ import annotations

from app.models.enums import Module

BASE = {"CRITICAL": 85, "HIGH": 65, "MEDIUM": 40, "LOW": 15, "INFO": 0}
MODULE_WEIGHTS = {Module.CSPM: 0.4, Module.DEVSECOPS: 0.35, Module.CLOUDOPS: 0.25}


def risk_score(severity: str, *, module: str, is_public: bool = False, environment: str | None = None,
               savings: float | None = None) -> int:
    if module == Module.FINOPS:
        if not savings:
            return {"HIGH": 45, "MEDIUM": 30}.get(severity, 15)
        return int(min(60, 10 + savings / 25))
    score = BASE.get(severity, 0)
    if score == 0:
        return 0
    if is_public:
        score += 10
    env = (environment or "").lower()
    if env in ("prod", "production", "live"):
        score += 5
    elif env:
        score -= 10
    return max(1, min(100, score))


def overall_posture(module_scores: dict[str, int | None]) -> int | None:
    weighted = [(MODULE_WEIGHTS[m], s) for m, s in module_scores.items() if m in MODULE_WEIGHTS and s is not None]
    if not weighted:
        return None
    total = sum(w for w, _ in weighted)
    return round(sum(w * s for w, s in weighted) / total)
