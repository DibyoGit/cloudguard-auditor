"""Security score (0-100).

Each finding subtracts points by severity, with a cap per severity so one noisy category
cannot dominate. Findings marked FALSE_POSITIVE or ACCEPTED_RISK do not count, and the
same rule reported by several scanners at the same location is counted once.

    CRITICAL 15 each (max 60) | HIGH 6 (max 30) | MEDIUM 2 (max 20) | LOW 0.5 (max 10) | INFO 0
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from app.models.enums import FindingStatus, Severity

WEIGHTS = {Severity.CRITICAL: 15.0, Severity.HIGH: 6.0, Severity.MEDIUM: 2.0, Severity.LOW: 0.5, Severity.INFO: 0.0}
CAPS = {Severity.CRITICAL: 60.0, Severity.HIGH: 30.0, Severity.MEDIUM: 20.0, Severity.LOW: 10.0, Severity.INFO: 0.0}
EXCLUDED = {FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK, FindingStatus.RESOLVED}


@dataclass
class ScoreInput:
    severity: str
    status: str = FindingStatus.OPEN
    file_path: str | None = None
    line_number: int | None = None
    title: str = ""


def _dedupe_key(f: ScoreInput) -> tuple:
    # Different scanners word titles differently; file + line + severity is a good proxy
    # for "the same problem". Findings without a line are always counted.
    if f.line_number is None:
        return (id(f),)
    return (f.file_path, f.line_number, f.severity)


def compute_score(findings: Iterable[ScoreInput]) -> int:
    counted: dict[Severity, int] = {s: 0 for s in Severity}
    seen: set[tuple] = set()
    for f in findings:
        if f.status in EXCLUDED:
            continue
        key = _dedupe_key(f)
        if key in seen:
            continue
        seen.add(key)
        counted[Severity(f.severity)] += 1
    penalty = sum(min(counted[s] * WEIGHTS[s], CAPS[s]) for s in Severity)
    return max(0, min(100, round(100 - penalty)))


def grade(score: int | None) -> str:
    if score is None:
        return "-"
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"
