"""Run the enabled scanners against a ScanContext.

Shared by the background worker (uploaded files) and the CLI (files in the customer's
own environment), so both produce identical, normalised and de-duplicated results.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.models.enums import ScannerRunStatus
from app.scanners.base import NormalizedFinding, ScanContext, Scanner, ScannerUnavailable
from app.scanners.normalizer import fingerprint, sanitize

log = logging.getLogger(__name__)


@dataclass
class RunResult:
    scanner_name: str
    status: ScannerRunStatus = ScannerRunStatus.PENDING
    scanner_version: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error_message: str | None = None
    findings: list[NormalizedFinding] = field(default_factory=list)

    @property
    def findings_count(self) -> int:
        return len(self.findings)


def run_scanners(
    ctx: ScanContext,
    scanners: list[Scanner],
    on_start: Callable[[RunResult], None] | None = None,
    on_finish: Callable[[RunResult], None] | None = None,
) -> list[RunResult]:
    results: list[RunResult] = []
    for scanner in scanners:
        result = RunResult(scanner_name=scanner.name)
        results.append(result)
        if not scanner.applies_to(ctx):
            result.status = ScannerRunStatus.SKIPPED
            result.error_message = "No applicable files in this scan"
        elif not scanner.is_available():
            result.status = ScannerRunStatus.SKIPPED
            result.error_message = f"{scanner.name} is not installed"
        else:
            result.status = ScannerRunStatus.RUNNING
            result.started_at = datetime.now(UTC)
            result.scanner_version = (scanner.version() or "")[:50] or None
            if on_start:
                on_start(result)
            try:
                result.findings = scanner.run(ctx)
                result.status = ScannerRunStatus.COMPLETED
            except ScannerUnavailable as exc:
                result.status = ScannerRunStatus.SKIPPED
                result.error_message = str(exc)
            except Exception as exc:  # noqa: BLE001 - one failing scanner must not fail the scan
                log.warning("scanner %s failed: %s", scanner.name, exc)
                result.status = ScannerRunStatus.FAILED
                result.error_message = str(exc)[:1000]
            result.completed_at = datetime.now(UTC)
        if on_finish:
            on_finish(result)
    return results


def unique_findings(results: list[RunResult]) -> list[tuple[RunResult, NormalizedFinding, str]]:
    """Sanitised findings with their fingerprint, first occurrence wins."""
    seen: set[str] = set()
    out: list[tuple[RunResult, NormalizedFinding, str]] = []
    for result in results:
        for f in result.findings:
            f = sanitize(f)
            fp = fingerprint(f)
            if fp in seen:
                continue
            seen.add(fp)
            out.append((result, f, fp))
    return out
