"""Trivy misconfiguration scanning (`trivy config`) for Dockerfiles, Kubernetes and Terraform."""

from __future__ import annotations

import json
import logging

from app.core.config import get_settings
from app.models.enums import ArtifactKind
from app.scanners.base import NormalizedFinding, ScanContext, Scanner, ScannerUnavailable
from app.scanners.normalizer import normalize_severity
from app.scanners.process import first_line, run_process, which

log = logging.getLogger(__name__)


class TrivyScanner(Scanner):
    name = "trivy"
    supported_kinds = frozenset({ArtifactKind.DOCKERFILE, ArtifactKind.KUBERNETES, ArtifactKind.TERRAFORM})

    def is_available(self) -> bool:
        return which("trivy") is not None

    def version(self) -> str | None:
        binary = which("trivy")
        if not binary:
            return None
        try:
            res = run_process([binary, "--version"], cwd=get_settings().storage_dir.resolve(), timeout=30)
            return first_line(res.stdout).replace("Version:", "").strip() or None
        except Exception:  # noqa: BLE001
            return None

    def run(self, ctx: ScanContext) -> list[NormalizedFinding]:
        binary = which("trivy")
        if not binary:
            raise ScannerUnavailable("trivy is not installed")
        settings = get_settings()
        args = [binary, "config", "--format", "json", "--quiet", "--skip-check-update"]
        if settings.trivy_cache_dir:
            args += ["--cache-dir", str(settings.trivy_cache_dir)]
        args.append(".")
        res = run_process(args, cwd=ctx.workdir, timeout=ctx.timeout_seconds)
        if res.returncode != 0:
            raise RuntimeError(f"trivy exited with {res.returncode}: {res.stderr[-500:]}")
        return parse_trivy(res.stdout, ctx)


def parse_trivy(output: str, ctx: ScanContext) -> list[NormalizedFinding]:
    if not output.strip():
        return []
    data = json.loads(output)
    findings: list[NormalizedFinding] = []
    for result in data.get("Results") or []:
        target = result.get("Target")
        for m in result.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            cause = m.get("CauseMetadata") or {}
            findings.append(
                NormalizedFinding(
                    rule_id=m.get("AVDID") or m.get("ID") or "TRIVY",
                    scanner="trivy",
                    severity=normalize_severity(m.get("Severity")),
                    title=m.get("Title") or m.get("Message") or "Trivy finding",
                    category=ctx.kind_for_path(target),
                    description=" ".join(x for x in (m.get("Description"), m.get("Message")) if x) or None,
                    resource=cause.get("Resource"),
                    file_path=target,
                    line_number=cause.get("StartLine") or None,
                    remediation=m.get("Resolution"),
                    reference_url=m.get("PrimaryURL"),
                )
            )
    return findings
