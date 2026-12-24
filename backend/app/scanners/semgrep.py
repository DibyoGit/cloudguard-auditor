"""Semgrep with CloudGuard's bundled rules (secret detection across every uploaded file)."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from app.core.config import get_settings
from app.models.enums import ArtifactKind
from app.scanners.base import NormalizedFinding, ScanContext, Scanner, ScannerUnavailable
from app.scanners.normalizer import normalize_severity
from app.scanners.process import first_line, run_process, which

log = logging.getLogger(__name__)

RULES_FILE = Path(__file__).parent / "rules" / "semgrep" / "cloudguard.yml"


class SemgrepScanner(Scanner):
    name = "semgrep"
    supported_kinds = frozenset(
        {ArtifactKind.DOCKERFILE, ArtifactKind.KUBERNETES, ArtifactKind.TERRAFORM, ArtifactKind.GITLAB_CI, ArtifactKind.GITHUB_ACTIONS}
    )

    def is_available(self) -> bool:
        return which("semgrep") is not None

    def version(self) -> str | None:
        binary = which("semgrep")
        if not binary:
            return None
        try:
            return first_line(run_process([binary, "--version"], cwd=Path.cwd(), timeout=60).stdout) or None
        except Exception:  # noqa: BLE001
            return None

    def run(self, ctx: ScanContext) -> list[NormalizedFinding]:
        binary = which("semgrep")
        if not binary:
            raise ScannerUnavailable("semgrep is not installed")
        args = [binary, "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet", "--config", str(RULES_FILE)]
        for cfg in get_settings().semgrep_extra_configs:
            args += ["--config", cfg]
        args.append(".")
        res = run_process(args, cwd=ctx.workdir, timeout=ctx.timeout_seconds)
        if res.returncode not in (0, 1):
            raise RuntimeError(f"semgrep exited with {res.returncode}: {res.stderr[-500:]}")
        return parse_semgrep(res.stdout, ctx)


def parse_semgrep(output: str, ctx: ScanContext) -> list[NormalizedFinding]:
    if not output.strip():
        return []
    data = json.loads(output)
    findings: list[NormalizedFinding] = []
    for r in data.get("results") or []:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        check_id = str(r.get("check_id") or "semgrep")
        # local rule files get the file path prefixed to the id; keep just our rule name
        rule_id = check_id.rsplit(".", 1)[-1] if "cloudguard-" in check_id else check_id
        findings.append(
            NormalizedFinding(
                rule_id=rule_id,
                scanner="semgrep",
                severity=normalize_severity(meta.get("cloudguard_severity") or extra.get("severity")),
                title=meta.get("title") or (extra.get("message") or rule_id).split(".")[0],
                category=ctx.kind_for_path(r.get("path")),
                description=extra.get("message"),
                file_path=r.get("path"),
                line_number=(r.get("start") or {}).get("line"),
                remediation=meta.get("remediation"),
                reference_url=(meta.get("references") or [None])[0] if isinstance(meta.get("references"), list) else None,
                evidence=None,  # never store the matched text: these rules match secrets
            )
        )
    return findings
