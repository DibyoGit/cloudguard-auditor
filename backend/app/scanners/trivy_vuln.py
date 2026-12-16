"""Known-vulnerability (CVE) scanning with Trivy: package lockfiles and container images.

Used by the CLI, which runs in the customer's environment. Trivy downloads its
vulnerability database on first use, so this needs network access to the Trivy DB mirror.
"""

from __future__ import annotations

import json
from pathlib import Path

from app.models.enums import ArtifactKind
from app.scanners.base import NormalizedFinding, ScanContext, Scanner, ScannerUnavailable
from app.scanners.normalizer import normalize_severity, truncate
from app.scanners.process import first_line, run_process, which


class TrivyVulnScanner(Scanner):
    name = "trivy-vuln"
    supported_kinds = frozenset({ArtifactKind.DEPENDENCIES, ArtifactKind.CONTAINER_IMAGE})

    def is_available(self) -> bool:
        return which("trivy") is not None

    def version(self) -> str | None:
        binary = which("trivy")
        if not binary:
            return None
        try:
            res = run_process([binary, "--version"], cwd=Path.cwd(), timeout=30)
            return first_line(res.stdout).replace("Version:", "").strip() or None
        except Exception:  # noqa: BLE001
            return None

    def run(self, ctx: ScanContext) -> list[NormalizedFinding]:
        binary = which("trivy")
        if not binary:
            raise ScannerUnavailable("trivy is not installed")
        findings: list[NormalizedFinding] = []
        if ctx.files_of(ArtifactKind.DEPENDENCIES):
            res = run_process(
                [binary, "fs", "--scanners", "vuln", "--format", "json", "--quiet", "."],
                cwd=ctx.workdir,
                timeout=ctx.timeout_seconds,
            )
            if res.returncode != 0:
                raise RuntimeError(f"trivy fs exited with {res.returncode}: {res.stderr[-500:]}")
            findings += parse_trivy_vulns(res.stdout, ArtifactKind.DEPENDENCIES)
        for image in ctx.images:
            res = run_process(
                [binary, "image", "--scanners", "vuln", "--format", "json", "--quiet", image],
                cwd=ctx.workdir,
                timeout=ctx.timeout_seconds,
            )
            if res.returncode != 0:
                raise RuntimeError(f"trivy image {image} exited with {res.returncode}: {res.stderr[-500:]}")
            findings += parse_trivy_vulns(res.stdout, ArtifactKind.CONTAINER_IMAGE, image=image)
        return findings


def parse_trivy_vulns(output: str, category: ArtifactKind, image: str | None = None) -> list[NormalizedFinding]:
    if not output.strip():
        return []
    data = json.loads(output)
    findings: list[NormalizedFinding] = []
    for result in data.get("Results") or []:
        target = result.get("Target")
        for v in result.get("Vulnerabilities") or []:
            pkg, installed, fixed = v.get("PkgName", "?"), v.get("InstalledVersion", "?"), v.get("FixedVersion")
            vuln_id = v.get("VulnerabilityID", "CVE")
            if fixed:
                remediation = f"Upgrade {pkg} from {installed} to {fixed} or later."
                if category == ArtifactKind.CONTAINER_IMAGE:
                    remediation += " Rebuild the image on an updated base image, or update the package in the Dockerfile."
            else:
                remediation = (
                    f"No fixed version of {pkg} is available yet. Assess exploitability, remove the package if unused, "
                    "or accept the risk with an expiry date and re-check later."
                )
            findings.append(
                NormalizedFinding(
                    rule_id=vuln_id,
                    scanner="trivy-vuln",
                    severity=normalize_severity(v.get("Severity")),
                    title=f"{vuln_id} in {pkg} {installed}" + (f" — {v['Title']}" if v.get("Title") else ""),
                    category=category,
                    description=truncate(v.get("Description"), 1500),
                    resource=f"{pkg}@{installed}",
                    file_path=image if category == ArtifactKind.CONTAINER_IMAGE else target,
                    remediation=remediation,
                    fix_snippet=_pin(result.get("Type"), pkg, fixed) if fixed and category == ArtifactKind.DEPENDENCIES else None,
                    reference_url=v.get("PrimaryURL"),
                )
            )
    return findings


def _pin(ecosystem: str | None, pkg: str, fixed: str) -> str:
    """Dependency pin in the ecosystem's own syntax. Trivy may list several fixed versions."""
    version = fixed.split(",")[0].strip()
    if ecosystem in ("pip", "pipenv", "poetry", "uv"):
        return f"{pkg}>={version}"
    if ecosystem in ("npm", "yarn", "pnpm", "bun"):
        return f'"{pkg}": "^{version}"'
    if ecosystem == "gomod":
        return f"go get {pkg}@v{version.lstrip('v')}"
    return f"{pkg} {version}"
