"""CloudGuard built-in rule engine.

Always available (pure Python, no external binaries), so every scan produces results
even on a machine without Trivy/Checkov/Semgrep. The rules also carry the remediation
snippets and compliance references that the external scanners often lack.
"""

from __future__ import annotations

from app import __version__
from app.models.enums import ArtifactKind
from app.scanners.base import NormalizedFinding, ScanContext, Scanner
from app.scanners.builtin.dockerfile import harden_dockerfile, scan_dockerfile
from app.scanners.builtin.github_actions import scan_github_actions
from app.scanners.builtin.gitlab_ci import scan_gitlab_ci
from app.scanners.builtin.kubernetes import harden_manifest, scan_kubernetes
from app.scanners.builtin.terraform import scan_terraform


class BuiltinScanner(Scanner):
    name = "cloudguard"
    supported_kinds = frozenset(
        {
            ArtifactKind.DOCKERFILE,
            ArtifactKind.KUBERNETES,
            ArtifactKind.TERRAFORM,
            ArtifactKind.GITLAB_CI,
            ArtifactKind.GITHUB_ACTIONS,
        }
    )

    def version(self) -> str | None:
        return __version__

    def run(self, ctx: ScanContext) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        for f in ctx.files_of(ArtifactKind.DOCKERFILE):
            findings.extend(scan_dockerfile(f))
        for f in ctx.files_of(ArtifactKind.KUBERNETES):
            findings.extend(scan_kubernetes(f))
        for f in ctx.files_of(ArtifactKind.GITLAB_CI):
            findings.extend(scan_gitlab_ci(f))
        gha = ctx.files_of(ArtifactKind.GITHUB_ACTIONS)
        if gha:
            findings.extend(scan_github_actions(gha))
        tf = ctx.files_of(ArtifactKind.TERRAFORM)
        if tf:
            findings.extend(scan_terraform(tf))
        return findings


def corrected_configuration(kind: ArtifactKind | str, text: str) -> str | None:
    """Full corrected file for kinds where mechanical fixes are safe; None otherwise."""
    if kind == ArtifactKind.DOCKERFILE:
        return harden_dockerfile(text)
    if kind == ArtifactKind.KUBERNETES:
        return harden_manifest(text)
    return None


__all__ = ["BuiltinScanner", "corrected_configuration"]
