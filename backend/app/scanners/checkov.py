"""Checkov IaC scanning for Terraform, Kubernetes, Dockerfiles and GitLab CI."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from app.models.enums import ArtifactKind, Severity
from app.scanners.base import NormalizedFinding, ScanContext, Scanner, ScannerUnavailable
from app.scanners.normalizer import normalize_severity
from app.scanners.process import first_line, run_process, which

log = logging.getLogger(__name__)

_FRAMEWORKS = {
    ArtifactKind.TERRAFORM: "terraform",
    ArtifactKind.KUBERNETES: "kubernetes",
    ArtifactKind.DOCKERFILE: "dockerfile",
    ArtifactKind.GITLAB_CI: "gitlab_ci",
    ArtifactKind.GITHUB_ACTIONS: "github_actions",
}

# Open-source Checkov does not report severities (they come from the commercial platform),
# so the most important checks get a curated severity and the rest default to MEDIUM.
_SEVERITY_OVERRIDES = {
    "CKV_K8S_16": Severity.CRITICAL,  # privileged container
    "CKV_K8S_17": Severity.HIGH,  # hostPID
    "CKV_K8S_18": Severity.HIGH,  # hostIPC
    "CKV_K8S_19": Severity.HIGH,  # hostNetwork
    "CKV_K8S_20": Severity.HIGH,  # allowPrivilegeEscalation
    "CKV_K8S_23": Severity.HIGH,  # root containers
    "CKV_K8S_39": Severity.HIGH,  # SYS_ADMIN
    "CKV_K8S_49": Severity.HIGH,  # wildcard RBAC
    "CKV_AWS_20": Severity.CRITICAL,  # S3 public READ
    "CKV_AWS_57": Severity.CRITICAL,  # S3 public WRITE
    "CKV_AWS_24": Severity.CRITICAL,  # SSH from 0.0.0.0/0
    "CKV_AWS_25": Severity.CRITICAL,  # RDP from 0.0.0.0/0
    "CKV_AWS_17": Severity.HIGH,  # RDS public
    "CKV_AWS_16": Severity.HIGH,  # RDS unencrypted
    "CKV_AWS_1": Severity.CRITICAL,  # IAM *:*
    "CKV_AWS_41": Severity.CRITICAL,  # hardcoded AWS keys in provider
    "CKV_AWS_79": Severity.MEDIUM,  # IMDSv1
    "CKV_DOCKER_3": Severity.HIGH,  # no USER
    "CKV_DOCKER_8": Severity.HIGH,  # USER root
    "CKV_SECRET_2": Severity.CRITICAL,
    "CKV_SECRET_6": Severity.CRITICAL,
}
_LOW_CHECKS = {"CKV_DOCKER_2", "CKV_K8S_8", "CKV_K8S_9", "CKV_K8S_21", "CKV_K8S_43", "CKV_K8S_31", "CKV_K8S_40"}


def checkov_severity(check_id: str, reported: str | None) -> Severity:
    if reported:
        return normalize_severity(reported)
    if check_id in _SEVERITY_OVERRIDES:
        return _SEVERITY_OVERRIDES[check_id]
    if check_id in _LOW_CHECKS:
        return Severity.LOW
    return Severity.MEDIUM


class CheckovScanner(Scanner):
    name = "checkov"
    supported_kinds = frozenset(_FRAMEWORKS)

    def is_available(self) -> bool:
        return which("checkov") is not None

    def version(self) -> str | None:
        binary = which("checkov")
        if not binary:
            return None
        try:
            return first_line(run_process([binary, "--version"], cwd=Path.cwd(), timeout=60).stdout) or None
        except Exception:  # noqa: BLE001
            return None

    def run(self, ctx: ScanContext) -> list[NormalizedFinding]:
        binary = which("checkov")
        if not binary:
            raise ScannerUnavailable("checkov is not installed")
        frameworks = sorted({_FRAMEWORKS[k] for k in ctx.kinds() if k in _FRAMEWORKS})
        args = [binary, "-d", ".", "-o", "json", "--quiet", "--compact", "--skip-download", "--framework", *frameworks]
        res = run_process(args, cwd=ctx.workdir, timeout=ctx.timeout_seconds, extra_env={"BC_SKIP_MAPPING": "TRUE"})
        # exit code 1 simply means "failed checks found"
        if res.returncode not in (0, 1):
            raise RuntimeError(f"checkov exited with {res.returncode}: {res.stderr[-500:]}")
        return parse_checkov(res.stdout, ctx)


def parse_checkov(output: str, ctx: ScanContext) -> list[NormalizedFinding]:
    if not output.strip():
        return []
    data = json.loads(output)
    reports = data if isinstance(data, list) else [data]
    findings: list[NormalizedFinding] = []
    for report in reports:
        if not isinstance(report, dict):
            continue
        for chk in (report.get("results") or {}).get("failed_checks") or []:
            check_id = chk.get("check_id") or "CKV"
            line_range = chk.get("file_line_range") or [None]
            path = chk.get("file_path") or chk.get("repo_file_path")
            findings.append(
                NormalizedFinding(
                    rule_id=check_id,
                    scanner="checkov",
                    severity=checkov_severity(check_id, chk.get("severity")),
                    title=chk.get("check_name") or check_id,
                    category=ctx.kind_for_path(path),
                    resource=chk.get("resource"),
                    file_path=path,
                    line_number=line_range[0] or None,
                    remediation="See the Checkov guideline for the recommended configuration." if chk.get("guideline") else None,
                    reference_url=chk.get("guideline"),
                )
            )
    return findings
