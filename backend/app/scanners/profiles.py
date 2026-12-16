"""Assessment profiles: what a scan covers and how its report is framed.

A profile selects file kinds and scanners from the same engine; it is not a separate
product. "full" keeps the previous behaviour (everything that was found).
"""

from __future__ import annotations

from dataclasses import dataclass

from app.models.enums import ArtifactKind as K


@dataclass(frozen=True)
class Profile:
    key: str
    name: str
    report_title: str
    audience: str
    kinds: frozenset[K]
    scanners: tuple[str, ...]
    covers: tuple[str, ...]
    not_covered: tuple[str, ...]


_ALL_SCANNERS = ("builtin", "checkov", "trivy", "semgrep", "trivy-vuln")
_ALWAYS_OUT = (
    "Live (dynamic) testing of running applications and APIs, and penetration testing",
    "Cloud account configuration that is not described in the supplied infrastructure code",
)

PROFILES: dict[str, Profile] = {
    "full": Profile(
        key="full",
        name="Full DevSecOps",
        report_title="DevSecOps Security Assessment",
        audience="Engineering and security leadership",
        kinds=frozenset(set(K) - {K.UNKNOWN}),
        scanners=_ALL_SCANNERS,
        covers=(
            "Infrastructure as code: Terraform, Kubernetes manifests and Dockerfiles",
            "CI/CD pipelines: GitHub Actions and GitLab CI",
            "Known vulnerabilities in application dependencies and container images (when scanned with the CLI)",
            "Hard-coded secrets in the assessed files",
        ),
        not_covered=_ALWAYS_OUT + ("Application source code logic (business-logic flaws, authorisation design)",),
    ),
    "cloud": Profile(
        key="cloud",
        name="Cloud & Infrastructure",
        report_title="Cloud & Infrastructure Security Assessment",
        audience="Cloud, platform and DevOps teams",
        kinds=frozenset({K.TERRAFORM, K.KUBERNETES, K.DOCKERFILE, K.CONTAINER_IMAGE}),
        scanners=("builtin", "checkov", "trivy", "semgrep", "trivy-vuln"),
        covers=(
            "Terraform: storage exposure, encryption, network rules, IAM, logging, Kubernetes control planes",
            "Kubernetes workloads and RBAC (CIS Kubernetes Benchmark section 5)",
            "Dockerfiles (CIS Docker Benchmark section 4) and container image vulnerabilities",
        ),
        not_covered=_ALWAYS_OUT + ("CI/CD pipelines and application dependencies (see the CI/CD and Application profiles)",),
    ),
    "app": Profile(
        key="app",
        name="Application & API",
        report_title="Application Security Assessment",
        audience="Product engineering teams",
        kinds=frozenset({K.DEPENDENCIES, K.CONTAINER_IMAGE, K.DOCKERFILE, K.KUBERNETES}),
        scanners=("builtin", "semgrep", "trivy-vuln"),
        covers=(
            "Known vulnerabilities (CVEs) in application dependencies, with fixed versions",
            "Container images the application ships in",
            "How the application is packaged and run: Dockerfiles and Kubernetes workloads",
            "Hard-coded secrets in the assessed files",
        ),
        not_covered=_ALWAYS_OUT
        + (
            "Static analysis of application source code (planned)",
            "Authentication, authorisation and API behaviour, which need dynamic testing in an authorised test environment",
        ),
    ),
    "cicd": Profile(
        key="cicd",
        name="CI/CD & Supply Chain",
        report_title="CI/CD & Software Supply Chain Assessment",
        audience="DevOps and release engineering",
        kinds=frozenset({K.GITHUB_ACTIONS, K.GITLAB_CI, K.DOCKERFILE, K.CONTAINER_IMAGE, K.DEPENDENCIES}),
        scanners=("builtin", "checkov", "semgrep", "trivy-vuln"),
        covers=(
            "Pipeline definitions: GitHub Actions workflows and GitLab CI (OWASP Top 10 CI/CD Security Risks)",
            "Third-party actions, images and templates and how they are pinned",
            "Secrets handling, token permissions, runners and deployment protection",
            "Build inputs: base images, container images and dependency lockfiles",
        ),
        not_covered=_ALWAYS_OUT + ("Settings stored only in GitHub/GitLab (branch protection, environment reviewers)",),
    ),
}
DEFAULT_PROFILE = "full"


def get_profile(key: str | None) -> Profile:
    return PROFILES.get((key or DEFAULT_PROFILE).lower(), PROFILES[DEFAULT_PROFILE])
