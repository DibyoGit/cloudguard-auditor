from pathlib import Path

from app.models.enums import ArtifactKind, Severity
from app.scanners.base import ScanFile
from app.scanners.builtin.dockerfile import harden_dockerfile, scan_dockerfile
from app.scanners.builtin.gitlab_ci import scan_gitlab_ci
from app.scanners.builtin.kubernetes import harden_manifest, scan_kubernetes
from app.scanners.builtin.terraform import scan_terraform
from app.scanners.detect import detect_kind
from tests.conftest import SAMPLES


def _file(path: Path, kind: ArtifactKind) -> ScanFile:
    return ScanFile(relative_path=path.name, absolute_path=path, kind=kind)


def _ids(findings):
    return {f.rule_id for f in findings}


def test_detect_kinds():
    assert detect_kind("Dockerfile", "FROM x") == ArtifactKind.DOCKERFILE
    assert detect_kind("main.tf", "") == ArtifactKind.TERRAFORM
    assert detect_kind(".gitlab-ci.yml", "") == ArtifactKind.GITLAB_CI
    assert detect_kind("deploy.yaml", "apiVersion: v1\nkind: Pod\n") == ArtifactKind.KUBERNETES
    assert detect_kind("pipeline.yml", "stages: [a]\njob:\n  stage: a\n  script: [echo]\n") == ArtifactKind.GITLAB_CI
    assert detect_kind("notes.yaml", "foo: bar") == ArtifactKind.UNKNOWN


def test_dockerfile_insecure():
    findings = scan_dockerfile(_file(SAMPLES / "insecure" / "Dockerfile", ArtifactKind.DOCKERFILE))
    ids = _ids(findings)
    for rule in ("CG-DOCKER-001", "CG-DOCKER-002", "CG-DOCKER-003", "CG-DOCKER-004", "CG-DOCKER-005",
                 "CG-DOCKER-006", "CG-DOCKER-007", "CG-DOCKER-008", "CG-DOCKER-009", "CG-DOCKER-011"):
        assert rule in ids, rule
    secret = next(f for f in findings if f.rule_id == "CG-DOCKER-007" and f.resource == "DB_PASSWORD")
    assert secret.severity == Severity.CRITICAL and secret.line_number == 2
    assert "CIS Docker 4.10" in secret.compliance


def test_dockerfile_secure_is_clean():
    assert scan_dockerfile(_file(SAMPLES / "secure" / "Dockerfile", ArtifactKind.DOCKERFILE)) == []


def test_dockerfile_hardening(tmp_path):
    fixed = harden_dockerfile((SAMPLES / "insecure" / "Dockerfile").read_text())
    assert "USER app" in fixed and "HEALTHCHECK" in fixed and "COPY app.js" in fixed
    assert fixed.index("USER app") < fixed.index("CMD [")
    p = tmp_path / "Dockerfile"
    p.write_text(fixed)
    ids = _ids(scan_dockerfile(_file(p, ArtifactKind.DOCKERFILE)))
    assert not ids & {"CG-DOCKER-001", "CG-DOCKER-003", "CG-DOCKER-004", "CG-DOCKER-008", "CG-DOCKER-011"}


def test_kubernetes_insecure():
    findings = scan_kubernetes(_file(SAMPLES / "insecure" / "k8s" / "deployment.yaml", ArtifactKind.KUBERNETES))
    ids = _ids(findings)
    for rule in ("CG-K8S-001", "CG-K8S-003", "CG-K8S-005", "CG-K8S-007", "CG-K8S-011", "CG-K8S-012",
                 "CG-K8S-013", "CG-K8S-014", "CG-K8S-016", "CG-K8S-020", "CG-K8S-023"):
        assert rule in ids, rule
    priv = next(f for f in findings if f.rule_id == "CG-K8S-001")
    assert priv.severity == Severity.CRITICAL and priv.line_number == 23
    sock = next(f for f in findings if f.rule_id == "CG-K8S-013")
    assert sock.severity == Severity.CRITICAL


def test_kubernetes_secure_is_clean():
    assert scan_kubernetes(_file(SAMPLES / "secure" / "deployment.yaml", ArtifactKind.KUBERNETES)) == []


def test_kubernetes_hardening(tmp_path):
    fixed = harden_manifest((SAMPLES / "insecure" / "k8s" / "deployment.yaml").read_text())
    p = tmp_path / "fixed.yaml"
    p.write_text(fixed)
    ids = _ids(scan_kubernetes(_file(p, ArtifactKind.KUBERNETES)))
    assert not ids & {"CG-K8S-001", "CG-K8S-002", "CG-K8S-003", "CG-K8S-004", "CG-K8S-005", "CG-K8S-006", "CG-K8S-007", "CG-K8S-012"}


def test_terraform_insecure():
    findings = scan_terraform([_file(SAMPLES / "insecure" / "terraform" / "main.tf", ArtifactKind.TERRAFORM)])
    ids = _ids(findings)
    for rule in ("CG-TF-001", "CG-TF-002", "CG-TF-003", "CG-TF-004", "CG-TF-006", "CG-TF-007", "CG-TF-008",
                 "CG-TF-010", "CG-TF-011", "CG-TF-017"):
        assert rule in ids, rule
    ssh = next(f for f in findings if f.rule_id == "CG-TF-002")
    assert ssh.severity == Severity.CRITICAL and ssh.resource == "aws_security_group.web"
    assert ssh.line_number == 14
    secrets = [f for f in findings if f.rule_id == "CG-TF-006"]
    assert {f.line_number for f in secrets} == {3, 4, 33}
    assert all("********" in (f.evidence or "") for f in secrets)


def test_gitlab_ci_insecure():
    findings = scan_gitlab_ci(_file(SAMPLES / "insecure" / ".gitlab-ci.yml", ArtifactKind.GITLAB_CI))
    ids = _ids(findings)
    for rule in ("CG-CI-001", "CG-CI-002", "CG-CI-003", "CG-CI-004", "CG-CI-005", "CG-CI-006",
                 "CG-CI-007", "CG-CI-008", "CG-CI-010", "CG-CI-012"):
        assert rule in ids, rule


def _df(tmp_path, text: str):
    p = tmp_path / "Dockerfile"
    p.write_text(text)
    return scan_dockerfile(_file(p, ArtifactKind.DOCKERFILE))


def _user_finding(findings):
    return next(f for f in findings if f.rule_id == "CG-DOCKER-001")


def test_user_fix_matches_base_image_family(tmp_path):
    from app.scanners.builtin.dockerfile import base_family

    assert base_family("python:3.12-slim") == "debian"
    assert base_family("node:22-alpine") == "alpine"
    assert base_family("registry.access.redhat.com/ubi9/ubi-minimal:9.5") == "rhel-minimal"
    assert base_family("registry.access.redhat.com/ubi9/python-312") == "rhel"
    assert base_family("gcr.io/distroless/static-debian12") == "distroless"
    assert base_family("myregistry.example.com/team/base:1.0") == "unknown"

    alpine = _user_finding(_df(tmp_path, "FROM node:22-alpine\nCMD [\"node\", \"a.js\"]\n"))
    assert alpine.severity == Severity.HIGH
    assert "adduser -S -G app app" in alpine.fix_snippet and "COPY --chown=app:app" in alpine.fix_snippet
    assert "Alpine syntax" in alpine.remediation

    minimal = _user_finding(_df(tmp_path, "FROM registry.access.redhat.com/ubi9/ubi-minimal:9.5\nCMD [\"x\"]\n"))
    assert "microdnf install -y shadow-utils" in minimal.fix_snippet

    distroless = _df(tmp_path, "FROM gcr.io/distroless/static-debian12:1.0\nCOPY app /app\nCMD [\"/app\"]\n")
    assert _user_finding(distroless).fix_snippet.endswith("USER 65532:65532")
    health = next(f for f in distroless if f.rule_id == "CG-DOCKER-003")
    assert health.fix_snippet is None

    unknown = _user_finding(_df(tmp_path, "FROM myregistry.example.com/team/base:1.0\nCMD [\"x\"]\n"))
    assert "on Alpine use" in unknown.remediation


def test_user_rule_respects_nonroot_base_images(tmp_path):
    f = _user_finding(_df(tmp_path, "FROM gcr.io/distroless/python3-debian12:nonroot\nCMD [\"app.py\"]\n"))
    assert f.severity == Severity.INFO
    f = _user_finding(_df(tmp_path, "FROM nginxinc/nginx-unprivileged:1.27\n"))
    assert f.severity == Severity.INFO
    # an explicit USER root still overrides a non-root base image
    f = _user_finding(_df(tmp_path, "FROM nginxinc/nginx-unprivileged:1.27\nUSER root\n"))
    assert f.severity == Severity.HIGH and f.title == "Container explicitly runs as root"


def test_user_rule_multistage_and_port_hint(tmp_path):
    text = "FROM golang:1.23 AS build\nRUN go build -o /app\nFROM alpine:3.20 AS final\nCOPY --from=build /app /app\nEXPOSE 80\nCMD [\"/app\"]\n"
    f = _user_finding(_df(tmp_path, text))
    assert f.line_number == 3 and f.resource == "alpine:3.20"
    assert "adduser -S" in f.fix_snippet
    assert "port(s) 80" in f.remediation


def test_hardening_uses_family_syntax():
    assert "adduser -S -G app app" in harden_dockerfile("FROM python:3.12-alpine\nCMD [\"python\"]\n")
    fixed = harden_dockerfile("FROM gcr.io/distroless/static-debian12:1.0\nCMD [\"/app\"]\n")
    assert "USER 65532:65532" in fixed and "RUN " not in fixed and "HEALTHCHECK" not in fixed
    assert harden_dockerfile("FROM nginxinc/nginx-unprivileged:1.27\nHEALTHCHECK CMD true\n") is None
