"""GitLab CI/CD pipeline security rules (OWASP Top 10 CI/CD Security Risks references)."""

from __future__ import annotations

import re

import yaml

from app.models.enums import ArtifactKind, Severity
from app.scanners.base import NormalizedFinding, ScanFile
from app.scanners.builtin.yamlutil import line_of, load_all_with_lines

SCANNER = "cloudguard"
CAT = ArtifactKind.GITLAB_CI

RESERVED = {
    "stages", "variables", "include", "default", "workflow", "image", "services", "before_script",
    "after_script", "cache", "pages",
}
_SECRET_KEY = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)")
_PIPE_TO_SHELL = re.compile(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")
_TLS_OFF = re.compile(r"(curl\b[^;&|]*\s(-k|--insecure)\b)|(--no-check-certificate)|(GIT_SSL_NO_VERIFY)|(--insecure-registry)|(--tls-verify=false)")
_ECHO_SECRET = re.compile(r"(?i)\b(echo|printf|cat\s*<<)[^\n]*\$\{?[A-Z0-9_]*(TOKEN|PASSWORD|SECRET|KEY|PASS)[A-Z0-9_]*\}?")
_CLI_PASSWORD = re.compile(r"(?i)docker\s+login\b[^\n]*\s(-p|--password)[\s=]")
_SECURITY_TEMPLATES = {
    "SAST": re.compile(r"(?i)(SAST|semgrep|sonar|bandit|codeql)"),
    "Secret Detection": re.compile(r"(?i)(Secret-Detection|gitleaks|trufflehog|detect-secrets|cloudguard)"),
    "Dependency Scanning": re.compile(r"(?i)(Dependency-Scanning|pip-audit|npm\s+audit|snyk|osv-scanner|trivy\s+fs|dependabot|cloudguard)"),
    "Container Scanning": re.compile(r"(?i)(Container-Scanning|trivy\s+image|grype)"),
    "IaC Scanning": re.compile(r"(?i)(SAST-IaC|checkov|tfsec|trivy\s+config|kics|cloudguard)"),
}


def prints_secret(script: str, *patterns: re.Pattern) -> bool:
    """echo/printf of a secret that goes to the log. Piping it to another command (e.g. --password-stdin) is fine."""
    for line in script.splitlines():
        for pattern in patterns:
            m = pattern.search(line)
            if m and "|" not in line[m.end():]:
                return True
    return False


def _f(file, rule_id, severity, title, *, line, description, remediation, resource=None, fix=None, ref=None, evidence=None):
    return NormalizedFinding(
        rule_id=rule_id, scanner=SCANNER, severity=severity, title=title, category=CAT,
        description=description, resource=resource, file_path=file.relative_path, line_number=line,
        remediation=remediation, fix_snippet=fix, evidence=evidence, compliance=[ref] if ref else [],
    )


def _scripts(job: dict) -> list[str]:
    out: list[str] = []
    for key in ("before_script", "script", "after_script"):
        val = job.get(key)
        if isinstance(val, str):
            out.append(val)
        elif isinstance(val, list):
            out.extend(str(v) for v in val if v is not None)
    return out


def _image_name(image) -> str | None:
    if isinstance(image, str):
        return image
    if isinstance(image, dict):
        return image.get("name")
    return None


def _check_variables(file, variables, scope: str, findings: list) -> None:
    if not isinstance(variables, dict):
        return
    for key, val in variables.items():
        value = val.get("value") if isinstance(val, dict) else val
        if isinstance(value, str) and _SECRET_KEY.search(str(key)) and value and not value.startswith("$"):
            findings.append(
                _f(
                    file, "CG-CI-001", Severity.CRITICAL, f"Hard-coded secret in variable '{key}'",
                    line=line_of(variables, key), resource=scope,
                    description="Secrets in .gitlab-ci.yml are visible to everyone with repository read access and remain in Git history.",
                    remediation="Define the value as a masked and protected CI/CD variable in project settings (or use an external secrets provider) and rotate the exposed secret.",
                    ref="OWASP CICD-SEC-6", evidence=f"{key}: ********",
                )
            )


def _check_image(file, image, scope: str, line, findings: list) -> None:
    name = _image_name(image)
    if not name or name.startswith("$"):
        return
    tail = name.rsplit("/", 1)[-1]
    if "@sha256:" not in name and (":" not in tail or tail.endswith(":latest")):
        findings.append(
            _f(
                file, "CG-CI-003", Severity.MEDIUM, f"Job image '{name}' is not pinned", line=line, resource=scope,
                description="Unpinned images can change between pipeline runs, letting a compromised upstream image run with access to your CI secrets.",
                remediation="Pin images to a version tag and, ideally, a digest.",
                ref="OWASP CICD-SEC-3", fix=f"image: {name.split(':')[0]}:<version>@sha256:<digest>",
            )
        )


def scan_gitlab_ci(file: ScanFile) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    text = file.read_text()
    try:
        docs = load_all_with_lines(text)
    except yaml.YAMLError as exc:
        return [
            _f(file, "CG-PARSE-001", Severity.INFO, "File could not be parsed as YAML", line=None,
               description=str(exc)[:500], remediation="Fix the YAML syntax so the pipeline can be assessed.")
        ]
    if not docs or not isinstance(docs[0], dict):
        return findings
    pipeline: dict = docs[0]

    _check_variables(file, pipeline.get("variables"), "pipeline", findings)
    _check_image(file, pipeline.get("image"), "pipeline", line_of(pipeline, "image"), findings)
    default = pipeline.get("default") if isinstance(pipeline.get("default"), dict) else {}
    if default:
        _check_image(file, default.get("image"), "default", line_of(default, "image"), findings)

    includes = pipeline.get("include") or []
    if isinstance(includes, (str, dict)):
        includes = [includes]
    for inc in includes:
        if isinstance(inc, str) and inc.startswith("http"):
            inc = {"remote": inc}
        if isinstance(inc, dict):
            if inc.get("remote"):
                findings.append(
                    _f(
                        file, "CG-CI-010", Severity.MEDIUM, "Pipeline includes configuration from a remote URL",
                        line=line_of(inc) or line_of(pipeline, "include"), resource="include",
                        description="The pipeline executes configuration fetched at run time from a URL you do not control.",
                        remediation="Vendor the template into a project you control and include it with a pinned ref, or add integrity: sha256-... .",
                        ref="OWASP CICD-SEC-3", evidence=f"remote: {inc.get('remote')}",
                    )
                )
            if inc.get("project") and not inc.get("ref"):
                findings.append(
                    _f(
                        file, "CG-CI-011", Severity.LOW, f"Included project '{inc.get('project')}' is not pinned to a ref",
                        line=line_of(inc), resource="include",
                        description="Without ref the default branch is used, so any change there immediately changes your pipeline.",
                        remediation="Pin the include to a tag or commit SHA.",
                        ref="OWASP CICD-SEC-3", fix=f"- project: {inc.get('project')}\n  ref: v1.2.3\n  file: {inc.get('file')}",
                    )
                )

    jobs = {k: v for k, v in pipeline.items() if isinstance(v, dict) and k not in RESERVED and not str(k).startswith(".")}
    all_script_text = text

    for name, job in jobs.items():
        jline = line_of(pipeline, name)
        scope = f"job/{name}"
        _check_variables(file, job.get("variables"), scope, findings)
        _check_image(file, job.get("image"), scope, line_of(job, "image") or jline, findings)

        for svc in job.get("services") or []:
            svc_name = _image_name(svc) or ""
            if "dind" in svc_name:
                tls_off = isinstance(job.get("variables"), dict) and job["variables"].get("DOCKER_TLS_CERTDIR") == ""
                tls_off = tls_off or (
                    isinstance(pipeline.get("variables"), dict) and pipeline["variables"].get("DOCKER_TLS_CERTDIR") == ""
                )
                findings.append(
                    _f(
                        file, "CG-CI-004", Severity.HIGH if tls_off else Severity.MEDIUM,
                        "Docker-in-Docker requires a privileged runner" + (" and TLS is disabled" if tls_off else ""),
                        line=line_of(job, "services") or jline, resource=scope,
                        description="docker:dind only works on privileged runners, which give jobs root access to the runner host.",
                        remediation="Build images with a rootless builder such as Kaniko or Buildah, or isolate dind jobs on dedicated, ephemeral runners.",
                        ref="OWASP CICD-SEC-7",
                    )
                )

        for script in _scripts(job):
            sline = line_of(job, "script") or jline
            if _PIPE_TO_SHELL.search(script):
                findings.append(
                    _f(
                        file, "CG-CI-002", Severity.HIGH, "Remote script piped into a shell", line=sline, resource=scope,
                        description="The job executes unverified remote code with access to CI/CD secrets.",
                        remediation="Download the script, verify its checksum, then run it — or use a pinned, trusted image that already contains the tool.",
                        ref="OWASP CICD-SEC-3", evidence=script[:300],
                    )
                )
            if _TLS_OFF.search(script):
                findings.append(
                    _f(
                        file, "CG-CI-008", Severity.HIGH, "TLS verification disabled in job script", line=sline, resource=scope,
                        description="Disabling certificate checks allows man-in-the-middle tampering with artifacts or credentials.",
                        remediation="Remove the insecure flag and trust the required CA certificate instead.",
                        evidence=script[:300],
                    )
                )
            if prints_secret(script, _ECHO_SECRET):
                findings.append(
                    _f(
                        file, "CG-CI-007", Severity.HIGH, "Secret variable may be printed to the job log", line=sline, resource=scope,
                        description="Job logs are visible to many project members and masking does not cover every encoding of a value.",
                        remediation="Never echo secrets; write them to files with restricted permissions or pass via stdin.",
                        ref="OWASP CICD-SEC-6", evidence=script[:300],
                    )
                )
            if _CLI_PASSWORD.search(script):
                findings.append(
                    _f(
                        file, "CG-CI-012", Severity.MEDIUM, "Registry password passed on the command line", line=sline, resource=scope,
                        description="Command-line arguments can leak through process listings and debug output.",
                        remediation="Use `--password-stdin`.",
                        fix='echo "$CI_REGISTRY_PASSWORD" | docker login -u "$CI_REGISTRY_USER" --password-stdin "$CI_REGISTRY"',
                    )
                )

        is_deploy = job.get("stage") in {"deploy", "release", "production"} or "deploy" in str(name).lower()
        if is_deploy:
            rules_text = str(job.get("rules") or "") + str(job.get("only") or "") + str(job.get("when") or "")
            protected = any(token in rules_text for token in ("CI_DEFAULT_BRANCH", "main", "master", "tags", "CI_COMMIT_TAG", "manual"))
            if not job.get("environment") or not protected:
                findings.append(
                    _f(
                        file, "CG-CI-006", Severity.MEDIUM, "Deployment job is not restricted to protected branches/environments",
                        line=jline, resource=scope,
                        description="Without an environment and branch rules, any branch (including from a malicious MR) could trigger a deployment with production credentials.",
                        remediation="Assign a protected environment, restrict the job to the default branch or tags, and require manual approval for production.",
                        ref="OWASP CICD-SEC-1",
                        fix=(
                            f"{name}:\n  environment:\n    name: production\n  rules:\n"
                            "    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n      when: manual"
                        ),
                    )
                )

        if job.get("allow_failure") is True and any(p.search(str(name)) for p in _SECURITY_TEMPLATES.values()):
            findings.append(
                _f(
                    file, "CG-CI-009", Severity.LOW, "Security job is allowed to fail", line=line_of(job, "allow_failure") or jline,
                    resource=scope,
                    description="Failures of this security job never block the pipeline, so findings can be silently ignored.",
                    remediation="Fail the pipeline on high/critical findings (allow_failure: false), with an explicit exception process.",
                )
            )

    missing = [label for label, pattern in _SECURITY_TEMPLATES.items() if not pattern.search(all_script_text)]
    if missing:
        findings.append(
            _f(
                file, "CG-CI-005", Severity.MEDIUM if len(missing) >= 3 else Severity.LOW,
                f"Pipeline is missing security stages: {', '.join(missing)}", line=1, resource="pipeline",
                description="Security testing is not part of the delivery pipeline, so vulnerable code, dependencies, images or secrets can reach production undetected.",
                remediation="Add the corresponding GitLab security templates or equivalent open-source scanners.",
                ref="OWASP CICD-SEC-1",
                fix=(
                    "include:\n  - template: Jobs/SAST.gitlab-ci.yml\n  - template: Jobs/Secret-Detection.gitlab-ci.yml\n"
                    "  - template: Jobs/Dependency-Scanning.gitlab-ci.yml\n  - template: Jobs/Container-Scanning.gitlab-ci.yml\n"
                    "  - template: Jobs/SAST-IaC.gitlab-ci.yml"
                ),
            )
        )
    return findings
