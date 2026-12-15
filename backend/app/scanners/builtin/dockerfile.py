"""Dockerfile security rules (CIS Docker Benchmark section 4 and common hardening practice)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.models.enums import ArtifactKind, Severity
from app.scanners.base import NormalizedFinding, ScanFile

SCANNER = "cloudguard"
CAT = ArtifactKind.DOCKERFILE


@dataclass
class Instruction:
    line: int
    keyword: str
    args: str
    raw: str


def parse_dockerfile(text: str) -> list[Instruction]:
    """Return instructions with the line number they start on; joins `\\` continuations."""
    out: list[Instruction] = []
    buf: list[str] = []
    start = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if buf and stripped.startswith("#"):
            continue
        if not buf:
            start = idx
        if stripped.endswith("\\"):
            buf.append(stripped[:-1])
            continue
        buf.append(stripped)
        joined = " ".join(b.strip() for b in buf)
        buf = []
        parts = joined.split(None, 1)
        keyword = parts[0].upper()
        args = parts[1] if len(parts) > 1 else ""
        out.append(Instruction(start, keyword, args, joined))
    if buf:
        joined = " ".join(buf)
        parts = joined.split(None, 1)
        out.append(Instruction(start, parts[0].upper(), parts[1] if len(parts) > 1 else "", joined))
    return out


_SECRET_KEY = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)")
_PIPE_TO_SHELL = re.compile(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")
_TLS_OFF = re.compile(
    r"(curl\b[^;&|]*\s(-k|--insecure)\b)|(wget\s[^;&|]*--no-check-certificate)|(--trusted-host)"
    r"|(strict-ssl\s+false)|(GIT_SSL_NO_VERIFY)|(sslverify\s*=?\s*false)",
    re.IGNORECASE,
)


def _f(rule_id, severity, title, file, line, *, description, remediation, evidence=None, fix=None, cis=None, resource=None):
    return NormalizedFinding(
        rule_id=rule_id,
        scanner=SCANNER,
        severity=severity,
        title=title,
        category=CAT,
        description=description,
        resource=resource,
        file_path=file.relative_path,
        line_number=line,
        remediation=remediation,
        evidence=evidence,
        fix_snippet=fix,
        compliance=[cis] if cis else [],
    )


def _env_pairs(args: str) -> list[str]:
    # ENV KEY=value KEY2=value  |  ENV KEY value
    if "=" in args.split(None, 1)[0]:
        return [p.split("=", 1)[0] for p in re.findall(r"[\w.\-]+=(?:\"[^\"]*\"|'[^']*'|\S+)", args)]
    return [args.split(None, 1)[0]] if args else []


def scan_dockerfile(file: ScanFile) -> list[NormalizedFinding]:
    instructions = parse_dockerfile(file.read_text())
    findings: list[NormalizedFinding] = []
    if not instructions:
        return findings

    # Index of the final build stage: only its USER/HEALTHCHECK matter at runtime.
    from_idx = [i for i, ins in enumerate(instructions) if ins.keyword == "FROM"]
    final_stage = instructions[from_idx[-1]:] if from_idx else instructions
    stage_aliases = {
        m.group(1).lower()
        for ins in instructions
        if ins.keyword == "FROM" and (m := re.search(r"(?i)\bAS\s+(\S+)", ins.args))
    }

    for ins in instructions:
        if ins.keyword == "FROM":
            tokens = [t for t in ins.args.split() if not t.startswith("--")]
            image = tokens[0] if tokens else ""
            if not image or image.lower() in stage_aliases or image.lower() == "scratch" or image.startswith("$"):
                continue
            if "@sha256:" in image:
                continue
            name_part = image.rsplit("/", 1)[-1]
            if ":" not in name_part or name_part.endswith(":latest"):
                findings.append(
                    _f(
                        "CG-DOCKER-002",
                        Severity.MEDIUM,
                        "Base image is not pinned to a specific version",
                        file,
                        ins.line,
                        description=(
                            f"The base image '{image}' uses the implicit or explicit 'latest' tag. Builds are not "
                            "reproducible and may silently pull a vulnerable or compromised image."
                        ),
                        remediation="Pin the base image to a specific version tag, ideally also to an immutable digest.",
                        evidence=ins.raw,
                        fix=f"FROM {image.split(':')[0]}:<version>@sha256:<digest>",
                        cis="CIS Docker 4.2",
                        resource=image,
                    )
                )

        elif ins.keyword in {"ENV", "ARG"}:
            keys = _env_pairs(ins.args) if ins.keyword == "ENV" else [ins.args.split("=", 1)[0].strip()]
            for key in keys:
                if _SECRET_KEY.search(key):
                    has_value = ins.keyword == "ENV" or "=" in ins.args
                    findings.append(
                        _f(
                            "CG-DOCKER-007",
                            Severity.CRITICAL if has_value else Severity.HIGH,
                            f"Secret '{key}' is defined with {ins.keyword}",
                            file,
                            ins.line,
                            description=(
                                f"{ins.keyword} values are stored in the image metadata and layer history. Anyone who "
                                "can pull the image can read them with `docker history` or `docker inspect`."
                            ),
                            remediation=(
                                "Pass secrets at runtime (orchestrator secrets, mounted files) or use BuildKit secret "
                                "mounts during the build. Rotate any secret that was already baked into an image."
                            ),
                            evidence=ins.raw,
                            fix=f"# syntax=docker/dockerfile:1\nRUN --mount=type=secret,id={key.lower()} \\\n    {key}=$(cat /run/secrets/{key.lower()}) <command>",
                            cis="CIS Docker 4.10",
                            resource=key,
                        )
                    )

        elif ins.keyword == "ADD":
            src = ins.args.split()[0] if ins.args else ""
            if re.match(r"(?i)https?://", src):
                findings.append(
                    _f(
                        "CG-DOCKER-005",
                        Severity.MEDIUM,
                        "ADD downloads a remote file without integrity verification",
                        file,
                        ins.line,
                        description="Files fetched by ADD from a URL are not checksum-verified and can be tampered with in transit or at the source.",
                        remediation="Download with curl/wget in a RUN step and verify a SHA-256 checksum, or use `ADD --checksum=sha256:...`.",
                        evidence=ins.raw,
                        fix=f"ADD --checksum=sha256:<expected-sha256> {src} /destination",
                        cis="CIS Docker 4.9",
                    )
                )
            elif not re.search(r"\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$", src):
                findings.append(
                    _f(
                        "CG-DOCKER-004",
                        Severity.LOW,
                        "ADD is used instead of COPY",
                        file,
                        ins.line,
                        description="ADD has implicit behaviour (remote URLs, automatic archive extraction) that can introduce unexpected content.",
                        remediation="Use COPY for local files; reserve ADD for intentionally extracting local tar archives.",
                        evidence=ins.raw,
                        fix="COPY " + ins.args,
                        cis="CIS Docker 4.9",
                    )
                )

        elif ins.keyword == "RUN":
            if _PIPE_TO_SHELL.search(ins.args):
                findings.append(
                    _f(
                        "CG-DOCKER-006",
                        Severity.HIGH,
                        "Remote script is piped directly into a shell",
                        file,
                        ins.line,
                        description="`curl | sh` executes whatever the remote server returns, with no integrity verification, at build time.",
                        remediation="Download the script, verify its checksum or signature, then execute it.",
                        evidence=ins.raw,
                        fix=(
                            "RUN curl -fsSLo /tmp/install.sh https://example.com/install.sh \\\n"
                            " && echo \"<sha256>  /tmp/install.sh\" | sha256sum -c - \\\n"
                            " && sh /tmp/install.sh && rm /tmp/install.sh"
                        ),
                    )
                )
            if _TLS_OFF.search(ins.args):
                findings.append(
                    _f(
                        "CG-DOCKER-015",
                        Severity.HIGH,
                        "TLS certificate verification is disabled",
                        file,
                        ins.line,
                        description="Disabling certificate verification allows man-in-the-middle attackers to inject packages or scripts into the image.",
                        remediation="Remove the insecure flag. If a private CA is required, add its certificate to the trust store.",
                        evidence=ins.raw,
                    )
                )
            if re.search(r"\bsudo\b", ins.args):
                findings.append(
                    _f(
                        "CG-DOCKER-010",
                        Severity.MEDIUM,
                        "sudo is used inside the image",
                        file,
                        ins.line,
                        description="sudo in containers has unpredictable TTY and signal behaviour and usually indicates privileged runtime use.",
                        remediation="Run privileged build steps as root before switching USER, and do not install sudo in the final image.",
                        evidence=ins.raw,
                    )
                )
            if re.search(r"chmod\s+(-R\s+)?0?777\b", ins.args):
                findings.append(
                    _f(
                        "CG-DOCKER-011",
                        Severity.MEDIUM,
                        "World-writable permissions (chmod 777)",
                        file,
                        ins.line,
                        description="World-writable files let any process in the container modify application code or configuration.",
                        remediation="Grant the minimum permissions required, owned by the application user (e.g. chown app:app and chmod 750).",
                        evidence=ins.raw,
                    )
                )
            if re.search(r"apt-get\s+install", ins.args) and "--no-install-recommends" not in ins.args:
                findings.append(
                    _f(
                        "CG-DOCKER-008",
                        Severity.LOW,
                        "apt-get install pulls in recommended packages",
                        file,
                        ins.line,
                        description="Recommended packages enlarge the attack surface without being needed by the application.",
                        remediation="Use `apt-get install -y --no-install-recommends` and remove /var/lib/apt/lists/* in the same RUN step.",
                        evidence=ins.raw,
                        fix="RUN apt-get update \\\n && apt-get install -y --no-install-recommends <packages> \\\n && rm -rf /var/lib/apt/lists/*",
                        cis="CIS Docker 4.3",
                    )
                )

        elif ins.keyword == "EXPOSE":
            for port in re.findall(r"\d+", ins.args):
                if port in {"22", "23", "3389"}:
                    findings.append(
                        _f(
                            "CG-DOCKER-009",
                            Severity.HIGH,
                            f"Remote administration port {port} is exposed",
                            file,
                            ins.line,
                            description="Running SSH/Telnet/RDP inside a container breaks immutability and adds a remote attack surface.",
                            remediation="Remove the remote administration service; use `kubectl exec` / `docker exec` for debugging.",
                            evidence=ins.raw,
                            cis="CIS Docker 4.8",
                            resource=f"port/{port}",
                        )
                    )

    users = [ins for ins in final_stage if ins.keyword == "USER"]
    last_user = users[-1].args.strip().split(":")[0] if users else None
    if last_user is None or last_user in {"root", "0"}:
        line = users[-1].line if users else final_stage[0].line
        findings.append(
            _f(
                "CG-DOCKER-001",
                Severity.HIGH,
                "Container runs as root" if users else "No non-root USER is defined",
                file,
                line,
                description=(
                    "Without a non-root USER the container process runs as UID 0. A container escape or application "
                    "compromise then starts with root privileges."
                ),
                remediation="Create a dedicated unprivileged user and switch to it with USER before CMD/ENTRYPOINT.",
                evidence=users[-1].raw if users else None,
                fix="RUN addgroup --system app && adduser --system --ingroup app app\nUSER app",
                cis="CIS Docker 4.1",
            )
        )

    if not any(ins.keyword == "HEALTHCHECK" for ins in final_stage):
        findings.append(
            _f(
                "CG-DOCKER-003",
                Severity.LOW,
                "No HEALTHCHECK instruction",
                file,
                final_stage[0].line,
                description="Without a health check the runtime cannot detect a hung or compromised process and restart it.",
                remediation="Add a HEALTHCHECK (or rely on Kubernetes liveness/readiness probes if the image only runs on Kubernetes).",
                fix="HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -qO- http://localhost:8080/health || exit 1",
                cis="CIS Docker 4.6",
            )
        )
    return findings


def harden_dockerfile(text: str) -> str | None:
    """Return a corrected Dockerfile with the mechanical fixes applied, or None if nothing changed."""
    lines = text.splitlines()
    instructions = parse_dockerfile(text)
    if not instructions:
        return None
    changed = False
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        m = re.match(r"(?i)^ADD\s+(?!https?://)(\S+)(.*)$", stripped)
        if m and not re.search(r"\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$", m.group(1)):
            line = line.replace(stripped, "COPY " + m.group(1) + m.group(2))
            changed = True
        if re.match(r"(?i)^\s*(RUN\s+)?.*apt-get\s+install", line) and "--no-install-recommends" not in line:
            line = re.sub(r"apt-get\s+install(\s+-y)?", "apt-get install -y --no-install-recommends", line, count=1)
            changed = True
        line = re.sub(r"chmod\s+(-R\s+)?0?777\b", lambda mm: "chmod " + (mm.group(1) or "") + "750", line)
        out.append(line)

    from_idx = [i for i, ins in enumerate(instructions) if ins.keyword == "FROM"]
    final_stage = instructions[from_idx[-1]:] if from_idx else instructions
    users = [ins for ins in final_stage if ins.keyword == "USER"]
    needs_user = not users or users[-1].args.strip().split(":")[0] in {"root", "0"}
    needs_health = not any(ins.keyword == "HEALTHCHECK" for ins in final_stage)

    if needs_user or needs_health:
        changed = True
        # insert before the final CMD/ENTRYPOINT, else at the end
        insert_at = len(out)
        for ins in reversed(final_stage):
            if ins.keyword in {"CMD", "ENTRYPOINT"}:
                insert_at = ins.line - 1
                break
        block: list[str] = []
        if needs_health:
            block += [
                "# CloudGuard: adjust the probe to your application's health endpoint",
                "HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -qO- http://localhost:8080/health || exit 1",
            ]
        if needs_user:
            if users:
                out = [ln for ln in out if not re.match(r"(?i)^\s*USER\s+(root|0)(:\S+)?\s*$", ln)]
                insert_at = min(insert_at, len(out))
            block += [
                "# CloudGuard: run as an unprivileged user (use adduser -S on Alpine-based images)",
                "RUN groupadd --system app && useradd --system --gid app --no-create-home app",
                "USER app",
            ]
        out[insert_at:insert_at] = block
    return "\n".join(out) + "\n" if changed else None
