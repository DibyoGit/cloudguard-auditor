"""Normalization helpers shared by every scanner integration."""

from __future__ import annotations

import hashlib
import re

from app.models.enums import Severity
from app.scanners.base import NormalizedFinding

_SEVERITY_ALIASES = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "ERROR": Severity.HIGH,  # semgrep
    "MEDIUM": Severity.MEDIUM,
    "MODERATE": Severity.MEDIUM,
    "WARNING": Severity.MEDIUM,  # semgrep
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
    "INFORMATIONAL": Severity.INFO,
    "NOTE": Severity.INFO,
    "UNKNOWN": Severity.MEDIUM,
}


def normalize_severity(value: str | None, default: Severity = Severity.MEDIUM) -> Severity:
    if not value:
        return default
    return _SEVERITY_ALIASES.get(str(value).strip().upper(), default)


_SECRET_PATTERNS = [
    # key = value / key: value pairs whose key looks sensitive
    re.compile(
        r"(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)"
        r"[\w\-]*\s*[:=]\s*[\"']?)([^\s\"']{4,})"
    ),
    re.compile(r"(AKIA|ASIA)[0-9A-Z]{16}"),  # AWS access key id
    re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),  # GitHub tokens
    re.compile(r"glpat-[A-Za-z0-9\-_]{20,}"),  # GitLab PAT
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]


def redact(text: str | None) -> str | None:
    """Mask secret values so they never reach the database, logs or reports."""
    if not text:
        return text
    out = text
    for pattern in _SECRET_PATTERNS:
        if pattern.groups >= 2:
            out = pattern.sub(lambda m: m.group(1) + "********", out)
        else:
            out = pattern.sub("********", out)
    return out


def truncate(text: str | None, limit: int) -> str | None:
    if text is None:
        return None
    return text if len(text) <= limit else text[: limit - 1] + "…"


def fingerprint(f: NormalizedFinding) -> str:
    """Stable identifier of a finding, used to deduplicate and to compare scans over time.

    Line numbers are deliberately excluded so that an unrelated edit higher up in the
    file does not make an existing finding look "new" in historical comparison. The title
    is included because one rule can fire several times on one resource (e.g. two
    hard-coded secrets in the same provider block); titles are deterministic per rule.
    """
    parts = [f.scanner, f.rule_id, (f.file_path or "").lower(), (f.resource or "").lower(), f.title]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def sanitize(f: NormalizedFinding) -> NormalizedFinding:
    f.title = truncate(redact(f.title), 1000) or f.rule_id
    f.description = truncate(redact(f.description), 4000)
    f.remediation = truncate(redact(f.remediation), 4000)
    f.evidence = truncate(redact(f.evidence), 2000)
    f.fix_snippet = truncate(f.fix_snippet, 4000)
    f.resource = truncate(f.resource, 500)
    f.rule_id = truncate(f.rule_id, 150) or "UNKNOWN"
    if f.file_path:
        f.file_path = f.file_path.replace("\\", "/").lstrip("/")
        if f.file_path.startswith("./"):
            f.file_path = f.file_path[2:]
    return f
