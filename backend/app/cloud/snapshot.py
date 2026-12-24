"""Validation of snapshots received from customer-side collectors (untrusted input).

Snapshots are data only: they are never executed or passed to a shell. This bounds depth,
list sizes and string lengths, drops non-JSON types and redacts secret-looking values,
before the pure rule functions read them defensively with .get().
"""

from __future__ import annotations

from typing import Any

from app.scanners.normalizer import redact

MAX_DEPTH = 12
MAX_LIST = 5000
MAX_STR = 4000
MAX_KEYS = 500
KINDS = {"aws", "gcp", "kubernetes", "terraform"}


class SnapshotError(ValueError):
    pass


def bound(value: Any, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        return None
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return redact(value[:MAX_STR])
    if isinstance(value, list):
        return [bound(v, depth + 1) for v in value[:MAX_LIST]]
    if isinstance(value, dict):
        out = {}
        for i, (k, v) in enumerate(value.items()):
            if i >= MAX_KEYS:
                break
            out[str(k)[:200]] = bound(v, depth + 1)
        return out
    return None


def validate(kind: str, snapshot: Any) -> dict:
    if kind not in KINDS:
        raise SnapshotError(f"kind must be one of {', '.join(sorted(KINDS))}")
    if not isinstance(snapshot, dict):
        raise SnapshotError("snapshot must be a JSON object")
    clean = bound(snapshot)
    if kind == "aws" and clean.get("provider") != "AWS":
        raise SnapshotError("not an AWS snapshot")
    if kind == "gcp" and (clean.get("provider") != "GCP" or not isinstance(clean.get("project"), dict)):
        raise SnapshotError("not a GCP snapshot")
    if kind == "kubernetes" and not isinstance(clean.get("cluster"), dict):
        raise SnapshotError("not a Kubernetes snapshot")
    if int(clean.get("schema_version") or 1) != 1:
        raise SnapshotError("unsupported schema_version")
    return clean
