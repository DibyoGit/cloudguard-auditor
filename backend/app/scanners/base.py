"""Common scanner contract.

Every scanner (the built-in rule engine, Trivy, Checkov, Semgrep) receives the same
ScanContext and returns NormalizedFinding objects. The dashboard, scoring and PDF
report only ever see NormalizedFinding, so new scanners can be added without
touching anything downstream.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from pathlib import Path

from app.models.enums import ArtifactKind, Severity


@dataclass
class ScanFile:
    relative_path: str  # path shown to the customer, e.g. "k8s/deployment.yaml"
    absolute_path: Path  # path inside the worker's temporary workspace
    kind: ArtifactKind

    def read_text(self) -> str:
        return self.absolute_path.read_text(encoding="utf-8", errors="replace")


@dataclass
class ScanContext:
    workdir: Path
    files: list[ScanFile]
    timeout_seconds: int = 600
    images: list[str] = field(default_factory=list)  # container image references (CLI --image)

    def files_of(self, *kinds: ArtifactKind) -> list[ScanFile]:
        return [f for f in self.files if f.kind in kinds]

    def kinds(self) -> set[ArtifactKind]:
        kinds = {f.kind for f in self.files}
        if self.images:
            kinds.add(ArtifactKind.CONTAINER_IMAGE)
        return kinds

    def kind_for_path(self, path: str | None) -> ArtifactKind:
        if not path:
            return ArtifactKind.UNKNOWN
        norm = path.replace("\\", "/").lstrip("./").lstrip("/")
        for f in self.files:
            if f.relative_path == norm or norm.endswith("/" + f.relative_path) or f.relative_path.endswith(norm):
                return f.kind
        return ArtifactKind.UNKNOWN


@dataclass
class NormalizedFinding:
    rule_id: str
    scanner: str
    severity: Severity
    title: str
    category: ArtifactKind = ArtifactKind.UNKNOWN
    description: str | None = None
    resource: str | None = None
    file_path: str | None = None
    line_number: int | None = None
    remediation: str | None = None
    evidence: str | None = None
    fix_snippet: str | None = None
    compliance: list[str] = field(default_factory=list)
    reference_url: str | None = None


class ScannerUnavailable(Exception):
    """Raised when an external scanner binary is not installed on this worker."""


class Scanner(abc.ABC):
    name: str = "base"
    #: kinds of artifact this scanner can analyse; it is skipped when none are present
    supported_kinds: frozenset[ArtifactKind] = frozenset()

    def applies_to(self, ctx: ScanContext) -> bool:
        return bool(self.supported_kinds & ctx.kinds())

    def is_available(self) -> bool:
        return True

    def version(self) -> str | None:
        return None

    @abc.abstractmethod
    def run(self, ctx: ScanContext) -> list[NormalizedFinding]: ...
