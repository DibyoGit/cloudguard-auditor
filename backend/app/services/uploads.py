"""Validation of uploaded files, including safe extraction of .zip archives.

Controls (see docs/security-model.md):
- extension allow-list and per-file / per-scan size limits
- text-only content (UTF-8, no NUL bytes): we never accept binaries
- archive limits: member count, total uncompressed size, compression ratio, no links,
  no absolute paths or `..` components, no nested archives
- display names are sanitised; storage keys are generated separately
"""

from __future__ import annotations

import hashlib
import io
import posixpath
import re
import stat
import zipfile
from dataclasses import dataclass

from app.core.config import get_settings
from app.models.enums import ArtifactKind, ScanType
from app.scanners.detect import detect_kind, is_allowed_filename


class UploadError(ValueError):
    pass


@dataclass
class ValidatedFile:
    name: str  # sanitised relative path, e.g. "k8s/deployment.yaml"
    content: bytes
    kind: ArtifactKind

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content).hexdigest()


_SAFE_CHARS = re.compile(r"[^A-Za-z0-9._\-/ ]")


def sanitize_name(name: str) -> str:
    name = name.replace("\\", "/")
    parts = [p for p in name.split("/") if p not in ("", ".", "..")]
    clean = "/".join(_SAFE_CHARS.sub("_", p).strip() or "_" for p in parts)
    return clean[-255:] if clean else "unnamed"


def _decode_text(name: str, data: bytes) -> str:
    if b"\x00" in data:
        raise UploadError(f"{name}: binary content is not accepted")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UploadError(f"{name}: file must be UTF-8 text") from exc


def _extract_zip(name: str, data: bytes) -> list[tuple[str, bytes]]:
    settings = get_settings()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise UploadError(f"{name}: not a valid zip archive") from exc
    members = [m for m in zf.infolist() if not m.is_dir()]
    if len(members) > settings.max_archive_members:
        raise UploadError(f"{name}: archive has more than {settings.max_archive_members} files")
    total = sum(m.file_size for m in members)
    if total > settings.max_archive_uncompressed_bytes:
        raise UploadError(f"{name}: archive expands beyond the allowed size")
    out: list[tuple[str, bytes]] = []
    for m in members:
        mode = m.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise UploadError(f"{name}: symbolic links are not allowed in archives")
        normalized = posixpath.normpath(m.filename.replace("\\", "/"))
        if normalized.startswith(("/", "../")) or normalized == ".." or re.match(r"^[A-Za-z]:", normalized):
            raise UploadError(f"{name}: archive contains an unsafe path")
        if m.compress_size and m.file_size / max(m.compress_size, 1) > 200:
            raise UploadError(f"{name}: suspicious compression ratio")
        base = posixpath.basename(normalized)
        if base.startswith(".") and base not in {".gitlab-ci.yml", ".gitlab-ci.yaml"}:
            continue  # skip hidden files such as .git metadata, .DS_Store
        if normalized.startswith(("__MACOSX/", ".git/")) or not is_allowed_filename(base) or base.lower().endswith(".zip"):
            continue  # silently ignore unrelated files (README, images, nested archives)
        with zf.open(m) as fh:
            content = fh.read(settings.max_upload_bytes + 1)
        if len(content) > settings.max_upload_bytes:
            raise UploadError(f"{name}/{normalized}: file exceeds the size limit")
        out.append((normalized, content))
    return out


def validate_uploads(files: list[tuple[str, bytes]], scan_type: ScanType = ScanType.AUTO) -> list[ValidatedFile]:
    settings = get_settings()
    if not files:
        raise UploadError("upload at least one file")

    expanded: list[tuple[str, bytes]] = []
    for raw_name, data in files:
        name = sanitize_name(raw_name or "unnamed")
        if not is_allowed_filename(name):
            raise UploadError(
                f"{name}: unsupported file type. Upload Dockerfiles, Kubernetes YAML, Terraform (.tf), .gitlab-ci.yml or a .zip of them"
            )
        if len(data) > settings.max_upload_bytes:
            raise UploadError(f"{name}: exceeds the {settings.max_upload_bytes // (1024 * 1024)} MB limit")
        if name.lower().endswith(".zip"):
            expanded.extend(_extract_zip(name, data))
        else:
            expanded.append((name, data))

    if len(expanded) > settings.max_files_per_scan:
        raise UploadError(f"a scan can contain at most {settings.max_files_per_scan} files")

    result: list[ValidatedFile] = []
    seen: set[str] = set()
    for name, data in expanded:
        name = sanitize_name(name)
        if name in seen:  # same name uploaded twice: keep both, disambiguated
            stem, dot, ext = name.rpartition(".")
            i = 2
            while f"{stem}-{i}{dot}{ext}" in seen:
                i += 1
            name = f"{stem}-{i}{dot}{ext}" if dot else f"{name}-{i}"
        seen.add(name)
        text = _decode_text(name, data)
        kind = detect_kind(name, text)
        if scan_type != ScanType.AUTO and kind == ArtifactKind.UNKNOWN:
            kind = ArtifactKind(scan_type.value)
        result.append(ValidatedFile(name=name, content=data, kind=kind))

    if all(f.kind == ArtifactKind.UNKNOWN for f in result):
        raise UploadError("none of the uploaded files was recognised as a Dockerfile, Kubernetes manifest, Terraform or GitLab CI file")
    return result
