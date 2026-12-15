import io
import zipfile

import pytest

from app.models.enums import ArtifactKind
from app.services.uploads import UploadError, sanitize_name, validate_uploads


def _zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_sanitize_name_strips_traversal():
    assert sanitize_name("../../etc/passwd") == "etc/passwd"
    assert sanitize_name("C:\\evil\\..\\Dockerfile") == "C_/evil/Dockerfile"


def test_rejects_unsupported_and_binary():
    with pytest.raises(UploadError):
        validate_uploads([("evil.exe", b"MZ")])
    with pytest.raises(UploadError):
        validate_uploads([("Dockerfile", b"FROM x\x00")])


def test_zip_is_extracted_and_filtered():
    data = _zip({"infra/main.tf": b'resource "aws_s3_bucket" "b" {}', "README.md": b"hi", "k8s/pod.yaml": b"apiVersion: v1\nkind: Pod\n"})
    files = validate_uploads([("bundle.zip", data)])
    assert {f.name: f.kind for f in files} == {"infra/main.tf": ArtifactKind.TERRAFORM, "k8s/pod.yaml": ArtifactKind.KUBERNETES}


def test_zip_slip_rejected():
    with pytest.raises(UploadError):
        validate_uploads([("bad.zip", _zip({"../../main.tf": b"x"}))])


def test_unrecognised_only_rejected():
    with pytest.raises(UploadError):
        validate_uploads([("notes.yaml", b"foo: bar")])
