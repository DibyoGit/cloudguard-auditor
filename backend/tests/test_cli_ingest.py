import io
import json

import pytest
from PIL import Image

from app.cli.main import build_document, collect_files, main, to_sarif
from app.db import SessionLocal
from app.models import Organization
from app.models.enums import ArtifactKind, Plan, Severity
from app.scanners.base import ScanContext
from app.scanners.detect import is_dependency_file
from app.scanners.engine import run_scanners
from app.scanners.registry import enabled_scanners
from app.scanners.trivy_vuln import parse_trivy_vulns
from tests.conftest import SAMPLES, register

TRIVY_FS_OUTPUT = {
    "Results": [
        {
            "Target": "requirements.txt",
            "Type": "pip",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-0001",
                    "PkgName": "requests",
                    "InstalledVersion": "2.19.0",
                    "FixedVersion": "2.31.0",
                    "Severity": "HIGH",
                    "Title": "Example issue",
                    "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-0001",
                },
                {"VulnerabilityID": "CVE-2024-0002", "PkgName": "urllib3", "InstalledVersion": "1.0", "Severity": "LOW"},
            ],
        }
    ]
}


# --- scanners / CLI ----------------------------------------------------------------
def test_parse_trivy_vulns():
    findings = parse_trivy_vulns(json.dumps(TRIVY_FS_OUTPUT), ArtifactKind.DEPENDENCIES)
    assert len(findings) == 2
    first, second = findings
    assert first.severity == Severity.HIGH
    assert first.file_path == "requirements.txt"
    assert first.resource == "requests@2.19.0"
    assert first.fix_snippet == "requests>=2.31.0"
    assert "2.31.0" in first.remediation
    assert second.fix_snippet is None and "No fixed version" in second.remediation

    image = parse_trivy_vulns(json.dumps(TRIVY_FS_OUTPUT), ArtifactKind.CONTAINER_IMAGE, image="app:1.0")
    assert image[0].file_path == "app:1.0" and image[0].fix_snippet is None
    assert parse_trivy_vulns("", ArtifactKind.DEPENDENCIES) == []


def test_dependency_detection():
    assert is_dependency_file("package-lock.json")
    assert is_dependency_file("requirements-dev.txt")
    assert is_dependency_file("go.sum")
    assert not is_dependency_file("Dockerfile")


def test_collect_files_skips_vendor_and_hidden(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\n")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "Dockerfile").write_text("FROM alpine\n")
    (tmp_path / ".hidden").mkdir()
    (tmp_path / ".hidden" / "Dockerfile").write_text("FROM alpine\n")
    (tmp_path / ".gitlab").mkdir()
    (tmp_path / ".gitlab" / "ci.yml").write_text("stages: [build]\n")
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    paths = {f.relative_path for f in collect_files(tmp_path)}
    assert "Dockerfile" in paths and "requirements.txt" in paths
    assert not any(p.startswith(("node_modules", ".hidden")) for p in paths)
    assert "requirements.txt" not in {f.relative_path for f in collect_files(tmp_path, include_dependencies=False)}


def test_cli_exit_codes_and_outputs(tmp_path, capsys):
    out = tmp_path / "out.json"
    sarif = tmp_path / "out.sarif"
    pdf = tmp_path / "out.pdf"
    args = [str(SAMPLES / "insecure"), "--scanners", "builtin", "--json", str(out), "--sarif", str(sarif), "--pdf", str(pdf)]
    assert main(["scan", *args, "--fail-on", "high"]) == 1
    assert main(["scan", *args, "--fail-on", "none"]) == 0
    assert main(["scan", str(SAMPLES / "secure"), "--scanners", "builtin", "--fail-on", "low"]) == 0
    assert main(["scan", str(tmp_path / "missing")]) == 2
    assert main(["scan", str(SAMPLES / "secure"), "--scanners", "nope"]) == 2

    doc = json.loads(out.read_text())
    assert doc["schema_version"] == 1
    assert doc["summary"]["total_findings"] == len(doc["findings"]) > 0
    assert doc["summary"]["security_score"] < 50
    assert pdf.read_bytes().startswith(b"%PDF")
    report = json.loads(sarif.read_text())
    assert report["version"] == "2.1.0"
    assert len(report["runs"][0]["results"]) == len(doc["findings"])
    # Secrets are masked before anything is written or uploaded.
    assert "AKIA" not in out.read_text()


def _cli_document(sample="insecure"):
    root = SAMPLES / sample
    files = collect_files(root)
    ctx = ScanContext(workdir=root, files=files, timeout_seconds=60)
    results = run_scanners(ctx, enabled_scanners(["builtin"]))
    return build_document(files, [], results, {"repository": "acme/payments", "branch": "main", "commit": "abc123"}, True)


def test_sarif_has_one_rule_per_rule_id():
    sarif = to_sarif(_cli_document())
    rule_ids = [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]]
    assert len(rule_ids) == len(set(rule_ids))


# --- API keys + ingestion ----------------------------------------------------------
def _create_key(client, auth, name="gitlab-ci"):
    r = client.post("/api/v1/api-keys", headers=auth, json={"name": name})
    assert r.status_code == 201, r.text
    return r.json()


def test_api_key_lifecycle(client, auth):
    created = _create_key(client, auth)
    assert created["key"].startswith("cg_") and created["key"].startswith(created["prefix"])
    listed = client.get("/api/v1/api-keys", headers=auth).json()
    assert len(listed) == 1 and "key" not in listed[0] and "key_hash" not in listed[0]

    # An API key cannot be used for the dashboard API, only for ingestion.
    assert client.get("/api/v1/projects", headers={"Authorization": f"Bearer {created['key']}"}).status_code == 401

    assert client.delete(f"/api/v1/api-keys/{created['id']}", headers=auth).status_code == 204
    doc = {"schema_version": 1, "project": "p", "findings": []}
    r = client.post("/api/v1/ingest/scans", json=doc, headers={"Authorization": f"Bearer {created['key']}"})
    assert r.status_code == 401


def test_ingest_rejects_bad_keys(client):
    doc = {"schema_version": 1, "project": "p", "findings": []}
    assert client.post("/api/v1/ingest/scans", json=doc).status_code == 401
    assert client.post("/api/v1/ingest/scans", json=doc, headers={"Authorization": "Bearer cg_wrong"}).status_code == 401
    session = register(client, "other@example.com", "Other")
    assert client.post("/api/v1/ingest/scans", json=doc, headers=session).status_code == 401  # a login token is not a key


def test_ingest_cli_results(client, auth):
    key = _create_key(client, auth)["key"]
    doc = _cli_document()
    r = client.post("/api/v1/ingest/scans", json={**doc, "project": "payments-api"}, headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["dashboard_path"] == f"/scans/{body['scan_id']}"
    # The server computes the score itself and gets the same result as the CLI.
    assert body["security_score"] == doc["summary"]["security_score"]
    assert body["total_findings"] == doc["summary"]["total_findings"]

    scan = client.get(f"/api/v1/scans/{body['scan_id']}", headers=auth).json()
    assert scan["source"] == "CLI"
    assert (scan["repository"], scan["branch"], scan["commit_sha"]) == ("acme/payments", "main", "abc123")
    assert scan["status"] == "COMPLETED"
    assert {a["original_name"] for a in scan["artifacts"]} >= {"Dockerfile", ".gitlab-ci.yml"}

    corrected = client.get(f"/api/v1/scans/{body['scan_id']}/corrected", headers=auth).json()
    assert all(c["corrected"] is None and "CLI" in c["note"] for c in corrected)
    report = client.get(f"/api/v1/scans/{body['scan_id']}/report", headers=auth)
    assert report.status_code == 200 and report.content.startswith(b"%PDF")

    projects = client.get("/api/v1/projects", headers=auth).json()
    assert "payments-api" in [p["name"] for p in projects]

    # A second upload reuses the project.
    r2 = client.post("/api/v1/ingest/scans", json={**doc, "project": "Payments-API"}, headers={"Authorization": f"Bearer {key}"})
    assert r2.json()["project_id"] == body["project_id"]


def test_ingest_sanitizes_untrusted_input(client, auth):
    key = _create_key(client, auth)["key"]
    finding = {
        "rule_id": "X-1",
        "scanner": "custom",
        "category": "TERRAFORM",
        "severity": "HIGH",
        "title": "Leaked key",
        "evidence": 'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
        "reference_url": "javascript:alert(1)",
    }
    doc = {
        "schema_version": 1,
        "project": "p",
        "source": {"ci_url": "javascript:alert(1)"},
        "scanner_runs": [{"scanner_name": "custom", "status": "COMPLETED"}],
        "findings": [finding, finding],  # duplicates collapse
    }
    r = client.post("/api/v1/ingest/scans", json=doc, headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 201, r.text
    scan_id = r.json()["scan_id"]
    findings = client.get(f"/api/v1/scans/{scan_id}/findings", headers=auth).json()
    assert len(findings) == 1
    assert "wJalrXUtnFEMI" not in (findings[0]["evidence"] or "")
    assert findings[0]["reference_url"] is None
    assert client.get(f"/api/v1/scans/{scan_id}", headers=auth).json()["ci_url"] is None

    bad = {**doc, "findings": [{**finding, "severity": "SEVERE"}]}
    assert client.post("/api/v1/ingest/scans", json=bad, headers={"Authorization": f"Bearer {key}"}).status_code == 422


def test_ingest_tenant_isolation(client, auth):
    key = _create_key(client, auth)["key"]
    r = client.post(
        "/api/v1/ingest/scans", json={"schema_version": 1, "project": "p"}, headers={"Authorization": f"Bearer {key}"}
    )
    scan_id = r.json()["scan_id"]
    other = register(client, "other@example.com", "Other")
    assert client.get(f"/api/v1/scans/{scan_id}", headers=other).status_code == 404
    assert client.get("/api/v1/api-keys", headers=other).json() == []
    key_id = client.get("/api/v1/api-keys", headers=auth).json()[0]["id"]
    assert client.delete(f"/api/v1/api-keys/{key_id}", headers=other).status_code == 404


def test_ingest_counts_toward_quota(client, auth):
    key = _create_key(client, auth)["key"]
    headers = {"Authorization": f"Bearer {key}"}
    for _ in range(5):
        assert client.post("/api/v1/ingest/scans", json={"schema_version": 1, "project": "p"}, headers=headers).status_code == 201
    assert client.post("/api/v1/ingest/scans", json={"schema_version": 1, "project": "p"}, headers=headers).status_code == 402


# --- white-label branding ------------------------------------------------------------
def _set_plan(plan: Plan) -> None:
    with SessionLocal() as db:
        for org in db.query(Organization).all():
            org.plan = plan
        db.commit()


def _png(size=(120, 40)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, (20, 90, 200)).save(buf, format="PNG")
    return buf.getvalue()


def test_branding_requires_plan(client, auth):
    assert client.get("/api/v1/branding", headers=auth).json()["available"] is False
    r = client.put("/api/v1/branding", headers=auth, json={"brand_name": "Acme Consulting"})
    assert r.status_code == 402


@pytest.mark.parametrize("color", ["red", "#12345", "#12345G"])
def test_branding_validates_color(client, auth, color):
    _set_plan(Plan.CONSULTANCY)
    assert client.put("/api/v1/branding", headers=auth, json={"brand_color": color}).status_code == 422


def test_branded_report(client, auth):
    _set_plan(Plan.CONSULTANCY)
    r = client.put("/api/v1/branding", headers=auth, json={"brand_name": "Acme Consulting", "brand_color": "#0a7c66"})
    assert r.status_code == 200 and r.json()["brand_color"] == "#0A7C66"

    bad = client.put("/api/v1/branding/logo", headers=auth, files={"file": ("logo.svg", b"<svg onload=alert(1)>", "image/svg+xml")})
    assert bad.status_code == 415
    ok = client.put("/api/v1/branding/logo", headers=auth, files={"file": ("logo.png", _png(), "image/png")})
    assert ok.status_code == 200 and ok.json()["has_logo"] is True
    assert client.get("/api/v1/branding/logo", headers=auth).content.startswith(b"\x89PNG")

    pid = client.post("/api/v1/projects", headers=auth, json={"name": "shop", "client_name": "Globex"}).json()["id"]
    files = [("files", ("Dockerfile", b"FROM alpine:3.20\n"))]
    scan_id = client.post("/api/v1/scans", headers=auth, data={"project_id": pid}, files=files).json()["id"]
    pdf = client.get(f"/api/v1/scans/{scan_id}/report", headers=auth)
    assert pdf.status_code == 200

    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(pdf.content))
    text = reader.pages[0].extract_text()
    assert "Prepared for Globex by Acme Consulting" in text
    assert reader.metadata.author == "Acme Consulting"

    assert client.delete("/api/v1/branding/logo", headers=auth).json()["has_logo"] is False
