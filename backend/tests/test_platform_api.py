"""End-to-end API tests for the platform modules: accounts, assessments, overviews, remediation,
SOC 2 readiness, evidence, FinOps, executive reports, schedules, snapshot ingestion and tenant isolation."""

import io
import zipfile

from app.demo import fixtures
from app.models.enums import Plan
from tests.conftest import register, set_org


def _demo_org(client, email="owner@example.com", org="Acme"):
    headers = register(client, email=email, org=org)
    set_org(email=email, plan=Plan.ADVANCED, is_demo=True)
    return headers


def _demo_account(client, headers, name="prod (demo)", provider="AWS"):
    r = client.post("/api/v1/accounts", headers=headers, json={
        "provider": provider, "name": name, "integration_mode": "DEMO" if provider == "AWS" else "COLLECTOR",
        "environment": "production", "modules": ["cspm", "finops"]})
    assert r.status_code == 201, r.text
    return r.json()


def _assess(client, headers, account_id):
    r = client.post(f"/api/v1/accounts/{account_id}/assessments", headers=headers)
    assert r.status_code == 202, r.text
    return {s["module"]: s for s in r.json()}


def test_module_entitlements(client):
    headers = register(client)  # trial: cspm + devsecops
    assert client.get("/api/v1/finops/overview", headers=headers).status_code == 402
    assert client.get("/api/v1/compliance/soc2", headers=headers).status_code == 402
    assert client.get("/api/v1/cloudops/overview", headers=headers).status_code == 402
    assert client.get("/api/v1/cloud/overview", headers=headers).status_code == 200
    # demo integration is reserved for demo organizations
    r = client.post("/api/v1/accounts", headers=headers, json={"name": "x", "integration_mode": "DEMO"})
    assert r.status_code == 403
    # Azure is modelled but not implemented, and says so; GCP is implemented and validates the project id
    r = client.post("/api/v1/accounts", headers=headers, json={"provider": "AZURE", "name": "z", "integration_mode": "COLLECTOR"})
    assert r.status_code == 501
    r = client.post("/api/v1/accounts", headers=headers, json={"provider": "GCP", "name": "g", "integration_mode": "COLLECTOR"})
    assert r.status_code == 422
    # weekly schedules are not part of the trial
    acc = client.post("/api/v1/accounts", headers=headers, json={
        "name": "prod", "role_arn": "arn:aws:iam::123456789012:role/CloudGuardAudit"}).json()
    r = client.post("/api/v1/schedules", headers=headers, json={"kind": "ASSESSMENT", "account_id": acc["id"], "frequency": "WEEKLY"})
    assert r.status_code == 402


def test_account_onboarding_validation(client):
    headers = register(client)
    bad = client.post("/api/v1/accounts", headers=headers, json={"name": "p", "role_arn": "arn:aws:iam::123:role/x"})
    assert bad.status_code == 422
    bad = client.post("/api/v1/accounts", headers=headers, json={"name": "p", "regions": ["mars-1"]})
    assert bad.status_code == 422
    acc = client.post("/api/v1/accounts", headers=headers, json={
        "name": "prod", "role_arn": "arn:aws:iam::123456789012:role/CloudGuardAudit"}).json()
    assert acc["status"] == "PENDING" and acc["external_id"].startswith("cg-") and acc["external_account_id"] == "123456789012"
    ob = client.get(f"/api/v1/accounts/{acc['id']}/onboarding", headers=headers).json()
    assert ob["external_id"] == acc["external_id"] and "444455556666" in str(ob["trust_policy"])
    upd = client.patch(f"/api/v1/accounts/{acc['id']}", headers=headers, json={"regions": ["eu-west-1"], "name": "production"})
    assert upd.status_code == 200 and upd.json()["regions"] == ["eu-west-1"]
    assert client.patch(f"/api/v1/accounts/{acc['id']}", headers=headers, json={"regions": ["nope"]}).status_code == 422
    # trial allows one cloud account
    second = client.post("/api/v1/accounts", headers=headers, json={"name": "dev", "role_arn": "arn:aws:iam::123456789013:role/x"})
    assert second.status_code == 402


def test_demo_assessment_lifecycle(client):
    headers = _demo_org(client)
    acc = _demo_account(client, headers)
    first = _assess(client, headers, acc["id"])
    assert set(first) == {"cspm", "finops"}
    assert first["cspm"]["status"] == "COMPLETED" and first["cspm"]["total_findings"] > 20

    findings = client.get("/api/v1/findings", headers=headers, params={"module": "cspm", "sort": "risk"}).json()
    assert findings[0]["risk_score"] >= findings[-1]["risk_score"]
    assert all(f["account_id"] == acc["id"] for f in findings)
    resources = client.get(f"/api/v1/accounts/{acc['id']}/resources", headers=headers).json()
    assert any(r["is_public"] for r in resources)

    rem = client.get("/api/v1/remediations", headers=headers).json()
    assert rem and all(r["status"] == "OPEN" for r in rem)
    target = next(r for r in rem if r["module"] == "cspm" and r["severity"] in ("LOW", "MEDIUM"))
    r = client.patch(f"/api/v1/remediations/{target['id']}", headers=headers, json={"status": "RISK_ACCEPTED", "notes": "compensating control"})
    assert r.status_code == 200
    assert client.patch(f"/api/v1/remediations/{target['id']}", headers=headers, json={"status": "RESOLVED"}).status_code == 422

    second = _assess(client, headers, acc["id"])
    assert second["cspm"]["security_score"] > first["cspm"]["security_score"]
    rem2 = {r["id"]: r for r in client.get("/api/v1/remediations", headers=headers, params={"status": "all"}).json()}
    assert any(r["status"] == "RESOLVED" for r in rem2.values()), "fixed issues are verified as resolved by the re-assessment"
    if target["id"] in rem2 and rem2[target["id"]]["status"] != "RESOLVED":
        assert rem2[target["id"]]["status"] == "RISK_ACCEPTED", "triage decisions survive re-assessments"
    summary = client.get("/api/v1/remediations/summary", headers=headers).json()
    assert summary["by_status"]["RESOLVED"] >= 1 and summary["by_status"]["RISK_ACCEPTED"] + summary["by_status"]["RESOLVED"] >= 1

    ov = client.get("/api/v1/overview", headers=headers).json()
    assert ov["demo_data"] is True and "DEMO" in ov["data_sources"]
    assert ov["posture_score"] is not None and ov["cloud"]["accounts"] == 1
    assert ov["finops"]["potential_monthly_savings"] > 0
    assert ov["compliance"]["readiness_pct"] is not None
    cloud = client.get("/api/v1/cloud/overview", headers=headers)
    assert cloud.status_code == 200
    fin = client.get("/api/v1/finops/overview", headers=headers).json()
    assert any(x["estimated_monthly_savings"] for x in fin["recommendations"])


def test_compliance_evidence_and_export(client):
    headers = _demo_org(client)
    soc2 = client.get("/api/v1/compliance/soc2", headers=headers).json()
    assert all(c["status"] == "NOT_ASSESSED" for c in soc2["controls"]), "nothing collected yet: nothing is claimed"
    assert "not" in soc2["summary"]["disclaimer"].lower()

    _assess(client, headers, _demo_account(client, headers)["id"])
    soc2 = client.get("/api/v1/compliance/soc2", headers=headers).json()
    statuses = {c["id"]: c["status"] for c in soc2["controls"]}
    assert statuses["CC6.1"] in ("NON_COMPLIANT", "PARTIALLY_COMPLIANT")
    detail = client.get("/api/v1/compliance/soc2/controls/CC6.1", headers=headers).json()
    assert detail["findings"]

    # evidence uploads are validated by content, not by the declared name/type
    exe = ("policy.pdf", b"MZ\x90\x00 not a pdf", "application/pdf")
    assert client.post("/api/v1/evidence", headers=headers, files={"file": exe}, data={"evidence_key": "manual.security_policy"}).status_code == 415
    svg = ("x.svg", b"<svg onload=alert(1)>", "image/svg+xml")
    assert client.post("/api/v1/evidence", headers=headers, files={"file": svg}, data={"evidence_key": "manual.security_policy"}).status_code == 415
    bad_ctl = client.post("/api/v1/evidence", headers=headers, files={"file": ("p.pdf", b"%PDF-1.7\n...", "application/pdf")},
                          data={"evidence_key": "manual.security_policy", "control_ids": "CC99.9"})
    assert bad_ctl.status_code == 422
    ok = client.post("/api/v1/evidence", headers=headers, files={"file": ("../../etc/Policy v2.pdf", b"%PDF-1.7\n...", "application/pdf")},
                     data={"evidence_key": "manual.security_policy", "title": "Information security policy"})
    assert ok.status_code == 201, ok.text
    ev = ok.json()
    assert "/" not in ev["file_name"] and ev["version"] == 1
    dl = client.get(f"/api/v1/evidence/{ev['id']}/download", headers=headers)
    assert dl.status_code == 200 and dl.content.startswith(b"%PDF")
    assert "attachment" in dl.headers["content-disposition"]

    override = client.patch("/api/v1/compliance/soc2/controls/CC6.1", headers=headers, json={"status_override": "COMPLIANT"})
    assert override.status_code == 422  # a reason is required
    assert client.patch("/api/v1/compliance/soc2/controls/CC6.1", headers=headers, json={"owner_name": "CTO"}).status_code == 200

    export = client.get("/api/v1/compliance/soc2/export", headers=headers)
    assert export.status_code == 200
    z = zipfile.ZipFile(io.BytesIO(export.content))
    names = z.namelist()
    assert {"README.txt", "controls.csv", "controls.json", "manifest.json"} <= set(names)
    assert any(n.startswith("evidence/") for n in names)
    assert "does not" in z.read("README.txt").decode().lower() or "not a soc 2" in z.read("README.txt").decode().lower()


def test_executive_report_and_schedules(client):
    headers = _demo_org(client)
    acc = _demo_account(client, headers)
    _assess(client, headers, acc["id"])
    r = client.post("/api/v1/reports/executive", headers=headers, json={})
    assert r.status_code == 201, r.text
    pdf = client.get(f"/api/v1/reports/executive/{r.json()['id']}/download", headers=headers)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    s = client.post("/api/v1/schedules", headers=headers, json={"kind": "ASSESSMENT", "account_id": acc["id"], "frequency": "WEEKLY",
                                                                 "recipients": ["cto@example.com"]})
    assert s.status_code == 201, s.text
    assert client.post("/api/v1/schedules", headers=headers, json={"kind": "EXECUTIVE_REPORT", "frequency": "WEEKLY"}).status_code == 422
    assert client.patch(f"/api/v1/schedules/{s.json()['id']}", headers=headers, json={"enabled": False}).json()["enabled"] is False


def test_tenant_isolation(client):
    a = _demo_org(client, "a@example.com", "Org A")
    acc = _demo_account(client, a)
    _assess(client, a, acc["id"])
    ev = client.post("/api/v1/evidence", headers=a, files={"file": ("p.pdf", b"%PDF-1.7\n", "application/pdf")},
                     data={"evidence_key": "manual.security_policy"}).json()
    rep = client.post("/api/v1/reports/executive", headers=a, json={}).json()
    rem = client.get("/api/v1/remediations", headers=a).json()[0]
    finding = client.get("/api/v1/findings", headers=a).json()[0]

    b = _demo_org(client, "b@example.com", "Org B")
    for path in (f"/api/v1/accounts/{acc['id']}", f"/api/v1/accounts/{acc['id']}/resources", f"/api/v1/accounts/{acc['id']}/onboarding",
                 f"/api/v1/evidence/{ev['id']}", f"/api/v1/evidence/{ev['id']}/download",
                 f"/api/v1/reports/executive/{rep['id']}/download", f"/api/v1/scans/{finding['scan_id']}/findings"):
        assert client.get(path, headers=b).status_code == 404, path
    assert client.patch(f"/api/v1/remediations/{rem['id']}", headers=b, json={"status": "FALSE_POSITIVE"}).status_code == 404
    assert client.patch(f"/api/v1/findings/{finding['id']}", headers=b, json={"status": "FALSE_POSITIVE"}).status_code == 404
    assert client.post(f"/api/v1/accounts/{acc['id']}/assessments", headers=b).status_code == 404
    assert client.get("/api/v1/findings", headers=b).json() == []
    assert client.get("/api/v1/remediations", headers=b).json() == []
    assert client.get("/api/v1/evidence", headers=b).json() == []
    assert client.get("/api/v1/overview", headers=b).json()["posture_score"] is None


def test_snapshot_ingest_with_api_key(client):
    headers = register(client)
    set_org(plan=Plan.ADVANCED)
    key = client.post("/api/v1/api-keys", headers=headers, json={"name": "collector"}).json()["key"]
    api = {"Authorization": f"Bearer {key}"}
    client.post("/api/v1/accounts", headers=headers, json={"provider": "KUBERNETES", "name": "prod-eks", "integration_mode": "COLLECTOR"})
    client.post("/api/v1/accounts", headers=headers, json={"name": "prod", "integration_mode": "COLLECTOR", "external_account_id": "999999999999"})

    body = {"schema_version": 1, "kind": "kubernetes", "account": "prod-eks", "snapshot": fixtures.k8s_snapshot(0)}
    r = client.post("/api/v1/ingest/snapshots", headers=api, json=body)
    assert r.status_code == 201, r.text
    assert r.json()["assessments"][0]["module"] == "cloudops" and r.json()["assessments"][0]["findings"] > 5
    assert client.post("/api/v1/ingest/snapshots", headers=api, json={**body, "account": "missing"}).status_code == 404
    assert client.post("/api/v1/ingest/snapshots", headers=api, json={**body, "kind": "aws"}).status_code == 409
    wrong = {"schema_version": 1, "kind": "aws", "account": "prod", "snapshot": fixtures.aws_snapshot(0)}  # account 111122223333
    assert client.post("/api/v1/ingest/snapshots", headers=api, json=wrong).status_code == 409
    assert client.post("/api/v1/ingest/snapshots", headers=headers, json=body).status_code == 401  # user sessions cannot ingest
    ops = client.get("/api/v1/cloudops/overview", headers=headers).json()
    assert ops["clusters"]


def test_account_deletion_purges_data(client):
    headers = _demo_org(client)
    acc = _demo_account(client, headers)
    _assess(client, headers, acc["id"])
    assert client.delete(f"/api/v1/accounts/{acc['id']}", headers=headers).status_code == 204
    assert client.get("/api/v1/findings", headers=headers).json() == []
    assert client.get("/api/v1/remediations", headers=headers).json() == []
    events = client.get("/api/v1/audit-events", headers=headers).json()
    assert {"account.created", "assessment.started", "account.deleted"} <= {e["action"] for e in events}
