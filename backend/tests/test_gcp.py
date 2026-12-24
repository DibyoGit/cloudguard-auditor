"""GCP adapter, common Kubernetes security checks, GCP Terraform rules and provider-neutral SOC 2 mapping.

The GCP collector is exercised against a fake HTTP session that returns realistic Google API JSON;
no real Google Cloud project is contacted by the test suite."""

import json

import pytest

from app.cloud.gcp import collector as gcp_collector
from app.cloud.gcp import cspm_rules as gcp_rules
from app.cloud.gcp import onboarding as gcp_onboarding
from app.cloud.gcp.session import GcpAccessError, GcpClient, check_service_account
from app.cloud.kubernetes import security as k8s_security
from app.cloud.snapshot import validate
from app.demo import fixtures
from app.models.enums import ArtifactKind, Plan
from app.scanners.base import ScanFile
from app.scanners.builtin.terraform import scan_terraform
from tests.conftest import register, set_org

PROJECT = "acme-prod-1"
SA = f"cloudguard-reader@{PROJECT}.iam.gserviceaccount.com"


def _ids(ev) -> set[str]:
    return {f.rule_id for f in ev.findings}


# ---------------------------------------------------------------- fake Google APIs

class _Resp:
    def __init__(self, status: int, body: dict | None):
        self.status_code, self._body, self.reason = status, body, "error"
        self.content = json.dumps(body).encode() if body is not None else b""

    def json(self):
        return self._body


class FakeSession:
    """Routes GET/POST by URL; unknown URLs return an empty 200 response (an empty list)."""

    def __init__(self, routes: dict[str, tuple[int, dict]]):
        self.routes, self.calls = routes, []

    def _answer(self, method: str, url: str):
        self.calls.append((method, url))
        status, body = self.routes.get(url, (200, {}))
        return _Resp(status, body)

    def get(self, url, params=None, timeout=None):
        return self._answer("GET", url)

    def post(self, url, json=None, timeout=None):
        return self._answer("POST", url)


C = gcp_collector
KEY_NAME = f"projects/{PROJECT}/serviceAccounts/app@{PROJECT}.iam.gserviceaccount.com/keys/0123456789abcdef6789"
ROUTES = {
    f"{C.CRM}/projects/{PROJECT}": (200, {"projectId": PROJECT, "name": "projects/123456789", "displayName": "Acme prod",
                                          "parent": "organizations/42", "state": "ACTIVE"}),
    f"{C.CRM}/projects/{PROJECT}:getIamPolicy": (200, {"version": 3, "bindings": [
        {"role": "roles/owner", "members": ["user:alice@example.com"]},
        {"role": "roles/viewer", "members": ["allUsers"]}], "auditConfigs": []}),
    f"{C.IAM}/projects/{PROJECT}/serviceAccounts": (200, {"accounts": [{"email": f"app@{PROJECT}.iam.gserviceaccount.com",
                                                                         "displayName": "app"}]}),
    f"{C.IAM}/projects/{PROJECT}/serviceAccounts/app@{PROJECT}.iam.gserviceaccount.com/keys": (200, {"keys": [
        {"name": KEY_NAME, "validAfterTime": "2020-01-01T00:00:00Z", "validBeforeTime": "9999-12-31T23:59:59Z",
         "privateKeyData": "LS0tLS1CRUdJTi1QUklWQVRFLUtFWS0tLS0t"}]}),
    f"{C.STORAGE}/b": (200, {"items": [{"name": "acme-public-assets", "location": "EU",
                                        "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}}}]}),
    f"{C.STORAGE}/b/acme-public-assets/iam": (200, {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}),
    f"{C.COMPUTE}/projects/{PROJECT}/global/firewalls": (200, {"items": [
        {"name": "allow-ssh", "network": f"projects/{PROJECT}/global/networks/default", "direction": "INGRESS",
         "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}]}),
    f"{C.COMPUTE}/projects/{PROJECT}": (200, {"commonInstanceMetadata": {"items": [
        {"key": "enable-oslogin", "value": "FALSE"},
        {"key": "startup-script", "value": "export DB_PASSWORD=hunter2"}]},
        "defaultServiceAccount": "123456789-compute@developer.gserviceaccount.com"}),
    f"{C.COMPUTE}/projects/{PROJECT}/aggregated/instances": (200, {"items": {"zones/europe-west1-b": {"instances": [
        {"name": "web-1", "id": "1", "zone": "zones/europe-west1-b", "status": "RUNNING",
         "networkInterfaces": [{"accessConfigs": [{"natIP": "34.1.2.3"}]}],
         "serviceAccounts": [{"email": "123456789-compute@developer.gserviceaccount.com",
                              "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}],
         "metadata": {"items": [{"key": "serial-port-enable", "value": "true"},
                                {"key": "ssh-keys", "value": "alice:ssh-rsa AAAAprivatematerial"}]}}]},
        "zones/us-central1-a": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}}}),
    f"{C.SCC}/projects/{PROJECT}/sources/-/findings": (403, {"error": {"code": 403, "status": "PERMISSION_DENIED"}}),
}


def test_gcp_collector_against_fake_apis_is_read_only_and_minimal():
    session = FakeSession(ROUTES)
    snap = gcp_collector.collect_snapshot(GcpClient(session), PROJECT)

    assert all(m == "GET" or url.endswith(":getIamPolicy") for m, url in session.calls), "collection is read-only"
    text = json.dumps(snap)
    assert "hunter2" not in text and "AAAAprivatematerial" not in text and "privateKeyData" not in text
    assert "LS0tLS1CRUdJTi" not in text
    assert snap["service_accounts"][0]["keys"][0]["id_suffix"] == "6789"  # only the last 4 characters of the key id
    assert snap["compute_project"]["metadata"] == {"enable-oslogin": "false"}  # only allow-listed metadata keys
    assert snap["instances"][0]["external_ip"] is True and snap["instances"][0]["metadata"] == {"serial-port-enable": "true"}
    # Security Command Center not activated / no permission: recorded as a gap, not as "no findings"
    assert snap["scc_findings"] is None and any(e["service"] == "scc" and e["error"].startswith("403") for e in snap["errors"])

    ev = gcp_rules.evaluate(validate("gcp", snap))
    ids = _ids(ev)
    assert {"CG-GCP-IAM-001", "CG-GCP-IAM-002", "CG-GCP-GCS-001", "CG-GCP-NET-001", "CG-GCP-GCE-002"} <= ids
    assert ev.coverage["security_command_center"] == "not_assessed"
    assert not any(i.startswith("CG-GCP-SCC-") for i in ids)
    assert all(f.resource_type.startswith("GCP::") for f in ev.findings if f.resource_type)


def test_gcp_collector_records_gaps_when_apis_are_denied():
    routes = {**ROUTES, f"{C.CRM}/projects/{PROJECT}:getIamPolicy": (403, {"error": {"status": "PERMISSION_DENIED"}}),
              f"{C.STORAGE}/b": (403, {"error": {"status": "PERMISSION_DENIED"}})}
    snap = gcp_collector.collect_snapshot(GcpClient(FakeSession(routes)), PROJECT, include_scc=False)
    assert snap["iam"] is None and snap["buckets"] is None
    ev = gcp_rules.evaluate(validate("gcp", snap))
    not_assessed = {k for k, v in ev.coverage.items() if v == "not_assessed"}
    assert not_assessed and not any(f.rule_id.startswith(("CG-GCP-IAM-001", "CG-GCP-GCS-")) for f in ev.findings)


def test_gcp_client_only_allows_read_only_posts():
    client = GcpClient(FakeSession({}))
    with pytest.raises(ValueError):
        client.post_read(f"{C.CRM}/projects/{PROJECT}:setIamPolicy", {})
    client.post_read(f"{C.CRM}/projects/{PROJECT}:getIamPolicy", {})


def test_service_account_verification_token_is_required():
    url = f"https://iam.googleapis.com/v1/projects/-/serviceAccounts/{SA}"
    ok = GcpClient(FakeSession({url: (200, {"email": SA, "description": "CloudGuard read-only. cg-token123"})}))
    assert check_service_account(ok, SA, "cg-token123")["email"] == SA
    with pytest.raises(GcpAccessError) as exc:
        check_service_account(ok, SA, "cg-other")
    assert exc.value.code == "VerificationTokenMissing"
    denied = GcpClient(FakeSession({url: (403, {"error": {"status": "PERMISSION_DENIED"}})}))
    with pytest.raises(GcpAccessError) as exc:
        check_service_account(denied, SA, "cg-token123")
    assert exc.value.code == "ImpersonationFailed"


def test_gcp_onboarding_bundle_is_least_privilege():
    bundle = gcp_onboarding.onboarding_bundle(PROJECT, "cg-token123", "platform@cg-platform.iam.gserviceaccount.com", "prod", hosted=True)
    perms = bundle["permissions"]
    assert perms and all(p.rsplit(".", 1)[-1] in {"get", "list", "getIamPolicy"} for p in perms), perms
    assert not any(p.startswith("storage.objects.") for p in perms), "object contents are never read"
    assert "cg-token123" in json.dumps(bundle["gcloud"]) and "cg-token123" in bundle["terraform"]
    collector = gcp_onboarding.onboarding_bundle(PROJECT, "cg-token123", None, "prod", hosted=False)
    assert "collect gcp" in collector["collector_command"] and "--project" in collector["collector_command"]


def test_gcp_rules_on_demo_fixture_stages():
    stage0 = gcp_rules.evaluate(validate("gcp", fixtures.gcp_snapshot(0)))
    stage2 = gcp_rules.evaluate(validate("gcp", fixtures.gcp_snapshot(2)))
    ids0 = _ids(stage0)
    for prefix in ("CG-GCP-IAM-", "CG-GCP-ORG-", "CG-GCP-GCS-", "CG-GCP-NET-", "CG-GCP-LOG-", "CG-GCP-GCE-", "CG-GCP-SQL-",
                   "CG-GCP-GKE-", "CG-GCP-SCC-"):
        assert any(i.startswith(prefix) for i in ids0), prefix
    assert len(stage2.findings) < len(stage0.findings)
    keys = {e["key"] for e in stage0.evidence}
    assert {"gcp.iam_inventory", "gcp.encryption_configuration", "gcp.firewall_review", "gcp.audit_logging_configuration",
            "gcp.monitoring_configuration", "gcp.backup_configuration"} <= keys
    assert all(f.remediation for f in stage0.findings)


# ---------------------------------------------------------------- Kubernetes security (EKS and GKE)

def test_k8s_security_rules_on_fixture():
    ev = k8s_security.evaluate(validate("kubernetes", fixtures.k8s_snapshot(0)))
    ids = _ids(ev)
    assert {"CG-K8S-SEC-001", "CG-K8S-SEC-003", "CG-K8S-SEC-007", "CG-K8S-SEC-009", "CG-K8S-SEC-011"} <= ids
    assert not any(f.resource and "kube-system" in f.resource for f in ev.findings if f.rule_id != "CG-K8S-SEC-009")
    assert {e["key"] for e in ev.evidence} == {"k8s.security_configuration"}
    assert k8s_security.evaluate(validate("kubernetes", fixtures.k8s_snapshot(1))).findings == []


def test_k8s_security_from_kubectl_for_gke():
    from app.cli.collectors import k8s_from_kubectl

    pod = {"metadata": {"namespace": "payments", "name": "api-1"},
           "spec": {"hostNetwork": True, "containers": [{"name": "api", "image": "acme/api:1",
                                                         "env": [{"name": "TOKEN", "value": "s3cr3t"}],
                                                         "securityContext": {"privileged": True}}]},
           "status": {"phase": "Running"}}
    ns = {"metadata": {"name": "payments", "labels": {}}}
    crb = {"metadata": {"name": "contractor-admin"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
           "subjects": [{"kind": "User", "name": "contractor@example.com"}]}
    snap = k8s_from_kubectl({"pods": {"items": [pod]}, "nodes": {"items": []}, "namespaces": {"items": [ns]},
                             "networkpolicies": {"items": []}, "clusterroles": {"items": []}, "roles": {"items": []},
                             "clusterrolebindings": {"items": [crb]}, "rolebindings": {"items": []}},
                            {"serverVersion": {"gitVersion": "v1.30.4-gke.100"}}, cluster_name="gke-prod")
    assert "s3cr3t" not in json.dumps(snap) and snap["cluster"]["platform"] == "gke"
    ids = _ids(k8s_security.evaluate(validate("kubernetes", snap)))
    assert {"CG-K8S-SEC-001", "CG-K8S-SEC-002", "CG-K8S-SEC-007", "CG-K8S-SEC-008", "CG-K8S-SEC-009"} <= ids

    # RBAC not readable (forbidden): RBAC checks are reported as not assessed, not as passing
    snap2 = k8s_from_kubectl({"pods": {"items": [pod]}, "nodes": {"items": []}}, cluster_name="gke-prod")
    ev2 = k8s_security.evaluate(validate("kubernetes", snap2))
    assert "CG-K8S-SEC-009" not in _ids(ev2) and "not_assessed" in ev2.coverage.values()


# ---------------------------------------------------------------- Terraform (GCP resources)

GCP_TF = '''
resource "google_storage_bucket" "logs" {
  name     = "acme-logs"
  location = "EU"
}

resource "google_storage_bucket_iam_member" "public" {
  bucket = google_storage_bucket.logs.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_project_iam_member" "owner" {
  project = "acme-prod-1"
  role    = "roles/owner"
  member  = "user:alice@example.com"
}

resource "google_compute_firewall" "ssh" {
  name    = "allow-ssh"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22", "8080-8090"]
  }
  source_ranges = ["0.0.0.0/0"]
}

resource "google_sql_database_instance" "db" {
  name             = "orders"
  database_version = "POSTGRES_16"
  deletion_protection = false
  settings {
    tier = "db-custom-2-7680"
    ip_configuration {
      ipv4_enabled = true
      authorized_networks {
        name  = "anywhere"
        value = "0.0.0.0/0"
      }
    }
  }
}

resource "google_container_cluster" "gke" {
  name               = "prod"
  enable_legacy_abac = true
}

resource "google_compute_instance" "vm" {
  name = "web-1"
  metadata = {
    serial-port-enable = "true"
  }
  network_interface {
    network = "default"
    access_config {}
  }
  service_account {
    scopes = ["cloud-platform"]
  }
}

resource "google_service_account_key" "k" {
  service_account_id = "app"
}

resource "google_kms_crypto_key" "key" {
  name     = "data"
  key_ring = "ring"
}
'''

GCP_TF_GOOD = '''
resource "google_storage_bucket" "logs" {
  name                        = "acme-logs"
  location                    = "EU"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  versioning {
    enabled = true
  }
}

resource "google_compute_firewall" "iap" {
  name = "allow-iap-ssh"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  source_ranges = ["35.235.240.0/20"]
}

resource "google_kms_crypto_key" "key" {
  name            = "data"
  rotation_period = "7776000s"
}
'''


def _tf(tmp_path, text):
    path = tmp_path / "main.tf"
    path.write_text(text, encoding="utf-8")
    return scan_terraform([ScanFile("main.tf", path, ArtifactKind.TERRAFORM)])


def test_terraform_gcp_rules(tmp_path):
    ids = {f.rule_id for f in _tf(tmp_path, GCP_TF)}
    expected = {f"CG-TF-GCP-{n:03d}" for n in (1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22)}
    assert expected <= ids, expected - ids
    assert not {i for i in ids if i.startswith("CG-TF-0")}, "AWS rules do not fire on GCP resources"
    assert {f.rule_id for f in _tf(tmp_path, GCP_TF_GOOD)} == set()


# ---------------------------------------------------------------- API: accounts, assessments, ingest, SOC 2

def _demo_org(client, email="owner@example.com", org="Acme"):
    headers = register(client, email=email, org=org)
    set_org(email=email, plan=Plan.ADVANCED, is_demo=True)
    return headers


def test_gcp_account_validation(client):
    headers = register(client)
    set_org(plan=Plan.ADVANCED)
    base = {"provider": "GCP", "name": "data-prod", "integration_mode": "ASSUME_ROLE"}
    assert client.post("/api/v1/accounts", headers=headers, json={**base, "external_account_id": "Bad_Project"}).status_code == 422
    assert client.post("/api/v1/accounts", headers=headers, json={**base, "external_account_id": PROJECT,
                                                                   "service_account": "not-an-email"}).status_code == 422
    assert client.post("/api/v1/accounts", headers=headers, json={**base, "external_account_id": PROJECT,
                                                                   "role_arn": "arn:aws:iam::111122223333:role/x"}).status_code == 422
    r = client.post("/api/v1/accounts", headers=headers, json={**base, "external_account_id": PROJECT, "service_account": SA,
                                                                "modules": ["cspm", "finops"]})
    assert r.status_code == 201, r.text
    acc = r.json()
    assert acc["modules"] == ["cspm"], "GCP FinOps is not implemented and is not offered"
    assert acc["service_account"] == SA and acc["status"] == "PENDING"
    ob = client.get(f"/api/v1/accounts/{acc['id']}/onboarding", headers=headers).json()
    assert ob["provider"] == "GCP" and ob["verification_token"].startswith("cg-") and ob["service_account"] == SA
    assert client.post("/api/v1/accounts", headers=headers, json={"provider": "AWS", "name": "aws", "integration_mode": "COLLECTOR",
                                                                   "service_account": SA}).status_code == 422


def test_gcp_demo_assessment_and_soc2_mapping(client):
    headers = _demo_org(client)
    r = client.post("/api/v1/accounts", headers=headers, json={"provider": "GCP", "name": "acme-data-prod (demo)",
                                                                "integration_mode": "DEMO", "environment": "production"})
    assert r.status_code == 201, r.text
    acc = r.json()
    scans = client.post(f"/api/v1/accounts/{acc['id']}/assessments", headers=headers).json()
    assert [s["module"] for s in scans] == ["cspm"] and scans[0]["status"] == "COMPLETED"
    assert scans[0]["source"] == "DEMO" and scans[0]["total_findings"] > 20
    findings = client.get("/api/v1/findings", headers=headers, params={"module": "cspm"}).json()
    assert findings and all(f["rule_id"].startswith("CG-GCP-") for f in findings)

    soc2 = client.get("/api/v1/compliance/soc2", headers=headers).json()
    assert "not a SOC 2 report" in soc2["summary"]["disclaimer"]
    assert {c["id"]: c["status"] for c in soc2["controls"]}["CC6.1"] == "NON_COMPLIANT"
    cc61 = client.get("/api/v1/compliance/soc2/controls/CC6.1", headers=headers).json()
    assert any(f["rule_id"].startswith("CG-GCP-") for f in cc61["findings"])
    inventory = next(e for e in cc61["evidence"] if e["key"] == "cloud.iam_inventory")
    assert inventory["state"] == "FRESH", "GCP evidence satisfies the provider-neutral requirement"
    ev = client.get("/api/v1/evidence", headers=headers, params={"key": "cloud.iam_inventory"}).json()
    assert ev and ev[0]["evidence_key"] == "gcp.iam_inventory"


def test_gcp_snapshot_ingest_and_isolation(client):
    headers = register(client)
    set_org(plan=Plan.ADVANCED)
    key = client.post("/api/v1/api-keys", headers=headers, json={"name": "collector"}).json()["key"]
    api = {"Authorization": f"Bearer {key}"}
    assert client.post("/api/v1/accounts", headers=headers, json={"provider": "GCP", "name": "data-prod", "integration_mode": "COLLECTOR",
                                                                   "external_account_id": fixtures.DEMO_GCP_PROJECT}).status_code == 201
    client.post("/api/v1/accounts", headers=headers, json={"provider": "GCP", "name": "other", "integration_mode": "COLLECTOR",
                                                            "external_account_id": "acme-other-1"})
    client.post("/api/v1/accounts", headers=headers, json={"name": "aws-prod", "integration_mode": "COLLECTOR"})

    body = {"schema_version": 1, "kind": "gcp", "account": "data-prod", "snapshot": fixtures.gcp_snapshot(0)}
    r = client.post("/api/v1/ingest/snapshots", headers=api, json=body)
    assert r.status_code == 201, r.text
    assert [a["module"] for a in r.json()["assessments"]] == ["cspm"]
    assert client.post("/api/v1/ingest/snapshots", headers=api, json={**body, "account": "other"}).status_code == 409  # project mismatch
    assert client.post("/api/v1/ingest/snapshots", headers=api, json={**body, "account": "aws-prod"}).status_code == 409  # wrong provider

    scans = client.get("/api/v1/scans", headers=headers).json()
    assert any(s.get("source") == "COLLECTOR" for s in scans)

    other = register(client, email="b@example.com", org="Org B")
    accounts = client.get("/api/v1/accounts", headers=headers).json()
    gcp_acc = next(a for a in accounts if a["name"] == "data-prod")
    assert client.get(f"/api/v1/accounts/{gcp_acc['id']}", headers=other).status_code == 404
    assert client.get(f"/api/v1/accounts/{gcp_acc['id']}/onboarding", headers=other).status_code == 404
    assert client.get("/api/v1/findings", headers=other).json() == []


def test_k8s_ingest_runs_reliability_and_security(client):
    headers = register(client)
    set_org(plan=Plan.ADVANCED)
    key = client.post("/api/v1/api-keys", headers=headers, json={"name": "collector"}).json()["key"]
    client.post("/api/v1/accounts", headers=headers, json={"provider": "KUBERNETES", "name": "prod-gke", "integration_mode": "COLLECTOR"})
    r = client.post("/api/v1/ingest/snapshots", headers={"Authorization": f"Bearer {key}"},
                    json={"schema_version": 1, "kind": "kubernetes", "account": "prod-gke", "snapshot": fixtures.k8s_snapshot(0)})
    assert r.status_code == 201, r.text
    modules = {a["module"]: a for a in r.json()["assessments"]}
    assert set(modules) == {"cloudops", "cspm"} and modules["cspm"]["findings"] > 5


def test_every_gcp_and_k8s_security_rule_maps_to_a_soc2_control():
    import re
    from fnmatch import fnmatchcase
    from pathlib import Path

    from app.compliance.soc2 import CONTROLS, EVIDENCE

    root = Path(__file__).resolve().parents[1] / "app"
    text = (root / "cloud/gcp/cspm_rules.py").read_text(encoding="utf-8") + (root / "cloud/kubernetes/security.py").read_text(encoding="utf-8")
    ids = set(re.findall(r"CG-(?:GCP|K8S-SEC)-[A-Z]*-?\d+", text))
    patterns = [p.lower() for c in CONTROLS for p in c.rule_patterns]
    assert ids and not [i for i in ids if not any(fnmatchcase(i.lower(), p) for p in patterns)]
    # provider-neutral cloud evidence: each requirement accepts both AWS and GCP evidence (MFA: AWS or manual upload)
    for key, req in EVIDENCE.items():
        if key.startswith("cloud.") and key != "cloud.mfa_configuration":
            assert any(s.startswith("aws.") for s in req.sources) and any(s.startswith("gcp.") for s in req.sources), key
