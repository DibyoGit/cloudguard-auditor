from app.scanners.normalizer import redact
from app.services.scoring import ScoreInput, compute_score
from tests.conftest import SAMPLES, register

INSECURE = SAMPLES / "insecure"


def _files():
    return [
        ("files", ("Dockerfile", (INSECURE / "Dockerfile").read_bytes())),
        ("files", ("deployment.yaml", (INSECURE / "k8s" / "deployment.yaml").read_bytes())),
        ("files", ("main.tf", (INSECURE / "terraform" / "main.tf").read_bytes())),
        ("files", (".gitlab-ci.yml", (INSECURE / ".gitlab-ci.yml").read_bytes())),
    ]


def _project_id(client, auth):
    return client.get("/api/v1/projects", headers=auth).json()[0]["id"]


def _scan(client, auth, files=None):
    r = client.post("/api/v1/scans", headers=auth, data={"project_id": _project_id(client, auth)}, files=files or _files())
    assert r.status_code == 202, r.text
    return r.json()


def test_health(client):
    assert client.get("/health").json()["status"] == "healthy"


def test_auth_flow(client):
    headers = register(client)
    me = client.get("/api/v1/auth/me", headers=headers).json()
    assert me["role"] == "OWNER" and me["organization"]["plan"] == "FREE"
    assert client.post("/api/v1/auth/login", json={"email": "owner@example.com", "password": "wrong-Passw0rd"}).status_code == 401
    r = client.post("/api/v1/auth/login", json={"email": "OWNER@example.com", "password": "Str0ngPassw0rd"})
    assert r.status_code == 200 and "cg_session" in r.cookies
    assert client.get("/api/v1/auth/me").status_code == 200  # cookie session
    assert client.post("/api/v1/projects", json={"name": "x"}).status_code == 403  # missing CSRF header
    assert client.post("/api/v1/projects", json={"name": "x"}, headers={"X-CloudGuard-CSRF": "1"}).status_code == 201


def test_requires_auth(client):
    assert client.get("/api/v1/projects").status_code == 401
    assert client.get("/api/v1/projects", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_full_scan(client, auth):
    scan = _scan(client, auth)
    assert scan["status"] == "COMPLETED"
    assert {a["kind"] for a in scan["artifacts"]} == {"DOCKERFILE", "KUBERNETES", "TERRAFORM", "GITLAB_CI"}
    assert scan["security_score"] is not None and scan["security_score"] < 30
    assert scan["severity_counts"]["CRITICAL"] > 0
    assert set(scan["category_counts"]) == {"DOCKERFILE", "KUBERNETES", "TERRAFORM", "GITLAB_CI"}

    findings = client.get(f"/api/v1/scans/{scan['id']}/findings", headers=auth).json()
    assert findings[0]["severity"] == "CRITICAL"
    assert all("SuperSecret123" not in (f["evidence"] or "") + f["title"] for f in findings)
    tf_secrets = [f for f in findings if f["rule_id"] == "CG-TF-006"]
    assert len(tf_secrets) == 3  # access_key, secret_key and the database password are all reported
    crit = client.get(f"/api/v1/scans/{scan['id']}/findings?severity=CRITICAL&category=TERRAFORM", headers=auth).json()
    assert crit and all(f["severity"] == "CRITICAL" and f["category"] == "TERRAFORM" for f in crit)

    corrected = client.get(f"/api/v1/scans/{scan['id']}/corrected", headers=auth).json()
    by_kind = {c["kind"]: c for c in corrected}
    assert "USER app" in by_kind["DOCKERFILE"]["corrected"]
    assert "readOnlyRootFilesystem: true" in by_kind["KUBERNETES"]["corrected"]

    pdf = client.get(f"/api/v1/scans/{scan['id']}/report", headers=auth)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    assert pdf.headers["content-type"] == "application/pdf"


def test_triage_changes_score(client, auth):
    scan = _scan(client, auth, [("files", ("Dockerfile", (INSECURE / "Dockerfile").read_bytes()))])
    findings = client.get(f"/api/v1/scans/{scan['id']}/findings?severity=CRITICAL", headers=auth).json()
    for f in findings:
        r = client.patch(f"/api/v1/findings/{f['id']}", headers=auth, json={"status": "ACCEPTED_RISK"})
        assert r.status_code == 200
    after = client.get(f"/api/v1/scans/{scan['id']}", headers=auth).json()
    assert after["security_score"] > scan["security_score"]
    assert client.patch(f"/api/v1/findings/{findings[0]['id']}", headers=auth, json={"status": "BOGUS"}).status_code == 422


def test_comparison(client, auth):
    first = _scan(client, auth, [("files", ("Dockerfile", (INSECURE / "Dockerfile").read_bytes()))])
    second = _scan(client, auth, [("files", ("Dockerfile", (SAMPLES / "secure" / "Dockerfile").read_bytes()))])
    cmp = client.get(f"/api/v1/scans/{second['id']}/comparison", headers=auth).json()
    assert cmp["previous_scan_id"] == first["id"]
    assert cmp["score_delta"] > 0 and len(cmp["resolved"]) > 0 and cmp["new"] == []
    dash = client.get("/api/v1/dashboard", headers=auth).json()
    assert dash["scan_count"] == 2 and dash["average_score"] == 100 and len(dash["trend"]) == 2


def test_tenant_isolation(client, auth):
    scan = _scan(client, auth)
    other = register(client, email="intruder@example.com", org="Evil Corp")
    assert client.get(f"/api/v1/scans/{scan['id']}", headers=other).status_code == 404
    assert client.get(f"/api/v1/scans/{scan['id']}/report", headers=other).status_code == 404
    assert client.get(f"/api/v1/scans/{scan['id']}/findings", headers=other).status_code == 404
    finding = client.get(f"/api/v1/scans/{scan['id']}/findings", headers=auth).json()[0]
    assert client.patch(f"/api/v1/findings/{finding['id']}", headers=other, json={"status": "RESOLVED"}).status_code == 404
    project_id = _project_id(client, auth)
    r = client.post("/api/v1/scans", headers=other, data={"project_id": project_id},
                    files=[("files", ("Dockerfile", b"FROM alpine:3.20\n"))])
    assert r.status_code == 404
    assert client.get("/api/v1/scans", headers=other).json() == []


def test_free_plan_quota(client, auth):
    files = [("files", ("Dockerfile", b"FROM alpine:3.20\nUSER app\n"))]
    for _ in range(5):
        _scan(client, auth, files)
    pid = _project_id(client, auth)
    r = client.post("/api/v1/scans", headers=auth, data={"project_id": pid}, files=files)
    assert r.status_code == 402


def test_upload_validation_errors(client, auth):
    pid = _project_id(client, auth)
    r = client.post("/api/v1/scans", headers=auth, data={"project_id": pid}, files=[("files", ("run.sh", b"echo"))])
    assert r.status_code == 400 and "unsupported" in r.json()["detail"]


def test_scoring_and_redaction():
    assert compute_score([]) == 100
    assert compute_score([ScoreInput("CRITICAL") for _ in range(10)]) == 40  # capped at 60
    assert compute_score([ScoreInput("HIGH", file_path="a", line_number=1) for _ in range(3)]) == 94  # deduplicated
    assert compute_score([ScoreInput("CRITICAL", status="FALSE_POSITIVE")]) == 100
    assert "hunter2xyz" not in redact("password: hunter2xyz")
    assert "AKIA" not in redact("key AKIAIOSFODNN7EXAMPLE")
