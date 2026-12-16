import io
import json
from pathlib import Path

from app.cli.main import main
from app.db import SessionLocal
from app.models import Membership, Organization, Scan, User
from app.models.enums import ArtifactKind, MembershipRole, Plan
from app.scanners.base import ScanFile
from app.scanners.builtin.github_actions import scan_github_actions, triggers
from app.scanners.detect import detect_kind
from app.scanners.profiles import PROFILES, get_profile
from tests.conftest import SAMPLES

UAE = SAMPLES / "uae-marketplace"


def _gha(tmp_path: Path, text: str, name: str = "ci.yml") -> list:
    path = tmp_path / ".github" / "workflows" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return scan_github_actions([ScanFile(f".github/workflows/{name}", path, ArtifactKind.GITHUB_ACTIONS)])


def _ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


# --- detection --------------------------------------------------------------------
def test_detect_github_actions():
    wf = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
    assert detect_kind(".github/workflows/ci.yml", wf) == ArtifactKind.GITHUB_ACTIONS
    assert detect_kind("ci.yml", wf) == ArtifactKind.GITHUB_ACTIONS  # uploaded without its folder
    gitlab = "stages: [build]\nbuild:\n  stage: build\n  script: [make]\n"
    assert detect_kind(".gitlab-ci.yml", gitlab) == ArtifactKind.GITLAB_CI
    assert detect_kind("ci.yml", gitlab) == ArtifactKind.GITLAB_CI


def test_triggers_handles_yaml_on_as_boolean():
    assert triggers({True: ["push", "pull_request"]}) == {"push", "pull_request"}
    assert triggers({"on": {"pull_request_target": {"types": ["opened"]}}}) == {"pull_request_target"}
    assert triggers({"on": "push"}) == {"push"}


# --- GitHub Actions rules -------------------------------------------------------------
def test_poisoned_pipeline_and_injection(tmp_path):
    findings = _gha(
        tmp_path,
        """
on: pull_request_target
permissions: write-all
jobs:
  test:
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
      - uses: actions/github-script@v7
        with:
          script: console.log("${{ github.event.issue.body }}")
""",
    )
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["CG-GHA-002"].severity == "CRITICAL"
    assert by_rule["CG-GHA-002"].line_number == 10
    assert by_rule["CG-GHA-004"].severity == "HIGH"
    assert "CG-GHA-007" in by_rule
    assert sum(f.rule_id == "CG-GHA-003" for f in findings) == 2  # run step and github-script


def test_checkout_of_base_ref_is_not_flagged(tmp_path):
    findings = _gha(
        tmp_path,
        """
on: pull_request_target
permissions:
  contents: read
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
""",
    )
    assert "CG-GHA-002" not in _ids(findings)
    assert "CG-GHA-001" not in _ids(findings)  # pinned to a SHA
    assert "CG-GHA-007" not in _ids(findings)


def test_secrets_and_action_pinning(tmp_path):
    findings = _gha(
        tmp_path,
        """
on: push
env:
  API_TOKEN: abc123-not-a-reference
  FROM_SECRET: ${{ secrets.FROM_SECRET }}
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: third-party/deployer@main
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
      - run: echo ${{ secrets.DEPLOY_KEY }}
      - run: kubectl apply -f k8s/
""",
    )
    ids = _ids(findings)
    assert {"CG-GHA-006", "CG-GHA-001", "CG-GHA-012", "CG-GHA-005", "CG-GHA-009", "CG-GHA-004", "CG-GHA-013"} <= ids
    secret = next(f for f in findings if f.rule_id == "CG-GHA-006")
    assert "abc123" not in (secret.evidence or "") and "FROM_SECRET" not in secret.title
    pins = {f.title: f.severity for f in findings if f.rule_id == "CG-GHA-001"}
    assert pins["Action 'actions/checkout' is pinned to a mutable ref (v4)"] == "LOW"
    assert pins["Action 'third-party/deployer' is pinned to a mutable ref (main)"] == "MEDIUM"


def test_security_scanning_considered_across_workflows(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "build.yml").write_text("on: push\npermissions: {}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n")
    (wf / "security.yml").write_text(
        "on: push\npermissions: {}\njobs:\n  s:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: semgrep ci && gitleaks detect && trivy fs . && trivy image app && checkov -d .\n"
    )
    files = [ScanFile(f".github/workflows/{p.name}", p, ArtifactKind.GITHUB_ACTIONS) for p in sorted(wf.iterdir())]
    assert "CG-GHA-013" not in _ids(scan_github_actions(files))


def test_invalid_workflow_yaml(tmp_path):
    findings = _gha(tmp_path, "on: push\njobs:\n  a:\n    steps:\n      - run: echo \"a: b\n")
    assert _ids(findings) >= {"CG-PARSE-001"}


# --- profiles -------------------------------------------------------------------------
def test_profiles_are_consistent():
    assert get_profile(None).key == "full" and get_profile("unknown").key == "full"
    for p in PROFILES.values():
        assert p.kinds and p.scanners and p.covers and p.not_covered
        assert "builtin" in p.scanners
    assert ArtifactKind.TERRAFORM not in PROFILES["cicd"].kinds
    assert ArtifactKind.GITHUB_ACTIONS not in PROFILES["cloud"].kinds


def test_cli_profile_limits_scope(tmp_path):
    out = tmp_path / "cicd.json"
    assert main(["scan", str(UAE / "baseline"), "--profile", "cicd", "--scanners", "builtin", "--json", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc["profile"] == "cicd"
    kinds = {a["kind"] for a in doc["artifacts"]}
    assert "GITHUB_ACTIONS" in kinds and "TERRAFORM" not in kinds and "KUBERNETES" not in kinds
    assert {"CG-GHA-002", "CG-GHA-003"} <= {f["rule_id"] for f in doc["findings"]}


def test_uae_demo_baseline_and_remediated(tmp_path):
    base, fixed = tmp_path / "base.json", tmp_path / "fixed.json"
    main(["scan", str(UAE / "baseline"), "--scanners", "builtin", "--json", str(base)])
    main(["scan", str(UAE / "remediated"), "--scanners", "builtin", "--json", str(fixed)])
    b, f = json.loads(base.read_text()), json.loads(fixed.read_text())
    assert b["summary"]["grade"] == "F" and b["summary"]["severity_counts"]["CRITICAL"] >= 5
    assert {"TERRAFORM", "KUBERNETES", "DOCKERFILE", "GITHUB_ACTIONS", "DEPENDENCIES"} <= {a["kind"] for a in b["artifacts"]}
    assert f["summary"]["grade"] == "A"
    assert f["summary"]["severity_counts"]["CRITICAL"] == f["summary"]["severity_counts"]["HIGH"] == 0
    assert main(["scan", str(UAE / "remediated"), "--scanners", "builtin", "--fail-on", "medium"]) == 0
    # Demo secrets are masked everywhere.
    assert "Dunes2024!" not in base.read_text()


# --- API ------------------------------------------------------------------------------
def test_upload_with_profile_scans_only_its_kinds(client, auth):
    pid = client.get("/api/v1/projects", headers=auth).json()[0]["id"]
    files = [
        ("files", ("Dockerfile", b"FROM alpine:3.20\n")),
        ("files", ("main.tf", (SAMPLES / "insecure" / "terraform" / "main.tf").read_bytes())),
        ("files", ("deploy.yml", (UAE / "baseline" / ".github" / "workflows" / "deploy.yml").read_bytes())),
    ]
    r = client.post("/api/v1/scans", headers=auth, data={"project_id": pid, "profile": "cicd"}, files=files)
    assert r.status_code == 202, r.text
    scan = client.get(f"/api/v1/scans/{r.json()['id']}", headers=auth).json()
    assert scan["profile"] == "cicd" and scan["status"] == "COMPLETED"
    assert set(scan["category_counts"]) <= {"GITHUB_ACTIONS", "DOCKERFILE"}
    assert "TERRAFORM" not in scan["category_counts"]

    from pypdf import PdfReader

    pdf = client.get(f"/api/v1/scans/{scan['id']}/report", headers=auth)
    text = " ".join(" ".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf.content)).pages[:3]).split())
    assert "CI/CD & Software Supply Chain Assessment" in text
    assert "Not covered by this assessment" in text
    assert "outside the CI/CD & Supply Chain profile" in text

    bad = client.post("/api/v1/scans", headers=auth, data={"project_id": pid, "profile": "nope"}, files=files[:1])
    assert bad.status_code == 422


def test_ingest_keeps_profile(client, auth):
    key = client.post("/api/v1/api-keys", headers=auth, json={"name": "ci"}).json()["key"]
    r = client.post(
        "/api/v1/ingest/scans",
        json={"schema_version": 1, "project": "p", "profile": "cloud"},
        headers={"Authorization": f"Bearer {key}"},
    )
    assert client.get(f"/api/v1/scans/{r.json()['scan_id']}", headers=auth).json()["profile"] == "cloud"


def test_seed_uae_demo():
    from app.cli.seed_demo import UAE_PROJECT, seed_uae_demo

    with SessionLocal() as db:
        user = User(email="seed@example.com", password_hash="x")
        org = Organization(name="Consultancy", plan=Plan.CONSULTANCY)
        db.add_all([user, org])
        db.flush()
        db.add(Membership(organization_id=org.id, user_id=user.id, role=MembershipRole.OWNER))
        db.commit()
        seed_uae_demo(db, org, user)
        seed_uae_demo(db, org, user)  # idempotent
        scans = db.query(Scan).filter(Scan.organization_id == org.id).order_by(Scan.created_at).all()
        assert [s.source for s in scans] == ["CLI"] * 3
        scores = [s.security_score for s in scans]
        assert scores[0] < scores[1] < scores[2] and scores[2] >= 90
        assert org.brand_name == "Falcon DevOps Consulting"
        assert scans[0].project.name == UAE_PROJECT


def test_secret_piped_to_stdin_is_not_printed(tmp_path):
    findings = _gha(
        tmp_path,
        """
on: push
permissions: {}
jobs:
  push:
    runs-on: ubuntu-latest
    steps:
      - run: echo "$GH_TOKEN" | docker login ghcr.io -u me --password-stdin
      - run: echo ${{ secrets.NPM_TOKEN }} | npm login --stdin
""",
    )
    assert "CG-GHA-005" not in _ids(findings)
