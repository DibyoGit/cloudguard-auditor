"""Create a demo organization with realistic scan history.

    python -m app.cli.seed_demo [--email demo@example.com] [--password ...]

Idempotent: if the demo user already exists nothing is changed.
Scans are executed synchronously, so this works without Redis or a worker.
"""

from __future__ import annotations

import argparse
import os
import shutil
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ["QUEUE_MODE"] = "eager"  # run scans in-process while seeding

from app import repositories as repo  # noqa: E402
from app.cli.main import build_document, collect_files  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import Membership, Organization, Project, Scan, User  # noqa: E402
from app.models.enums import MembershipRole, Plan, ScanType  # noqa: E402
from app.scanners.base import ScanContext  # noqa: E402
from app.scanners.engine import run_scanners  # noqa: E402
from app.scanners.registry import enabled_scanners  # noqa: E402
from app.schemas import IngestRequest  # noqa: E402
from app.services.ingest_service import record_cli_scan  # noqa: E402
from app.services.scan_service import create_scan  # noqa: E402
from app.services.uploads import validate_uploads  # noqa: E402

SAMPLES = Path(__file__).resolve().parents[3] / "samples"


def _files(*paths: str) -> list[tuple[str, bytes]]:
    return [(Path(p).name, (SAMPLES / p).read_bytes()) for p in paths]


UAE_PROJECT = "dunes-properties-platform"
UAE_SAMPLES = SAMPLES / "uae-marketplace"
# (days ago, commit, parts taken from remediated/ - the rest comes from baseline/)
UAE_HISTORY = [
    (28, "4f1c2a9e7b3d", []),
    (14, "9a7e3c1b5d2f", ["terraform", "k8s", ".github"]),
    (1, "c2d8e6f0a4b1", ["terraform", "k8s", ".github", "services"]),
]


def _backdate(scan: Scan, days_ago: int) -> None:
    when = datetime.now(UTC) - timedelta(days=days_ago)
    scan.created_at, scan.started_at, scan.completed_at = when, when, when + timedelta(seconds=20)


def seed_uae_demo(db, org: Organization, user: User) -> None:
    """Fictional UAE property marketplace, assessed with the CLI three times. Idempotent per project."""
    if repo.get_project_by_name(db, org.id, UAE_PROJECT):
        return
    db.add(
        Project(
            organization_id=org.id,
            name=UAE_PROJECT,
            client_name="Dunes Properties (fictional)",
            description="Fictional UAE property marketplace: AWS me-central-1, EKS, Go and Node.js APIs, GitHub Actions",
        )
    )
    if not org.brand_name:
        org.brand_name, org.brand_color = "Falcon DevOps Consulting", "#0A7C66"
    db.commit()

    for days_ago, commit, remediated_parts in UAE_HISTORY:
        with tempfile.TemporaryDirectory(prefix="cloudguard-demo-") as tmp:
            root = Path(tmp) / "platform"
            shutil.copytree(UAE_SAMPLES / "baseline", root)
            for part in remediated_parts:
                shutil.rmtree(root / part)
                shutil.copytree(UAE_SAMPLES / "remediated" / part, root / part)
            files = collect_files(root)
            results = run_scanners(ScanContext(workdir=root, files=files, timeout_seconds=120), enabled_scanners(["builtin"]))
            source = {"repository": "dunes-properties/platform", "branch": "main", "commit": commit * 3 + commit[:4], "ci_url": None}
            doc = build_document(files, [], results, source, include_evidence=True)
        scan = record_cli_scan(db, org, IngestRequest(**doc, project=UAE_PROJECT, profile="full"), created_by_id=user.id)
        _backdate(scan, days_ago)
        db.commit()
        print(f"  {UAE_PROJECT:26} CLI  score={scan.security_score} findings={scan.total_findings}")


def seed(email: str, password: str) -> None:
    with SessionLocal() as db:
        existing = repo.get_user_by_email(db, email)
        if existing:
            membership = repo.get_membership(db, existing.id)
            if membership:
                seed_uae_demo(db, membership.organization, existing)
            print(f"Demo user {email} already exists - added any missing demo projects.")
            return
        user = User(email=email, full_name="Demo User", password_hash=hash_password(password))
        org = Organization(name="Falcon DevOps Consulting (demo)", plan=Plan.CONSULTANCY)
        db.add_all([user, org])
        db.flush()
        db.add(Membership(organization_id=org.id, user_id=user.id, role=MembershipRole.OWNER))
        payments = Project(organization_id=org.id, name="payments-api", client_name="Acme Fintech (fictional)", description="Customer-facing payments service on EKS")
        platform = Project(organization_id=org.id, name="platform-infra", client_name="Acme Fintech (fictional)", description="Shared AWS infrastructure (Terraform) and CI templates")
        db.add_all([payments, platform])
        db.commit()

        history = [
            # (project, days ago, files) - payments-api improves over three scans
            (payments, 21, _files("insecure/Dockerfile", "insecure/k8s/deployment.yaml", "insecure/.gitlab-ci.yml")),
            (payments, 10, _files("improved/Dockerfile", "improved/deployment.yaml", "insecure/.gitlab-ci.yml")),
            (payments, 2, _files("secure/Dockerfile", "secure/deployment.yaml")),
            (platform, 5, _files("insecure/terraform/main.tf", "insecure/.gitlab-ci.yml")),
        ]
        for project, days_ago, raw in history:
            scan = create_scan(
                db, org=org, user=user, project=project, scan_type=ScanType.AUTO, files=validate_uploads(raw)
            )
            # backdate so the dashboard shows a trend over time
            s = db.get(Scan, scan.id)
            _backdate(s, days_ago)
            db.commit()
            print(f"  {project.name:15} {s.status:10} score={s.security_score} findings={s.total_findings}")
        seed_uae_demo(db, org, user)
    print(f"\nDemo ready. Sign in as {email}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--email", default="demo@example.com")
    parser.add_argument("--password", default="DemoPassw0rd!")
    args = parser.parse_args()
    seed(args.email, args.password)
