"""Create a demo organization with realistic scan history.

    python -m app.cli.seed_demo [--email demo@cloudguard.local] [--password ...]

Idempotent: if the demo user already exists nothing is changed.
Scans are executed synchronously, so this works without Redis or a worker.
"""

from __future__ import annotations

import argparse
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ["QUEUE_MODE"] = "eager"  # run scans in-process while seeding

from app import repositories as repo  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import Membership, Organization, Project, Scan, User  # noqa: E402
from app.models.enums import MembershipRole, Plan, ScanType  # noqa: E402
from app.services.scan_service import create_scan  # noqa: E402
from app.services.uploads import validate_uploads  # noqa: E402

SAMPLES = Path(__file__).resolve().parents[3] / "samples"


def _files(*paths: str) -> list[tuple[str, bytes]]:
    return [(Path(p).name, (SAMPLES / p).read_bytes()) for p in paths]


def seed(email: str, password: str) -> None:
    with SessionLocal() as db:
        if repo.get_user_by_email(db, email):
            print(f"Demo user {email} already exists - nothing to do.")
            return
        user = User(email=email, full_name="Demo User", password_hash=hash_password(password))
        org = Organization(name="Acme Fintech (demo)", plan=Plan.CONSULTANCY)
        db.add_all([user, org])
        db.flush()
        db.add(Membership(organization_id=org.id, user_id=user.id, role=MembershipRole.OWNER))
        payments = Project(organization_id=org.id, name="payments-api", description="Customer-facing payments service on EKS")
        platform = Project(organization_id=org.id, name="platform-infra", description="Shared AWS infrastructure (Terraform) and CI templates")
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
            when = datetime.now(UTC) - timedelta(days=days_ago)
            s.created_at, s.started_at, s.completed_at = when, when, when + timedelta(seconds=20)
            db.commit()
            print(f"  {project.name:15} {s.status:10} score={s.security_score} findings={s.total_findings}")
    print(f"\nDemo ready. Sign in as {email}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--email", default="demo@cloudguard.local")
    parser.add_argument("--password", default="DemoPassw0rd!")
    args = parser.parse_args()
    seed(args.email, args.password)
