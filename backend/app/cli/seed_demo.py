"""Create a DEMO organization with realistic history across all five modules.

    python -m app.cli.seed_demo [--email demo@example.com] [--password ...] [--admin-email admin@example.com]

Everything created here is fictional and flagged: the organization has is_demo=True, the
cloud accounts and cluster use integration_mode=DEMO and all their assessments have
source=DEMO, so the UI and reports label them as demo data.
Idempotent: re-running adds any missing demo parts. Runs synchronously (no Redis needed).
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
from app.db import system_session  # noqa: E402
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


def _backdate_assessment(db, scans: list[Scan], days_ago: int) -> None:
    from sqlalchemy import update

    from app.models import Evidence, Remediation

    when = datetime.now(UTC) - timedelta(days=days_ago)
    for s in scans:
        s.created_at, s.started_at, s.completed_at = when, when, when + timedelta(seconds=40)
        db.execute(update(Evidence).where(Evidence.scan_id == s.id).values(collected_at=when))
        db.execute(update(Remediation).where(Remediation.latest_scan_id == s.id, Remediation.first_seen_at >= when).values(first_seen_at=when))
        db.execute(update(Remediation).where(Remediation.organization_id == s.organization_id,
                                             Remediation.resolved_at >= datetime.now(UTC) - timedelta(minutes=5)).values(resolved_at=when))
    db.commit()


def seed_gcp_demo(db, org: Organization, user: User) -> None:
    """GCP project (Cloud security only) assessed twice from the demo fixture. Idempotent; labelled demo."""
    from sqlalchemy import select

    from app.demo import fixtures
    from app.models import CustomerAccount
    from app.services.assessment_service import create_scans, process_snapshot

    name = f"{fixtures.DEMO_GCP_PROJECT} (demo)"
    if db.scalar(select(CustomerAccount).where(CustomerAccount.organization_id == org.id, CustomerAccount.name == name)):
        return
    gcp = CustomerAccount(organization_id=org.id, provider="GCP", integration_mode="DEMO", name=name, environment="production",
                          external_account_id=fixtures.DEMO_GCP_PROJECT, external_id="cg-demo-gcp", regions=[], modules=["cspm"],
                          status="CONNECTED", created_by_id=user.id)
    db.add(gcp)
    db.commit()
    for stage, days in ((0, 21), (1, 2)):
        scans = create_scans(db, org, gcp, "gcp", "DEMO", user.id)
        process_snapshot(db, gcp, "gcp", fixtures.gcp_snapshot(stage), scans)
        _backdate_assessment(db, scans, days)
        print(f"  {name:26} GCP  " + "  ".join(f"{s.module}={s.security_score} ({s.total_findings})" for s in scans))


def seed_platform_demo(db, org: Organization, user: User) -> None:
    """Cloud (AWS, GCP), FinOps, CloudOps (EKS + Terraform drift), Kubernetes security and SOC 2 demo data. Idempotent."""
    from datetime import date

    from sqlalchemy import select

    from app.demo import fixtures
    from app.models import Budget, ControlState, CustomerAccount, Remediation, Schedule
    from app.services import reports
    from app.services.assessment_service import create_scans, process_snapshot

    seed_gcp_demo(db, org, user)
    if db.scalar(select(CustomerAccount).where(CustomerAccount.organization_id == org.id, CustomerAccount.name == "acme-production (demo)")):
        return
    org.is_demo = True
    aws = CustomerAccount(organization_id=org.id, provider="AWS", integration_mode="DEMO", name="acme-production (demo)", environment="production",
                          external_account_id=fixtures.DEMO_ACCOUNT_ID, external_id="cg-demo", regions=["eu-west-1"], modules=["cspm", "finops"],
                          status="CONNECTED", created_by_id=user.id)
    eks = CustomerAccount(organization_id=org.id, provider="KUBERNETES", integration_mode="DEMO", name="acme-prod-eks (demo)",
                          environment="production", external_account_id="acme-prod-eks", regions=[], modules=["cloudops", "cspm"], status="CONNECTED",
                          created_by_id=user.id)
    db.add_all([aws, eks])
    db.add(Budget(organization_id=org.id, account_id=None, name="Monthly AWS budget", monthly_limit=5000, alert_threshold_pct=80))
    db.commit()

    for stage, days in ((0, 28), (1, 14), (2, 1)):
        scans = create_scans(db, org, aws, "aws", "DEMO", user.id)
        process_snapshot(db, aws, "aws", fixtures.aws_snapshot(stage), scans)
        _backdate_assessment(db, scans, days)
        print(f"  {'acme-production (demo)':26} AWS  " + "  ".join(f"{s.module}={s.security_score} ({s.total_findings})" for s in scans))
    for stage, days in ((0, 20), (1, 2)):
        scans = create_scans(db, org, eks, "kubernetes", "DEMO", user.id)
        process_snapshot(db, eks, "kubernetes", fixtures.k8s_snapshot(stage), scans)
        _backdate_assessment(db, scans, days)
        print(f"  {'acme-prod-eks (demo)':26} K8S  " + "  ".join(f"{s.module}={s.security_score} ({s.total_findings})" for s in scans))
    scans = create_scans(db, org, aws, "terraform", "DEMO", user.id)
    process_snapshot(db, aws, "terraform", fixtures.terraform_drift(0), scans)
    _backdate_assessment(db, scans, 3)

    # ownership and due dates on the highest-risk actions, as a consultant would set them
    owners = ["Priya (platform lead)", "Omar (DevOps)", "Lena (backend)"]
    open_items = list(db.scalars(select(Remediation).where(Remediation.organization_id == org.id, Remediation.status == "OPEN")
                                 .order_by(Remediation.risk_score.desc().nulls_last()).limit(9)))
    for i, item in enumerate(open_items):
        item.owner_name = owners[i % 3]
        item.due_date = date.today() + timedelta(days=(-3 if i == 0 else 7 * (i // 3 + 1)))
        item.status = "IN_PROGRESS" if i % 4 == 1 else "OPEN"
    for cid, owner in (("CC6.1", "Priya (platform lead)"), ("CC6.3", "Priya (platform lead)"), ("CC7.2", "Omar (DevOps)"),
                       ("CC8.1", "Lena (backend)"), ("A1.2", "Omar (DevOps)")):
        db.add(ControlState(organization_id=org.id, framework="SOC2", control_id=cid, owner_name=owner))
    from app.services.pipeline import record_evidence

    manual = record_evidence(db, org.id, "manual.incident_response_plan", "Incident response plan (demo summary)",
                    {"note": "DEMO: summary of a fictional incident response plan", "approved_by": "CTO (fictional)", "version": "1.2"},
                    collected_at=datetime.now(UTC) - timedelta(days=40))
    manual.source = "MANUAL"
    db.add(Schedule(organization_id=org.id, kind="ASSESSMENT", account_id=aws.id, frequency="WEEKLY", recipients=[],
                    next_run_at=reports.next_run("WEEKLY"), enabled=False, last_status="disabled in demo"))
    db.add(Schedule(organization_id=org.id, kind="EXECUTIVE_REPORT", account_id=None, frequency="MONTHLY", recipients=[],
                    next_run_at=reports.next_run("MONTHLY"), enabled=False, last_status="disabled in demo"))
    db.commit()
    start = date.today() - timedelta(days=30)
    reports.generate(db, org, start, date.today(), user.id)
    db.commit()
    print("  executive report generated (demo)")


def seed(email: str, password: str) -> None:
    with system_session() as db:
        existing = repo.get_user_by_email(db, email)
        if existing:
            membership = repo.get_membership(db, existing.id)
            if membership:
                if SAMPLES.is_dir():
                    seed_uae_demo(db, membership.organization, existing)
                seed_platform_demo(db, membership.organization, existing)
            print(f"Demo user {email} already exists - added any missing demo projects.")
            return
        user = User(email=email, full_name="Demo User", password_hash=hash_password(password))
        org = Organization(name="Falcon DevOps Consulting (demo)", plan=Plan.ADVANCED, is_demo=True, status="ACTIVE")
        db.add_all([user, org])
        db.flush()
        db.add(Membership(organization_id=org.id, user_id=user.id, role=MembershipRole.OWNER))
        payments = Project(organization_id=org.id, name="payments-api", client_name="Acme Fintech (fictional)", description="Customer-facing payments service on EKS")
        platform = Project(organization_id=org.id, name="platform-infra", client_name="Acme Fintech (fictional)", description="Shared AWS infrastructure (Terraform) and CI templates")
        db.add_all([payments, platform])
        db.commit()

        # The DevSecOps demo scans need the repository's samples/ folder, which container images do not
        # include; there only the cloud, FinOps, CloudOps and SOC 2 demo data is seeded.
        history = [] if not SAMPLES.is_dir() else [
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
        if SAMPLES.is_dir():
            seed_uae_demo(db, org, user)
        seed_platform_demo(db, org, user)
    print(f"\nDemo ready. Sign in as {email}")


def seed_admin(email: str, password: str) -> None:
    """Platform administrator for the local demo (no MFA required outside production)."""
    with system_session() as db:
        if repo.get_user_by_email(db, email):
            return
        db.add(User(email=email, full_name="Platform Admin (demo)", password_hash=hash_password(password), is_platform_admin=True))
        db.commit()
        print(f"Platform admin {email} created.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--email", default="demo@example.com")
    parser.add_argument("--password", default="DemoPassw0rd!")
    parser.add_argument("--admin-email", default="admin@example.com")
    parser.add_argument("--admin-password", default="AdminPassw0rd!")
    args = parser.parse_args()
    seed(args.email, args.password)
    seed_admin(args.admin_email, args.admin_password)
