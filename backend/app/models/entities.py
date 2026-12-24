import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    false,
    func,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base
from app.models.enums import FindingStatus, MembershipRole, ScannerRunStatus, ScanSource, ScanStatus


def _pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def _created_at() -> Mapped[datetime]:
    return mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC), server_default=func.now()
    )


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = _pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    plan: Mapped[str] = mapped_column(String(30), nullable=False, default="FREE", server_default="FREE")
    # White-label branding for PDF reports (Professional and Consultancy plans).
    brand_name: Mapped[str | None] = mapped_column(String(200))
    brand_color: Mapped[str | None] = mapped_column(String(7))
    brand_logo_key: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="ACTIVE", server_default="ACTIVE")
    contact_email: Mapped[str | None] = mapped_column(String(320))
    require_mfa: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    retention_days: Mapped[int | None] = mapped_column(Integer)  # overrides the package default
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    created_at: Mapped[datetime] = _created_at()


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = _pk()
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    full_name: Mapped[str | None] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(nullable=False, default=True, server_default=true())
    is_platform_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    mfa_secret_enc: Mapped[str | None] = mapped_column(Text)  # Fernet-encrypted TOTP secret
    mfa_pending_secret_enc: Mapped[str | None] = mapped_column(Text)  # during enrolment
    mfa_recovery_hashes: Mapped[list | None] = mapped_column(JSON)
    mfa_last_step: Mapped[int | None] = mapped_column(BigInteger)  # blocks TOTP replay
    # Incremented on password change, MFA change and "sign out everywhere": old tokens stop working.
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    failed_logins: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created_at()

    memberships: Mapped[list["Membership"]] = relationship(back_populates="user")


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="uq_memberships_org_user"),
        Index("idx_memberships_user", "user_id"),
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    role: Mapped[str] = mapped_column(String(30), nullable=False, default=MembershipRole.MEMBER)
    created_at: Mapped[datetime] = _created_at()

    user: Mapped[User] = relationship(back_populates="memberships")
    organization: Mapped[Organization] = relationship()


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_projects_org_name"),
        UniqueConstraint("id", "organization_id", name="uq_projects_id_org"),
        Index("idx_projects_organization", "organization_id"),
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    client_name: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = _created_at()


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        # Composite FK guarantees a scan's organization matches its project's organization.
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            name="fk_scans_project_org",
        ),
        CheckConstraint("security_score IS NULL OR security_score BETWEEN 0 AND 100", name="security_score_range"),
        Index("idx_scans_project_created", "project_id", "created_at"),
        Index("idx_scans_organization", "organization_id"),
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False)
    # DevSecOps scans belong to a project; cloud/K8s/FinOps assessments to a customer account.
    project_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    account_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("customer_accounts.id"), index=True)
    module: Mapped[str] = mapped_column(String(20), nullable=False, default="devsecops", server_default="devsecops")
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    scan_type: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default=ScanStatus.PENDING)
    security_score: Mapped[int | None] = mapped_column(Integer)
    total_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    medium_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    low_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    info_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_message: Mapped[str | None] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(20), nullable=False, default=ScanSource.UPLOAD, server_default="UPLOAD")
    profile: Mapped[str] = mapped_column(String(20), nullable=False, default="full", server_default="full")
    repository: Mapped[str | None] = mapped_column(String(300))
    branch: Mapped[str | None] = mapped_column(String(200))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    ci_url: Mapped[str | None] = mapped_column(Text)
    # Collection coverage: services assessed, services skipped (e.g. AccessDenied), regions.
    coverage: Mapped[dict | None] = mapped_column(JSON)
    created_at: Mapped[datetime] = _created_at()

    project: Mapped[Project | None] = relationship(
        primaryjoin="and_(Scan.project_id == Project.id, Scan.organization_id == Project.organization_id)",
        foreign_keys="[Scan.project_id, Scan.organization_id]",
        viewonly=True,
    )
    artifacts: Mapped[list["Artifact"]] = relationship(back_populates="scan", order_by="Artifact.original_name")
    scanner_runs: Mapped[list["ScannerRun"]] = relationship(back_populates="scan", order_by="ScannerRun.started_at")
    report: Mapped["Report | None"] = relationship(back_populates="scan")


class Artifact(Base):
    __tablename__ = "artifacts"
    __table_args__ = (CheckConstraint("file_size >= 0", name="file_size_nonneg"),)

    id: Mapped[uuid.UUID] = _pk()
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    original_name: Mapped[str] = mapped_column(String(255), nullable=False)
    kind: Mapped[str] = mapped_column(String(30), nullable=False, default="UNKNOWN", server_default="UNKNOWN")
    storage_key: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = _created_at()

    scan: Mapped[Scan] = relationship(back_populates="artifacts")


class ScannerRun(Base):
    __tablename__ = "scanner_runs"

    id: Mapped[uuid.UUID] = _pk()
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    scanner_name: Mapped[str] = mapped_column(String(50), nullable=False)
    scanner_version: Mapped[str | None] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(30), nullable=False, default=ScannerRunStatus.PENDING)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_message: Mapped[str | None] = mapped_column(Text)

    scan: Mapped[Scan] = relationship(back_populates="scanner_runs")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("scan_id", "fingerprint", name="uq_findings_scan_fingerprint"),
        Index("idx_findings_scan_severity", "scan_id", "severity"),
        Index("idx_findings_fingerprint", "fingerprint"),
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("organizations.id"), index=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"), nullable=False)
    module: Mapped[str] = mapped_column(String(20), nullable=False, default="devsecops", server_default="devsecops")
    account_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("customer_accounts.id"))
    resource_type: Mapped[str | None] = mapped_column(String(100))
    region: Mapped[str | None] = mapped_column(String(40))
    risk_score: Mapped[int | None] = mapped_column(Integer)
    estimated_monthly_savings: Mapped[float | None] = mapped_column(Numeric(14, 2))
    scanner_run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scanner_runs.id"))
    rule_id: Mapped[str] = mapped_column(String(150), nullable=False)
    scanner: Mapped[str] = mapped_column(String(50), nullable=False)
    category: Mapped[str] = mapped_column(String(30), nullable=False, default="UNKNOWN", server_default="UNKNOWN")
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    resource: Mapped[str | None] = mapped_column(String(500))
    file_path: Mapped[str | None] = mapped_column(Text)
    line_number: Mapped[int | None] = mapped_column(Integer)
    remediation: Mapped[str | None] = mapped_column(Text)
    evidence: Mapped[str | None] = mapped_column(Text)
    fix_snippet: Mapped[str | None] = mapped_column(Text)
    compliance: Mapped[str | None] = mapped_column(String(300))
    reference_url: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=FindingStatus.OPEN)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = _created_at()


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = _pk()
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"), nullable=False, unique=True)
    storage_key: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = _created_at()

    scan: Mapped[Scan] = relationship(back_populates="report")


class ApiKey(Base):
    """Organization API key for CI/CLI ingestion. Only a SHA-256 hash of the key is stored."""

    __tablename__ = "api_keys"
    __table_args__ = (Index("idx_api_keys_organization", "organization_id"),)

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = _created_at()
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    organization: Mapped[Organization] = relationship()
