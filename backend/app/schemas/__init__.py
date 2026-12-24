from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.enums import ArtifactKind, ScannerRunStatus, Severity


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- auth --------------------------------------------------------------------
class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    full_name: str | None = Field(default=None, max_length=200)
    organization_name: str = Field(min_length=2, max_length=200)

    @field_validator("password")
    @classmethod
    def _strength(cls, v: str) -> str:
        if v.lower() == v or v.upper() == v or not any(c.isdigit() for c in v):
            raise ValueError("password needs upper- and lower-case letters and a digit")
        return v


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class OrganizationOut(ORM):
    id: uuid.UUID
    name: str
    plan: str
    status: str = "ACTIVE"
    require_mfa: bool = False
    is_demo: bool = False


class PlanUsage(BaseModel):
    plan: str
    plan_name: str
    scans_used: int
    scans_limit: int | None
    pdf_reports: bool
    white_label: bool = False


class MeResponse(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str | None
    role: str
    organization: OrganizationOut
    usage: PlanUsage
    is_platform_admin: bool = False
    mfa_enabled: bool = False
    mfa_required: bool = False
    modules: list[str] = []
    package: dict = {}
    memberships: list[dict] = []


# --- projects ------------------------------------------------------------------
class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    client_name: str | None = Field(default=None, max_length=200)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    client_name: str | None = Field(default=None, max_length=200)


class ProjectOut(ORM):
    id: uuid.UUID
    name: str
    description: str | None
    client_name: str | None = None
    created_at: datetime
    scan_count: int = 0
    latest_score: int | None = None
    latest_scan_at: datetime | None = None


# --- scans ---------------------------------------------------------------------
class SeverityCounts(BaseModel):
    CRITICAL: int = 0
    HIGH: int = 0
    MEDIUM: int = 0
    LOW: int = 0
    INFO: int = 0


class ArtifactOut(ORM):
    id: uuid.UUID
    original_name: str
    kind: str
    sha256: str
    file_size: int


class ScannerRunOut(ORM):
    id: uuid.UUID
    scanner_name: str
    scanner_version: str | None
    status: str
    findings_count: int
    started_at: datetime | None
    completed_at: datetime | None
    error_message: str | None


class ScanOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID | None
    account_id: uuid.UUID | None = None
    module: str = "devsecops"
    coverage: dict | None = None
    project_name: str | None = None
    scan_type: str
    status: str
    security_score: int | None
    grade: str
    total_findings: int
    severity_counts: SeverityCounts
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    error_message: str | None
    source: str = "UPLOAD"
    profile: str = "full"
    repository: str | None = None
    branch: str | None = None
    commit_sha: str | None = None
    ci_url: str | None = None


class ScanDetail(ScanOut):
    artifacts: list[ArtifactOut]
    scanner_runs: list[ScannerRunOut]
    category_counts: dict[str, int] = {}
    has_report: bool = False


class FindingOut(ORM):
    id: uuid.UUID
    scan_id: uuid.UUID | None = None
    module: str = "devsecops"
    account_id: uuid.UUID | None = None
    resource_type: str | None = None
    region: str | None = None
    risk_score: int | None = None
    estimated_monthly_savings: float | None = None
    rule_id: str
    scanner: str
    category: str
    severity: str
    title: str
    description: str | None
    resource: str | None
    file_path: str | None
    line_number: int | None
    remediation: str | None
    evidence: str | None
    fix_snippet: str | None
    compliance: str | None
    reference_url: str | None
    status: str
    fingerprint: str


class FindingStatusUpdate(BaseModel):
    status: str

    @field_validator("status")
    @classmethod
    def _valid(cls, v: str) -> str:
        from app.models.enums import FindingStatus

        if v not in FindingStatus.__members__:
            raise ValueError(f"status must be one of {', '.join(FindingStatus.__members__)}")
        return v


class ComparisonOut(BaseModel):
    previous_scan_id: uuid.UUID | None
    previous_score: int | None
    current_score: int | None
    score_delta: int | None
    new: list[FindingOut]
    resolved: list[FindingOut]
    unchanged_count: int


class CorrectedFile(BaseModel):
    artifact_id: uuid.UUID
    original_name: str
    kind: str
    corrected: str | None
    note: str


# --- dashboard -------------------------------------------------------------------
class TrendPoint(BaseModel):
    scan_id: uuid.UUID
    created_at: datetime
    score: int | None
    project_name: str | None


class DashboardOut(BaseModel):
    project_count: int
    scan_count: int
    average_score: int | None
    open_findings: SeverityCounts
    recent_scans: list[ScanOut]
    trend: list[TrendPoint]
    top_rules: list[dict]
    usage: PlanUsage


# --- API keys ----------------------------------------------------------------------
class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class ApiKeyOut(ORM):
    id: uuid.UUID
    name: str
    prefix: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class ApiKeyCreated(ApiKeyOut):
    key: str  # shown once, never stored


# --- branding ----------------------------------------------------------------------
class BrandingOut(BaseModel):
    brand_name: str | None
    brand_color: str | None
    has_logo: bool
    available: bool  # whether the plan includes white-label reports


class BrandingUpdate(BaseModel):
    brand_name: str | None = Field(default=None, max_length=200)
    brand_color: str | None = Field(default=None, pattern=r"^#[0-9A-Fa-f]{6}$")


# --- CLI / CI ingestion ------------------------------------------------------------
class IngestSource(BaseModel):
    repository: str | None = Field(default=None, max_length=300)
    branch: str | None = Field(default=None, max_length=200)
    commit: str | None = Field(default=None, max_length=64)
    ci_url: str | None = Field(default=None, max_length=1000)


class IngestScannerRun(BaseModel):
    scanner_name: str = Field(max_length=50)
    scanner_version: str | None = Field(default=None, max_length=50)
    status: ScannerRunStatus
    error_message: str | None = Field(default=None, max_length=1000)


class IngestArtifact(BaseModel):
    path: str = Field(max_length=255)
    kind: ArtifactKind = ArtifactKind.UNKNOWN
    sha256: str = Field(default="", max_length=64)
    size: int = Field(default=0, ge=0)


class IngestFinding(BaseModel):
    rule_id: str = Field(min_length=1, max_length=150)
    scanner: str = Field(min_length=1, max_length=50)
    category: ArtifactKind = ArtifactKind.UNKNOWN
    severity: Severity
    title: str = Field(min_length=1, max_length=2000)
    description: str | None = Field(default=None, max_length=10000)
    resource: str | None = Field(default=None, max_length=1000)
    file_path: str | None = Field(default=None, max_length=1000)
    line_number: int | None = Field(default=None, ge=0)
    remediation: str | None = Field(default=None, max_length=10000)
    evidence: str | None = Field(default=None, max_length=5000)
    fix_snippet: str | None = Field(default=None, max_length=10000)
    compliance: list[str] = Field(default_factory=list, max_length=20)
    reference_url: str | None = Field(default=None, max_length=1000)


class IngestRequest(BaseModel):
    schema_version: int = Field(ge=1, le=1)
    profile: str = Field(default="full", pattern=r"^(full|cloud|app|cicd)$")
    tool: str | None = Field(default=None, max_length=100)
    project: str = Field(min_length=1, max_length=200)
    source: IngestSource = Field(default_factory=IngestSource)
    scanner_runs: list[IngestScannerRun] = Field(default_factory=list, max_length=20)
    artifacts: list[IngestArtifact] = Field(default_factory=list, max_length=5000)
    findings: list[IngestFinding] = Field(default_factory=list, max_length=5000)


class IngestResponse(BaseModel):
    scan_id: uuid.UUID
    project_id: uuid.UUID
    security_score: int | None
    grade: str
    total_findings: int
    dashboard_path: str
