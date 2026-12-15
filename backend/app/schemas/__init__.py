from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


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


class PlanUsage(BaseModel):
    plan: str
    plan_name: str
    scans_used: int
    scans_limit: int | None
    pdf_reports: bool


class MeResponse(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str | None
    role: str
    organization: OrganizationOut
    usage: PlanUsage


# --- projects ------------------------------------------------------------------
class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)


class ProjectOut(ORM):
    id: uuid.UUID
    name: str
    description: str | None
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
    project_id: uuid.UUID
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


class ScanDetail(ScanOut):
    artifacts: list[ArtifactOut]
    scanner_runs: list[ScannerRunOut]
    category_counts: dict[str, int] = {}
    has_report: bool = False


class FindingOut(ORM):
    id: uuid.UUID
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
