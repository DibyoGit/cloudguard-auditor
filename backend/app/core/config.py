from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_JWT_SECRET = "dev-only-insecure-secret-change-me-0000000000"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "CloudGuard Auditor"
    environment: Literal["development", "test", "production"] = "development"

    database_url: str = "postgresql+psycopg://cloudguard:cloudguard@localhost:5432/cloudguard"
    redis_url: str = "redis://localhost:6379/0"

    # rq: enqueue to Redis, processed by the RQ worker (docker / Linux / macOS)
    # inline: run in a background thread inside the API process (local dev without Redis, e.g. Windows)
    # eager: run synchronously during the request (tests only)
    queue_mode: Literal["rq", "inline", "eager"] = "rq"
    scan_queue_name: str = "scans"
    # cloud assessments, reports, retention: run by a worker with internet egress (AWS STS/APIs, SMTP)
    jobs_queue_name: str = "jobs"

    jwt_secret: str = DEV_JWT_SECRET
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    session_cookie_name: str = "cg_session"
    cookie_secure: bool = False

    storage_dir: Path = Path("./data/storage")
    max_upload_bytes: int = 5 * 1024 * 1024
    max_files_per_scan: int = 20

    # .zip uploads are unpacked by us (never by a scanner) under these limits.
    max_archive_members: int = 200
    max_archive_uncompressed_bytes: int = 20 * 1024 * 1024

    # "builtin" is the CloudGuard rule engine (always available). External scanners
    # that are not installed on the worker are recorded as SKIPPED, not FAILED.
    enabled_scanners: list[str] = ["builtin", "checkov", "trivy", "semgrep"]
    scanner_timeout_seconds: int = 600
    scanner_memory_limit_mb: int = 2048
    enforce_plan_limits: bool = True
    login_rate_limit_per_minute: int = 10
    # Extra Semgrep registry configs (e.g. ["p/default"]); requires network access from the worker.
    semgrep_extra_configs: list[str] = []
    trivy_cache_dir: Path | None = None

    cors_origins: list[str] = ["http://localhost:3000"]
    public_app_url: str = "http://localhost:3000"  # used in e-mails (password reset, invitations)

    # --- secrets at rest -----------------------------------------------------------
    # Fernet key (urlsafe base64, 32 bytes) for MFA secrets and other sensitive columns.
    # Generate: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    data_encryption_key: str | None = None

    # --- authentication hardening --------------------------------------------------
    max_failed_logins: int = 8
    lockout_minutes: int = 15
    mfa_token_expire_minutes: int = 5
    password_reset_expire_minutes: int = 30
    invitation_expire_days: int = 7
    # Platform administrators must use MFA (enforced when true; always true in production).
    require_admin_mfa: bool = False

    # --- PostgreSQL row-level security -------------------------------------------------
    # When true (PostgreSQL only) every transaction sets app.current_org so RLS policies apply.
    rls_enabled: bool = True

    # --- rate limiting -----------------------------------------------------------------
    # memory: per-process; redis: shared across API instances (uses REDIS_URL)
    rate_limit_backend: Literal["memory", "redis"] = "memory"
    api_rate_limit_per_minute: int = 600

    # --- AWS integration ---------------------------------------------------------------
    # The platform's own AWS identity (instance role / env credentials) only needs
    # sts:AssumeRole on customer roles. Customer credentials are never stored.
    aws_platform_account_id: str | None = None  # shown in the customer onboarding template
    aws_default_regions: list[str] = ["us-east-1"]
    aws_assume_role_duration_seconds: int = 900
    aws_collector_max_items: int = 2000  # per resource type and region
    # GCP: lifetime of impersonated read-only tokens (hosted mode)
    gcp_impersonation_lifetime_seconds: int = 900
    # platform service account (workload identity) that customers grant Token Creator on their read-only service account
    gcp_platform_service_account: str = ""

    # --- scheduler, notifications, retention --------------------------------------
    # inline: run the scheduler loop as a thread inside the API (single-instance / dev)
    # external: run `python -m app.workers.scheduler` as its own process
    # off: no scheduled work (tests)
    scheduler_mode: Literal["inline", "external", "off"] = "external"
    scheduler_interval_seconds: int = 60
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_starttls: bool = True
    mail_from: str = "CloudGuard <no-reply@localhost>"
    default_retention_days: int = 365
    max_evidence_bytes: int = 10 * 1024 * 1024
    max_snapshot_bytes: int = 15 * 1024 * 1024

    @model_validator(mode="after")
    def _check_production(self) -> "Settings":
        if self.environment == "production":
            if self.jwt_secret == DEV_JWT_SECRET or len(self.jwt_secret) < 32:
                raise ValueError("JWT_SECRET must be set to a random value of at least 32 characters in production")
            if not self.cookie_secure:
                raise ValueError("COOKIE_SECURE must be true in production")
            if not self.data_encryption_key:
                raise ValueError("DATA_ENCRYPTION_KEY must be set in production")
            self.require_admin_mfa = True
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
