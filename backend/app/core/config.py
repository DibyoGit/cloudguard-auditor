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
    # Optional least-privilege login (no BYPASSRLS) for the API and workers. When both are set,
    # DATABASE_URL is treated as the owner connection (migrations, `app.cli.db_setup`) and the
    # application connects to the same host and database as this user instead.
    app_db_user: str = ""
    app_db_password: str = ""
    database_owner_url: str = ""  # derived: the connection used for migrations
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

    # local: files under STORAGE_DIR (one host or a shared volume)
    # s3: an S3-compatible bucket (AWS S3, Cloudflare R2, MinIO), for platforms whose services cannot share a disk
    storage_backend: Literal["local", "s3"] = "local"
    storage_dir: Path = Path("./data/storage")
    s3_bucket: str = ""
    s3_endpoint_url: str | None = None  # e.g. https://<account>.r2.cloudflarestorage.com; empty for AWS S3
    s3_region: str = "auto"
    s3_prefix: str = ""
    # Dedicated keys so they never mix with the platform's AWS identity used for customer AssumeRole.
    s3_access_key_id: str | None = None
    s3_secret_access_key: str | None = None
    s3_server_side_encryption: str | None = None  # AWS S3: "AES256" or "aws:kms"; R2 encrypts at rest by default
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
    # open: anyone can create an organization at /register. invite: organizations are created by a
    # platform admin (Admin -> Tenants) and people join through invitations only.
    registration_mode: Literal["open", "invite"] = "open"
    # Header carrying the real client IP set by a trusted edge proxy (e.g. cf-connecting-ip behind
    # Cloudflare). Empty: the TCP peer address is used.
    client_ip_header: str = ""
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
    def _derive_database_urls(self) -> "Settings":
        # Managed Postgres providers hand out postgres:// / postgresql:// URLs; use the psycopg 3 driver.
        for prefix in ("postgres://", "postgresql://"):
            if self.database_url.startswith(prefix):
                self.database_url = "postgresql+psycopg://" + self.database_url[len(prefix):]
        if not self.database_owner_url:
            self.database_owner_url = self.database_url
            if self.app_db_user and self.app_db_password and self.database_url.startswith("postgresql"):
                from sqlalchemy.engine import make_url

                url = make_url(self.database_url).set(username=self.app_db_user, password=self.app_db_password)
                self.database_url = url.render_as_string(hide_password=False)
        return self

    @model_validator(mode="after")
    def _check_production(self) -> "Settings":
        if self.storage_backend == "s3" and not self.s3_bucket:
            raise ValueError("S3_BUCKET must be set when STORAGE_BACKEND=s3")
        if self.environment == "production":
            if self.jwt_secret == DEV_JWT_SECRET or len(self.jwt_secret) < 32:
                raise ValueError("JWT_SECRET must be set to a random value of at least 32 characters in production")
            if not self.cookie_secure:
                raise ValueError("COOKIE_SECURE must be true in production")
            if not self.data_encryption_key or len(self.data_encryption_key) < 32:
                raise ValueError("DATA_ENCRYPTION_KEY must be set in production (a Fernet key or 32+ random characters)")
            self.require_admin_mfa = True
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
