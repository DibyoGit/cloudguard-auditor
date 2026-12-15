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

    @model_validator(mode="after")
    def _check_production(self) -> "Settings":
        if self.environment == "production":
            if self.jwt_secret == DEV_JWT_SECRET or len(self.jwt_secret) < 32:
                raise ValueError("JWT_SECRET must be set to a random value of at least 32 characters in production")
            if not self.cookie_secure:
                raise ValueError("COOKIE_SECURE must be true in production")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
