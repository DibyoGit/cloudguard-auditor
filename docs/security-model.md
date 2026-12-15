# Security model

CloudGuard handles customers' infrastructure code, which often contains secrets. These controls are implemented now;
the "before public launch" list is not optional.

| Risk | Control (implemented) | Where |
|---|---|---|
| Malicious uploads | Extension allow-list, 5 MB/file, 20 files/scan, UTF-8 text only (no NUL bytes) | `services/uploads.py` |
| Zip bombs / zip-slip | Member count + total size limits, compression ratio check, no symlinks, no absolute or `..` paths, nested archives ignored | `services/uploads.py` |
| Path traversal | Storage keys generated server-side (`org/scan/uuid`); display names sanitised; resolved paths checked against the root | `services/storage.py`, worker |
| Cross-tenant access | Every query filtered by `organization_id` from the caller's membership; composite FK ties scans to their project's org; tests assert 404 across tenants | `repositories/`, `api/deps.py`, `tests/test_api.py` |
| Session theft / CSRF | HttpOnly + SameSite=Lax cookie, `Secure` enforced in production, custom CSRF header for cookie-authenticated writes | `api/deps.py`, `api/v1/auth.py` |
| Credential stuffing | bcrypt hashes, constant-time dummy check for unknown emails, per-IP and per-email rate limits, password policy | `core/security.py`, `api/v1/auth.py` |
| Weak production config | Startup fails in production with the dev JWT secret or insecure cookies; `/docs` disabled | `core/config.py`, `main.py` |
| Scanner compromise | Scanners run in a separate worker container: non-root, read-only root FS, `cap_drop: ALL`, `no-new-privileges`, memory/CPU/PID limits, internal-only network (no internet), read-only view of uploads, no Docker socket | `docker-compose.yml`, `backend/Dockerfile` |
| Scanner resource exhaustion | Per-scanner timeout, address-space limit (`RLIMIT_AS`), no core dumps, own session | `scanners/process.py` |
| Secret leakage to scanners | Scanner processes get a minimal environment (no DB URL, JWT secret or cloud credentials) | `scanners/process.py` |
| Secret leakage in results | Secret values masked in titles, evidence and descriptions before storage; Semgrep secret matches never stored | `scanners/normalizer.py` |
| Stack-trace disclosure | Generic 500 handler; worker stores a generic error message for customers | `main.py`, worker |
| Unauthorized report access | Ownership checked before PDF generation/download; reports stored under the org's key prefix | `api/v1/scans.py` |
| CI API keys | `cg_` + 256-bit random token, only SHA-256 hash stored, shown once, revocable, scoped to ingestion only (cannot read data), 30 uploads/min per key | `core/security.py`, `api/deps.py`, `api/v1/settings.py` |
| Untrusted CLI uploads | Pydantic schema with length limits, max 5,000 findings, secrets re-masked, non-http(s) URLs dropped, fingerprints and score recomputed server-side, quota enforced | `api/v1/ingest.py` |
| Malicious logo images | PNG/JPEG only, 500 KB, decompression-bomb pixel limit, re-encoded to a fresh PNG (metadata and trailing data dropped) | `api/v1/settings.py` |
| Vulnerable dependencies | Version ranges pinned in requirements; scan with `pip-audit` / `npm audit` in CI | `requirements*.txt` |

We never execute customer content: no `docker build`, no `terraform plan`, no running of pipeline scripts.

## Before exposing scanning to untrusted public users

- Run each scan in an **ephemeral container or microVM** (e.g. gVisor/Firecracker) created per job, instead of a long-lived worker.
- Move storage to encrypted object storage with per-tenant prefixes and lifecycle-based **retention/deletion**.
- Add **audit events** (login, scan, report download, triage) and admin alerting.
- Replace the in-process login limiter with a Redis-backed limiter; add account lockout and email verification.
- Add MFA / SSO (e.g. Supabase Auth or another IdP) and role management UI.
- Add PostgreSQL row-level security as a second tenant-isolation layer.
- Malware scanning of uploads, WAF/CDN in front of the app, TLS everywhere, secrets in a secret manager.
- Dependency and container image scanning of CloudGuard itself in CI, signed images, SBOM.
