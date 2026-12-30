# Security model and hardening checklist

CloudGuard holds security-sensitive metadata about its customers (misconfigurations, IAM structure, cost, evidence).
This page lists the controls that are **implemented and tested**, and the checklist that must be completed
**before the platform is exposed publicly**.

## Implemented controls

### Identity, sessions and access

| Control | Implementation | Tests |
|---|---|---|
| Password hashing | bcrypt; password policy (≥10 chars, letters + digits); constant-time dummy check for unknown e-mails | `test_api.py` |
| Brute force | per-IP and per-e-mail limits (memory or Redis backend), account lockout after 8 failures for 15 min, generic error messages | `test_auth_security.py::test_account_lockout` |
| MFA | TOTP (RFC 6238, own implementation verified against the RFC vectors), replay protection (last used step), 10 single-use hashed recovery codes, seed encrypted at rest (Fernet) | `test_auth_security.py` |
| MFA enforcement | Org setting *require MFA*; platform admins must use MFA in production (`REQUIRE_ADMIN_MFA` forced) | `test_org_mfa_requirement_and_suspension` |
| Sessions | HttpOnly, SameSite=Lax, `Secure` in production; JWT with `ver` claim: password change/reset, MFA change and *sign out everywhere* revoke all sessions | `test_password_reset_and_session_revocation` |
| CSRF | Cookie-authenticated writes must carry `X-CloudGuard-CSRF` (not settable cross-site without CORS) | `test_api.py` |
| Password reset / invitations | 256-bit random URL tokens, only SHA-256 stored, single use, 30 min / 7 days expiry; request endpoint answers identically for unknown e-mails | `test_auth_security.py` |
| RBAC | OWNER / ADMIN / MEMBER / VIEWER enforced in dependencies (`require_writer`, `require_admin`) | `test_invitation_flow` |
| Platform admin | Separate flag; admin API answers **404** to everyone else; actions audited | `test_platform_admin_surface_hidden` |
| Suspended tenants | All tenant and ingest endpoints answer 403 | `test_org_mfa_requirement_and_suspension` |

### Tenant isolation

| Control | Implementation | Tests |
|---|---|---|
| API layer | organization derived from membership; `X-Organization-Id` only selects among the user's memberships; every query filtered by `organization_id`; foreign objects → 404 | `test_platform_api.py::test_tenant_isolation`, `test_api.py` |
| Database layer | PostgreSQL RLS on all tenant tables, `FORCE ROW LEVEL SECURITY`, fail-closed without tenant context; app role `cloudguard_app` without BYPASSRLS; audit log append-only for the app role | `test_postgres_rls.py` (CI, PostgreSQL 16) |
| Storage | server-generated keys under `<org_id>/…`; ownership checked before every download | API tests |

### Customer cloud access

| Control | Implementation |
|---|---|
| No permanent credentials | AWS: `sts:AssumeRole` per job, 15-minute sessions. GCP: service account impersonation, 15-minute tokens with the `cloud-platform.read-only` scope; no service account keys are created, requested or accepted. Credentials are held only in worker memory |
| Confused deputy | AWS: per-account External ID (`cg-` + 128 bit), generated server-side, required by the trust policy. GCP: the same per-account token must appear in the customer service account's description, checked before every hosted GCP assessment |
| Least privilege | AWS: SecurityAudit + 10 read-only extras + explicit **deny** of data-reading actions (S3 objects, secrets, parameters, KMS decrypt, DynamoDB items, Lambda code). GCP: custom role with 18 `get`/`list`/`getIamPolicy` permissions, no data-plane permissions; the GCP client refuses any POST other than `:getIamPolicy` |
| Minimal collection | only configuration metadata needed by rules: last 4 characters of key ids, allow-listed VM metadata flags (never startup scripts or SSH keys), no Kubernetes Secrets/ConfigMaps/env/args |
| No changes to customer resources | No write API is called anywhere in the code; FinOps and remediation are recommendations requiring customer approval |
| Partial permissions | denied calls are recorded as coverage gaps (*Not assessed*), never as passing checks |
| Collector option | customers can run collectors (`collect aws`, `collect gcp`, `collect k8s`, `collect terraform`) themselves and send snapshots; nothing calls their APIs from outside |
| Account / project isolation | each snapshot is bound to one registered account: an AWS snapshot for another account id, a GCP snapshot for another project id, or a snapshot of the wrong provider is rejected (409) |

### Untrusted input

| Input | Control |
|---|---|
| Uploaded IaC files | extension allow-list, size/count limits, UTF-8 only, safe zip extraction (bomb, slip, symlinks); never executed |
| Scanner execution | separate worker container: non-root, read-only FS, `cap_drop: ALL`, no-new-privileges, CPU/memory/PID limits, **no internet**, minimal env, per-scanner timeout and RLIMIT_AS |
| CLI findings and snapshots | schema-validated, size-limited (`MAX_SNAPSHOT_BYTES`, 411 without Content-Length), depth/list/string bounded, secrets redacted, fingerprints and scores recomputed server-side, only read by pure rule functions |
| Evidence uploads | 10 MB, extension allow-list **and** magic-byte check, UTF-8 check for text, sanitised file names, served as attachment with server-chosen content type; never opened by the server |
| Logos | PNG/JPEG only, pixel limits, re-encoded |

### Operations

| Control | Implementation |
|---|---|
| Audit trail | `audit_events`: logins (incl. failures), MFA, password, members, accounts, assessments, triage, evidence, reports, admin actions; sensitive keys dropped from details; actor ids, not e-mails, in logs |
| No secrets in logs | structured JSON logs with request ids; botocore at WARNING; tokens/secret values never logged; outbox bodies of sensitive mails hidden in production |
| Rate limiting | global API limit per IP/user (`API_RATE_LIMIT_PER_MINUTE`), login/ingest-specific limits; Redis backend for multi-instance |
| Retention / deletion | per-tenant retention (package default, overridable), daily purge by the scheduler, account and tenant purge |
| Security headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, HSTS when cookies are secure, `/docs` disabled in production |
| Production guardrails | start-up fails with default JWT secret, insecure cookies or missing `DATA_ENCRYPTION_KEY` in production |
| Supply chain | CI: ruff, pytest, pip-audit, npm audit, Trivy config scan of the repository, migrations checked on PostgreSQL |
| Containers | non-root images, read-only root FS, capabilities dropped; databases bound to 127.0.0.1 in compose |

## Checklist before public exposure

Do **not** expose the application to the internet until every item is done:

- [ ] TLS everywhere (load balancer / ingress with HSTS); `COOKIE_SECURE=true`, `ENVIRONMENT=production`.
- [ ] Secrets from a secret manager (JWT secret, `DATA_ENCRYPTION_KEY`, DB passwords, SMTP); rotate the demo/dev values.
- [ ] Run the API as `cloudguard_app`, migrations as the owner (compose does this); verify with `SELECT rolbypassrls FROM pg_roles`.
- [ ] `RATE_LIMIT_BACKEND=redis` with more than one API instance; Redis with AUTH/TLS.
- [ ] Platform AWS identity for the jobs-worker via IRSA/instance profile, restricted to `sts:AssumeRole` on `role/CloudGuardReadOnly`.
- [ ] Platform Google identity for the jobs-worker via GKE Workload Identity / workload identity federation (no key file); set `GCP_PLATFORM_SERVICE_ACCOUNT`. Give that identity no roles of its own in any project.
- [ ] Encrypted object storage (S3 + SSE-KMS) instead of the local volume (supported: `STORAGE_BACKEND=s3`, `S3_SERVER_SIDE_ENCRYPTION`); backups of PostgreSQL with tested restore.
- [ ] Run scanner jobs in **ephemeral sandboxes** (gVisor/Firecracker or one container per job) rather than a long-lived worker.
- [ ] Malware scanning of evidence uploads (ClamAV or a cloud service) before download is allowed.
- [ ] WAF / bot protection in front of `/auth/*` and `/ingest/*`.
- [ ] E-mail verification for self-registration (currently registration grants access immediately) or invitation-only sign-up (supported: `REGISTRATION_MODE=invite`; on by default in `render.yaml`).
- [ ] SSO (SAML/OIDC) for enterprise tenants if sold.
- [ ] Centralised log shipping and alerting on: repeated lockouts, admin actions, RLS errors, failed assume-role spikes.
- [ ] Independent penetration test; threat model review of the collector and ingest paths.
- [ ] Image signing and SBOM for released containers; pin base images by digest.
- [ ] Legal: DPA, privacy notice, sub-processor list; data residency of the hosting region.
