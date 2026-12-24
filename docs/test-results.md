# Test results

Run on 2026-12-24, Windows 11, Python 3.13 (venv), Node 22. SQLite for backend tests, `QUEUE_MODE=eager`.

## Backend

```
ruff check app tests            -> All checks passed!
pytest -q                       -> 96 passed, 2 skipped (multi-cloud update; wall time inflated by a parallel frontend build)
```

The 2 skipped tests are `tests/test_postgres_rls.py`, which need `TEST_POSTGRES_URL`; CI provides a PostgreSQL 16
service and runs them, followed by `alembic upgrade head && alembic check && alembic downgrade 0003 && alembic upgrade head`.

| Suite | Tests | Covers |
|---|---|---|
| `test_rules.py`, `test_profiles_gha.py`, `test_uploads.py`, `test_api.py`, `test_cli_ingest.py` | 58 | original DevSecOps scanner, uploads, API, CLI/ingest, tenant isolation (unchanged, still passing) |
| `test_auth_security.py` | 7 | RFC 6238 vectors, MFA login + single-use recovery codes, lockout, password reset + session revocation, org-required MFA, suspension, hidden admin surface, packages, invitations/RBAC |
| `test_cloud_rules.py` | 9 | CSPM rules across demo stages, IAM escalation/trust analysis, not-assessed coverage, FinOps rules and savings, K8s and Terraform drift rules, snapshot validation/redaction, least-privilege onboarding templates, **boto3 collector against moto**, kubectl transform drops secrets |
| `test_platform_api.py` | 8 | entitlements (402/403; 501 for Azure, 422 for an incomplete GCP account), account onboarding validation and limits, full demo assessment lifecycle (findings, resources, remediation, verified resolution, triage memory, overviews), SOC 2 statuses, evidence upload validation, audit export ZIP, executive report PDF, schedules, **cross-tenant isolation** of accounts/evidence/reports/remediations/findings, collector snapshot ingest with API key, account purge + audit |
| `test_gcp.py` | 14 | GCP collector against a fake HTTP transport with Google API JSON (read-only calls only, no metadata values / key material / private keys collected, key-id suffix only, SCC 403 → *not assessed*), denied APIs → coverage gaps, `GcpClient` refuses non-read POSTs, verification-token (confused deputy) check, least-privilege onboarding bundle, GCP rules across demo stages and evidence keys, Kubernetes security rules (fixture + GKE kubectl transform, RBAC forbidden → not assessed), Terraform GCP rules (positive and clean cases), GCP account validation (project id, SA e-mail, `role_arn` rejected, modules = Cloud security only), demo GCP assessment → SOC 2 CC6.1 with provider-neutral evidence, GCP snapshot ingest with project/provider mismatch 409 and tenant isolation, Kubernetes ingest producing CloudOps + Cloud security runs, every GCP / K8s security rule mapped to a SOC 2 control |
| `test_postgres_rls.py` | 2 (CI) | RLS scoping, fail-closed without tenant, bypass for system jobs, cross-tenant UPDATE/INSERT blocked |

Migrations (SQLite): `upgrade 0003→head`, `downgrade 0003`, `upgrade head`, `alembic check` → no differences.

Demo seed on a fresh database: all assessments completed; Cloud security 0 → 70 → 88, CloudOps 97, DevSecOps 67,
posture 83 (B); executive report generated ([sample](sample-executive-report.pdf)). API smoke run against the seeded
database: 30 tenant endpoints and 7 admin endpoints all returned 200.

## Frontend

```
npm run typecheck   -> ok
npm run lint        -> ok (0 problems)
npm run build       -> ok
```

Demo seed (multi-cloud update): GCP demo project Cloud security 0 → 73; EKS demo CloudOps 54 → 100 and Kubernetes security 54 → 100.

Not run here: real AWS account, **real GCP project**, live Kubernetes cluster, Playwright e2e (needs running API + frontend), Docker Compose stack (Docker not available on this machine).
