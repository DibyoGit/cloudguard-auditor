# API design

Base path: `/api/v1`. Interactive docs: `http://localhost:8000/docs` (disabled when `ENVIRONMENT=production`).
The full machine-readable specification is committed as [`openapi.json`](openapi.json) (81 paths; regenerate with
`python -c "import json; from app.main import app; print(json.dumps(app.openapi()))" > ../docs/openapi.json` from `backend/`).

Authentication: `POST /auth/login` sets an HttpOnly `cg_session` cookie (SameSite=Lax) and also returns a bearer token
for API clients. Cookie-authenticated `POST/PATCH/DELETE` requests must send `X-CloudGuard-CSRF: 1`.
The organization is always derived from the caller's membership; `X-Organization-Id` only selects between
organizations the user already belongs to.

| Method | Path | Description |
|---|---|---|
| POST | `/auth/register` | Create user + organization (FREE plan) + default project |
| POST | `/auth/login` | Sign in (rate limited per IP and per email) |
| POST | `/auth/logout` | Clear session cookie |
| GET | `/auth/me` | Current user, role, organization, plan usage |
| GET | `/plans` | Plan catalogue and limits |
| GET/POST | `/projects` | List / create projects |
| GET/PATCH | `/projects/{id}` | Read / rename project |
| GET | `/projects/{id}/scans` | Scan history of a project |
| POST | `/scans` | Multipart upload: `project_id`, `profile` (full\|cloud\|app\|cicd), `scan_type` (AUTO\|DOCKERFILE\|KUBERNETES\|TERRAFORM\|GITLAB_CI\|GITHUB_ACTIONS), `files[]` → `202` |
| GET | `/scans` | List scans (`project_id`, `limit`, `offset`) |
| GET | `/scans/{id}` | Scan detail: status, score, counts, artifacts, scanner runs |
| POST | `/scans/{id}/cancel` | Cancel a queued/running scan |
| DELETE | `/scans/{id}` | Delete scan, findings and stored files |
| GET | `/scans/{id}/findings` | Findings, sorted by severity (`severity`, `category`, `status_filter` filters) |
| PATCH | `/findings/{id}` | Triage: `OPEN`, `ACCEPTED_RISK`, `FALSE_POSITIVE`, `RESOLVED` (score recalculated) |
| GET | `/scans/{id}/comparison` | New / resolved / unchanged vs the previous completed scan of the project |
| GET | `/scans/{id}/corrected` | Full corrected Dockerfiles and Kubernetes manifests |
| GET | `/scans/{id}/report` | PDF audit report |
| GET | `/dashboard` | Organization posture, trend, top issues, usage |
| GET/POST | `/api-keys` | List / create organization API keys (the key is returned once) |
| DELETE | `/api-keys/{id}` | Revoke an API key |
| GET/PUT | `/branding` | White-label report name and colour (Professional and Consultancy plans) |
| GET/PUT/DELETE | `/branding/logo` | Report logo: PNG or JPEG up to 500 KB, re-encoded as PNG |
| POST | `/ingest/scans` | CLI results, authenticated with `Authorization: Bearer cg_...` (API key) → `201` with `dashboard_path` |

### Ingestion

API keys only authenticate `POST /ingest/scans`. They cannot read data. The body is the CLI's JSON document plus a
`project` name, and the project is created on first use. The server does not trust the client's numbers:
it re-validates every field, masks secrets, drops non-http(s) URLs, recomputes fingerprints and the score,
and counts the upload against the monthly scan quota. Limits: 5,000 findings and 5,000 artifacts per upload,
30 uploads per minute per key.

Errors use FastAPI's `{"detail": "..."}`. Notable codes: `402` plan limit reached, `409` invalid state transition,
`429` rate limited, `503` queue unavailable. Resources of another organization always return `404`.

## Platform endpoints (modules)

Module endpoints answer **402** when the module is not in the tenant's package. Writes need role MEMBER+, account,
member and schedule management ADMIN+.

| Method | Path | Description |
|---|---|---|
| POST | `/auth/mfa/verify` | Second login step: `{mfa_token, code}` (TOTP or recovery code) |
| POST | `/auth/mfa/setup` · `/auth/mfa/enable` · `/auth/mfa/disable` | MFA enrolment (returns recovery codes once) |
| POST | `/auth/password` · `/auth/logout-all` | Change password · revoke all sessions |
| POST | `/auth/password-reset/request` · `/auth/password-reset/confirm` | Password reset by e-mail token |
| GET/POST | `/auth/invitations/{token}` · `/auth/invitations/accept` | Invitation info / accept |
| GET | `/overview` | Unified posture: scores per module, open findings, top risks, compliance, spend, cluster health, remediation, 12-week history, data sources, demo flag |
| GET/POST | `/accounts` | Cloud accounts, GCP projects and clusters (AWS role / GCP service account impersonation / collector / demo). GCP: `external_account_id` = project id (required), optional `service_account`; `role_arn` is AWS-only and `service_account` GCP-only (422 otherwise); Azure answers 501 |
| GET/PATCH/DELETE | `/accounts/{id}` | Read, update (name, regions (AWS), modules, role ARN / service account, disabled), delete with data purge |
| GET | `/accounts/{id}/onboarding` | AWS: External ID, trust + permission policies, CloudFormation, Terraform. GCP: verification token, permission list, gcloud commands, Terraform, collector command |
| POST | `/accounts/{id}/verify` | AWS: assume the role and confirm the account id. GCP: impersonate the service account, check the verification token, confirm the project is readable |
| GET/POST | `/accounts/{id}/assessments` | History / start an assessment (202, one run per module) |
| GET | `/accounts/{id}/resources` | Resource inventory (type, region, public, first/last seen) |
| GET | `/findings` | Search across modules: `module`, `severity`, `account_id`, `project_id`, `status`, `q`, `latest_only`, `sort=risk|severity|savings` |
| GET | `/cloud/overview` · `/devsecops/overview` · `/cloudops/overview` · `/finops/overview` | Module dashboards |
| GET/POST/DELETE | `/finops/budgets` | Budgets with alert threshold |
| GET | `/remediations` · `/remediations/summary` | Remediation tracker (`status=open|all|…`, `module`, `severity`, `owner_id`, `overdue`, `q`) |
| PATCH | `/remediations/{id}` | Owner, due date, notes, status (RESOLVED only via re-assessment) |
| GET | `/compliance/soc2` · `/compliance/soc2/controls/{id}` | Readiness summary, controls, evidence state, mapped findings |
| PATCH | `/compliance/soc2/controls/{id}` | Owner, notes, status override (reason required) |
| GET | `/compliance/soc2/export` | ZIP audit package (README, controls.csv/json, evidence, SHA-256 manifest) |
| GET/POST | `/evidence` · `/evidence/catalog` | Evidence list / multipart upload / required evidence catalogue |
| GET/DELETE | `/evidence/{id}` · `/evidence/{id}/download` | Evidence detail, download, delete |
| GET/POST | `/reports/executive` · `/reports/executive/{id}/download` | Monthly executive PDF |
| GET/POST/PATCH/DELETE | `/schedules` | Scheduled assessments and reports |
| GET/PATCH | `/organization` | Tenant settings (require MFA, retention, contact) |
| GET/PATCH/DELETE | `/members` · `/members/{id}` | Members and roles |
| GET/POST/DELETE | `/members/invitations` | Invitations |
| GET | `/audit-events` | Tenant audit log |
| POST | `/ingest/snapshots` | API key: collector snapshot `{schema_version, kind: aws|gcp|kubernetes|terraform, account, snapshot}`; 409 if the snapshot's provider, AWS account id or GCP project id does not match the registered account |
| GET | `/admin/*` | Platform admin (404 for everyone else): stats, tenants, packages, users, assessments, audit events, outbox |
