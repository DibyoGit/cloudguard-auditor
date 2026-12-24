# Architecture

CloudGuard is **one multi-tenant platform with five modules**, built as a modular monolith (FastAPI + PostgreSQL)
with background workers. It grew out of *CloudGuard Auditor* (a DevSecOps file scanner); everything that worked there
was kept and became the DevSecOps module.

| Module | Code | What it assesses | Data source |
|---|---|---|---|
| Cloud security (CSPM) | `app/cloud/aws/cspm_rules.py`, `iam_policy.py` | IAM, MFA, keys, privilege escalation, S3, security groups, EC2/EBS, RDS, CloudTrail, CloudWatch, Config, GuardDuty, Security Hub, Backup, public resources, configuration drift | AWS read-only APIs via cross-account role, or customer-side collector |
| DevSecOps | `app/scanners/` | Dockerfiles, Kubernetes manifests, Terraform, GitHub Actions, GitLab CI, dependencies, container images (built-in rules, Trivy, Checkov, Semgrep) | Upload, or `cloudguard scan` in the customer's CI (only findings are sent) |
| SOC 2 readiness | `app/compliance/` | 17 Trust Services Criteria controls (Security, Availability, Confidentiality) mapped to checks and evidence | Results of the other modules + manually uploaded evidence |
| FinOps | `app/cloud/aws/finops.py` | Idle/underutilised EC2, unattached EBS, unused EIPs, NAT gateways, oversized RDS, non-prod scheduling, cost anomalies, budgets | Cost Explorer + CloudWatch + inventory (same snapshot as CSPM) |
| CloudOps | `app/cloud/kubernetes/rules.py` | Kubernetes nodes, pods, workloads, requests/limits, probes, PVs, HPA/PDB, Helm releases, version support, backup/monitoring add-ons, Terraform drift | `cloudguard collect k8s` / `collect terraform` run by the customer |

## Runtime view

```
Browser ─► Next.js (frontend) ─/api/*─► FastAPI (api) ──────────────► PostgreSQL (RLS, app role cloudguard_app)
                                          │      │                        ▲
                                          │      └─► file storage (evidence, PDFs; per-tenant prefixes)
                                          ▼                               │
                                        Redis ─┬─ queue "scans" ─► scan worker (no internet; runs scanners on uploads)
                                               └─ queue "jobs"  ─► jobs worker (egress: AWS STS/APIs, SMTP)
                                                                     ▲   assessments · executive reports · e-mail
                           scheduler (python -m app.workers.scheduler) ┘  weekly/daily/monthly schedules, retention purge

Customer environment:
  CI job ─► cloudguard scan . --upload            ─► POST /api/v1/ingest/scans      (findings only)
  cron/CI ─► cloudguard collect aws|k8s|terraform ─► POST /api/v1/ingest/snapshots  (configuration snapshot only)
  AWS account: IAM role CloudGuardReadOnly (SecurityAudit + read-only extras, External ID) ◄─ sts:AssumeRole (jobs worker)
```

## One assessment pipeline

All cloud, cluster and drift assessments follow the same path, whatever the source:

1. **Collect** a JSON configuration snapshot: `app/cloud/aws/collector.py` (boto3, read-only calls) through an assumed
   role (`ASSUME_ROLE`), the same code inside `cloudguard collect aws` (`COLLECTOR`), `kubectl get -o json` transforms
   (`app/cli/collectors.py`), or generated demo fixtures (`DEMO`, only in demo organizations).
2. **Validate** it as untrusted input (`app/cloud/snapshot.py`): size, depth, list and string limits, secret redaction.
3. **Evaluate** with pure rule functions (no I/O) → findings, resources, coverage, evidence.
   A service the role could not read is recorded as `not_assessed`, never as compliant.
4. **Store** (`app/services/assessment_service.py`, `pipeline.py`): one `scans` row per module (an *assessment run*),
   findings with risk score, resource inventory with configuration hashes (drift), monthly/daily cost records,
   evidence versions, remediation items, audit events, notifications for new criticals.

`scans` is the unified assessment table: `module` (cspm, devsecops, compliance, finops, cloudops), `account_id` or
`project_id`, `source` (UPLOAD, CLI, AWS_API, COLLECTOR, DEMO) and `coverage`.

## Data model (main entities)

| Entity | Table | Notes |
|---|---|---|
| Tenant | `organizations` | status (ACTIVE/SUSPENDED), package (`plan`), require_mfa, retention_days, is_demo, branding |
| User | `users`, `memberships` | roles OWNER/ADMIN/MEMBER/VIEWER, MFA (TOTP, encrypted seed, recovery codes), lockout, token_version |
| Package | `packages` | configurable modules, limits and features (Platform admin → Packages); code defaults in `core/plans.py` |
| CustomerAccount | `customer_accounts` | AWS account or Kubernetes cluster; integration mode, role ARN, External ID, regions, modules |
| CloudResource | `cloud_resources` | inventory per account, `config_hash` for drift, public flag, first/last seen |
| Repository | `repositories` | repositories reporting from CI |
| Scan / Assessment | `scans`, `scanner_runs`, `artifacts` | one run per module and scope |
| Finding | `findings` | normalised, fingerprinted, risk score, module, account, region, estimated savings |
| Remediation | `remediations` | lifecycle per (scope, fingerprint): owner, due date, status; RESOLVED only when re-assessment verifies |
| Evidence | `evidence` | automated (versioned on change) or manual upload; sha256, collected_at, control ids |
| ComplianceControl | `control_states` | owner, notes, status override with reason; definitions in `compliance/soc2.py` |
| CostRecord / Budget | `cost_records`, `budgets` | monthly/daily spend by service; budgets with alert threshold |
| Schedule / ExecutiveReport | `schedules`, `executive_reports` | weekly assessments, monthly executive PDF |
| AuditEvent | `audit_events` | append-only (DELETE/TRUNCATE revoked from the app role) |
| UserToken / Notification | `user_tokens`, `notifications` | hashed reset/invite tokens; e-mail outbox |

Migrations: `backend/migrations/versions/0001…0005` (0004 platform modules, 0005 PostgreSQL row-level security).

## Tenant isolation (two layers)

1. **API**: the organization comes from the caller's membership (`api/deps.py::get_auth`); every query filters on
   `organization_id`; objects of other tenants answer 404. Tests: `tests/test_platform_api.py::test_tenant_isolation`.
2. **Database**: PostgreSQL RLS policies on every tenant table, `FORCE ROW LEVEL SECURITY`, fail-closed when no tenant is
   set. Each transaction sets `app.current_org` (`app/db.py`); workers and platform admin use an explicit
   `system_session()` / `bypass_rls()`. The app connects as `cloudguard_app` (no superuser, no BYPASSRLS).
   Tests: `tests/test_postgres_rls.py` (runs in CI against PostgreSQL).

## Entitlements

`core/plans.py` defines Trial, Essential, Professional and Advanced (plus legacy Starter/Developer/Consultancy) as
defaults; the `packages` table overrides them at runtime. `require_module()` answers 402 for modules outside the package;
limits (accounts, clusters, members, scans per month, retention) and features (schedules, executive reports, white label)
are checked where they apply. The UI hides modules that are not entitled.

## Codebase audit and migration strategy (from CloudGuard Auditor)

| Existing component | Decision |
|---|---|
| FastAPI app, auth (bcrypt, JWT cookie, CSRF header), projects, uploads, scanner engine, normaliser, scoring, PDF report, CLI, CI ingestion, API keys, branding | **Kept**; extended (token versioning, MFA, lockout, reset, invitations) |
| `scans`/`findings` tables | **Generalised** into assessment runs (nullable project, account, module, coverage) instead of adding parallel tables |
| Plans hard-coded in code | **Replaced** by configurable `packages` with code defaults |
| Single `scans` RQ queue | **Split**: scanners stay on the internet-less worker; cloud/report jobs use a separate `jobs` queue and worker |
| In-memory rate limiter | Kept for single-process dev; **Redis backend** added (`RATE_LIMIT_BACKEND=redis`) |
| Dashboard `/dashboard` | Kept for DevSecOps; new unified `/overview` |
| Tenant filter in repositories | Kept; **PostgreSQL RLS** added as second layer |

Nothing that worked was removed; existing tests (58) still pass alongside the new suites.

## Adding a cloud provider

Each provider is an adapter under `app/cloud/<provider>/`:

| Piece | AWS | GCP | Kubernetes (EKS, GKE, …) |
|---|---|---|---|
| Access | `aws/session.py` (STS AssumeRole + External ID) | `gcp/session.py` (impersonation + verification token, read-only scope; `GcpClient` allows only GET and `:getIamPolicy`) | none: customer-run collector |
| Collector | `aws/collector.py` (boto3) | `gcp/collector.py` (REST over google-auth) | `cli/collectors.py` (`kubectl -o json`) |
| Rules → `Evaluation` | `aws/cspm_rules.py`, `aws/finops.py` | `gcp/cspm_rules.py` | `kubernetes/rules.py` (CloudOps), `kubernetes/security.py` (Cloud security) |
| Onboarding bundle | `aws/onboarding.py` | `gcp/onboarding.py` | static requirements |

Shared code only sees the normalised output: `CloudFinding` / `Resource` / `coverage` / `evidence` (`cloud/common.py`),
the snapshot validator (`cloud/snapshot.py`, one `kind` per provider) and the provider tables in
`services/assessment_service.py` (`PROVIDER_KIND`, `KIND_MODULES`, `HOSTED_SOURCE`, `DRIFT_RULE`). Access errors of every
provider derive from `CloudAccessError`. Scoring, remediation, evidence, SOC 2 mapping (provider-neutral `cloud.*`
evidence requirements satisfied by `aws.*` or `gcp.*` evidence), reports and UI contain no provider-specific logic.

To add a provider (Azure is modelled, API answers 501): a collector producing a snapshot, a `validate()` kind, a pure rule
module returning `Evaluation`, entries in the provider tables and a branch in `process_snapshot`, and `sources` on the SOC 2
evidence requirements its evidence satisfies.
