# Feature completion matrix and known limitations

Status legend: **Done** = implemented and covered by automated tests · **Done (UI)** = implemented in the frontend,
type-checked, linted and built, not covered by browser tests · **Partial** = works with the limits stated ·
**Not started** = not implemented (the product says so where relevant).

## Platform

| Feature | Status | Notes / where |
|---|---|---|
| Multi-tenancy, API-level isolation | Done | `api/deps.py`; `test_tenant_isolation`, `test_api.py` |
| PostgreSQL row-level security | Done | migration 0005, `db.py`; `test_postgres_rls.py` runs in CI only (needs PostgreSQL) |
| RBAC (Owner/Admin/Member/Viewer) | Done | dependencies; invitation flow test |
| MFA (TOTP + recovery codes), org-enforced MFA, admin MFA in production | Done | `test_auth_security.py` |
| Lockout, password reset, session revocation, invitations | Done | `test_auth_security.py` |
| Configurable packages, module entitlements (402), usage limits | Done | `core/plans.py`, `packages` table, Admin → Packages; `test_module_entitlements` |
| Platform admin (tenants, packages, users, assessments, audit, outbox) | Done | `api/v1/admin.py`; `test_platform_admin_surface_hidden`; UI Done (UI) |
| Audit logging | Done | `services/audit.py`; asserted in API tests |
| Retention and deletion (account purge, tenant purge, daily expiry) | Done | `services/retention.py`; `test_account_deletion_purges_data` |
| Rate limiting (memory/Redis), request ids, JSON logs | Done | `api/deps.py`, `core/logging.py` |
| E-mail notifications (reset, invites, new criticals, reports) | Partial | SMTP with STARTTLS; without SMTP mails are kept in the outbox. No bounce handling or templates per tenant |
| Scheduler (weekly/daily assessments, monthly reports, retention) | Done | `workers/scheduler.py` (CAS claim, safe with several schedulers) |
| Onboarding (register → MFA → connect → first assessment) | Done (UI) | wizard `/cloud/accounts/new`, docs/customer-onboarding.md |
| Billing / payment | Not started | packages are assigned by the platform admin |
| SSO (SAML/OIDC), e-mail verification on sign-up | Not started | see security checklist |

## Modules

| Feature | Status | Notes |
|---|---|---|
| **CSPM** AWS rules (IAM, MFA, keys, escalation, trust, S3, SGs, EC2, EBS, snapshots, RDS, CloudTrail, CloudWatch, Config, GuardDuty, Security Hub, Backup) | Done | 40+ rules, `cloud/aws/cspm_rules.py`; demo stages + moto tests |
| AWS collection with boto3 (cross-account role, External ID, 15-min sessions) | Partial | Tested against **moto** (IAM, S3, EC2) and demo fixtures, **not yet against a real AWS account**. Run one real verification before selling |
| Drift detection (resource config hash between assessments) | Done | `CG-AWS-DRIFT-001` |
| Public resource inventory | Done | `cloud_resources.is_public` |
| **CSPM** GCP rules (IAM/service accounts, effective org policies, Cloud Storage, VPC firewalls, Cloud Audit Logs, Compute Engine, Cloud SQL, GKE, Security Command Center) | Done | 51 rules + one per active SCC category, `cloud/gcp/cspm_rules.py`; demo fixture stages + `tests/test_gcp.py` |
| GCP collection (REST + google-auth; impersonation with verification token, or `cloudguard collect gcp`) | Partial | Tested against a **fake HTTP transport with Google API JSON** and demo fixtures, **not yet against a real GCP project**. Run one real verification first |
| GCP drift detection | Done | `CG-GCP-DRIFT-001` |
| GCP FinOps (billing export, recommender) | Not started | GCP accounts run Cloud security only; the API never assigns FinOps to them |
| GCP org/folder-level inventory (multi-project discovery) | Not started | one CloudGuard account per project; register each project |
| **Kubernetes security** (EKS, GKE, any cluster): RBAC (cluster-admin, wildcards, public groups, secret readers), privileged / host namespaces / hostPath / capabilities / root / privilege escalation, NetworkPolicy coverage, pod security admission | Done | `cloud/kubernetes/security.py`, module *Cloud security* on Kubernetes accounts; fixture + kubectl transform tests |
| Terraform rules for GCP resources | Done | `CG-TF-GCP-001…022` in the built-in scanner |
| Azure | Not started | data model ready; API answers 501 |
| **DevSecOps** (Docker, K8s, Terraform, GitHub Actions, GitLab CI, deps/images; Trivy, Checkov, Semgrep) | Done | existing scanner, unchanged |
| CI-side scanning (only findings uploaded), ownership, remediation, trends, exports (JSON/SARIF/PDF) | Done | CLI + ingest |
| **SOC 2 readiness**: 17 TSC controls, mapping, statuses, evidence freshness/versions, owners, overrides with reason, manual evidence, audit ZIP export, disclaimer | Done | `compliance/`; `test_compliance_evidence_and_export` |
| SOC 2 Processing Integrity / Privacy categories | Not started | only Security, Availability, Confidentiality |
| **FinOps**: spend trends, MoM and daily anomalies, budgets, idle/underutilised EC2, EBS, EIP, NAT, oversized RDS, non-prod scheduling, savings estimates | Partial | Prices are **on-demand list-price estimates for us-east-1** (`finops.py` tables), not your discounted rates; Savings Plans/RI coverage not analysed |
| FinOps never changes resources | Done | no write API anywhere; stated in UI, reports and remediation text |
| **CloudOps**: K8s nodes, pods, workloads, requests/limits, probes, PV/PVC, PDB/HPA, Helm, version support, backup/monitoring add-ons, Terraform drift | Done | rules tested with fixtures and a kubectl-JSON transform test |
| K8s collector (`cloudguard collect k8s`) | Partial | transform unit-tested; not run against a live cluster in this environment |
| Terraform drift collector | Done | plan-JSON transform tested |
| CloudOps scope | n/a | positioned as health/config assessment, **not** SIEM/APM/24×7 monitoring |

## Dashboards and reporting

| Feature | Status | Notes |
|---|---|---|
| Unified posture dashboard (score, severities, module cards, compliance, spend, cluster health, remediation, history, recent assessments, data sources) | Done (UI) | `/overview` API tested |
| Module pages: Cloud, DevSecOps, SOC 2 (+ control detail, evidence library), FinOps, CloudOps, Remediation | Done (UI) | endpoints tested; pages built by `next build` |
| Settings: security (MFA, password), organization & members, schedules, audit log | Done (UI) | |
| Demo labelling | Done | banner for demo orgs, "Demo data" badges, DEMO watermark line in PDFs |
| Monthly executive PDF (posture, scorecard, top risks, progress, cost, SOC 2, CloudOps, appendix) | Done | sample: [sample-executive-report.pdf](sample-executive-report.pdf) |
| Per-assessment PDF, white label | Done | existing |

## Known limitations

1. **No real AWS account was used during development.** The collector is exercised with moto and the rules with fixtures.
   Some services (Security Hub, GuardDuty, Backup, Cost Explorer) are not emulated by moto; their parsing is covered only by
   fixtures. Do a pilot with one real account before the first customer.
2. **PostgreSQL RLS** is verified only in CI (`TEST_POSTGRES_URL`); local tests use SQLite, where RLS does not exist.
3. **Frontend pages have no browser tests** beyond the existing Playwright smoke test (updated for the new dashboard title).
   They pass `tsc`, ESLint and `next build`; manual QA of every page is still needed.
4. **Docker Compose was not run** in this environment (no Docker available). Compose YAML parses; the new services
   (`jobs-worker`, `scheduler`, app DB role init script) are untested end-to-end.
5. **Cost estimates** use static list prices; currency is USD only.
6. **Scanner sandbox**: scanners run in a hardened long-lived worker, not per-job ephemeral sandboxes.
7. **Evidence uploads** are validated by type and content signature but not malware-scanned.
8. **Notifications**: e-mail only (no Slack/Teams/webhooks).
9. **Platform-admin flag** can only be granted via the CLI/database (`seed_demo` or SQL), deliberately not via the UI.
10. **Invitation acceptance** response does not include the joined organization id; the UI matches by organization name.
11. **Evidence source** has no DEMO value; demo organizations are labelled at the organization level instead.
12. **Remediation tracker** spans all modules and is not itself package-gated (items only exist for entitled modules).
