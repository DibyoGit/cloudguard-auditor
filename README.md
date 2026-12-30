# CloudGuard

One multi-tenant platform for **cloud security, DevSecOps, SOC 2 technical readiness, FinOps and CloudOps**, for
start-ups and SMEs that have no full-time security or platform team. Each customer sees only the modules in their package.

| Module | What it does | How data gets in |
|---|---|---|
| **Cloud security (CSPM)** | **AWS**: IAM (MFA, key age, unused credentials, admin and privilege-escalation paths, risky trust policies), S3, security groups, EC2/EBS/snapshots, RDS, CloudTrail, CloudWatch alarms, Config, GuardDuty, Security Hub, Backup. **GCP**: IAM and service accounts, effective organisation policies, Cloud Storage, VPC firewalls, Cloud Audit Logs, Compute Engine, Cloud SQL, GKE, Security Command Center findings. **Kubernetes (EKS, GKE, …)**: RBAC, privileged/host-access pods, pod security admission, network policies. Public resources, configuration drift | AWS: read-only role with External ID, or `cloudguard collect aws`. GCP: service account impersonation (verification token, 15-min read-only tokens), or `cloudguard collect gcp`. Kubernetes: `cloudguard collect k8s` |
| **DevSecOps** | Dockerfiles, Kubernetes, Terraform, GitHub Actions, GitLab CI, dependency and image CVEs (built-in rules + Trivy, Checkov, Semgrep) | `cloudguard scan` in your CI (only findings leave), or upload |
| **SOC 2 readiness** | 17 Trust Services Criteria controls (Security, Availability, Confidentiality) mapped to checks and evidence, owners, freshness, audit export. *Not a certification.* | Results of the other modules + uploaded evidence |
| **FinOps** | Spend trends, anomalies, budgets, idle/underutilised EC2, unattached EBS, unused EIPs, NAT, oversized RDS, non-prod scheduling, estimated savings. *Never changes resources.* | Cost Explorer + CloudWatch through the same read-only role |
| **CloudOps** | Kubernetes nodes, pods, workloads, requests/limits, probes, PV/PVC, PDB/HPA, Helm releases, version support, backup/monitoring add-ons, Terraform drift. *Not a SIEM/APM/24x7 monitoring.* | `cloudguard collect k8s` / `collect terraform` run by you |

Across modules: unified posture score, remediation tracking (owner, due date, verified resolution), weekly scheduled
assessments, monthly executive PDF report, e-mail notifications, white-label reports, RBAC, MFA, audit log, configurable
packages (Essential / Professional / Advanced) and a platform admin console.

Documentation: [architecture](docs/architecture.md) · [API](docs/api-design.md) · [AWS cross-account setup](docs/aws-cross-account-setup.md) · [GCP setup](docs/gcp-setup.md) · [free hosting on Oracle Cloud](docs/deploy-oracle.md) · [private staging on Render](docs/deploy-render.md) ·
[customer onboarding](docs/customer-onboarding.md) · [CLI and collectors](docs/cli.md) · [security model & hardening checklist](docs/security-model.md) ·
[feature matrix & known limitations](docs/feature-matrix.md) · [test results](docs/test-results.md) · [sample executive report](docs/sample-executive-report.pdf)

The DevSecOps module is the original *CloudGuard Auditor* scanner; its documentation follows.

### DevSecOps scanning

Scan infrastructure configuration and get a prioritised, explainable security assessment, either in your own CI
pipeline with the **CloudGuard CLI** (files never leave your environment) or by uploading files to the dashboard:

- **Docker**: root users, unpinned images, secrets in `ENV`/`ARG`, `curl | sh`, exposed SSH, and more. Mapped to the CIS Docker Benchmark.
- **Kubernetes**: privileged pods, security contexts, capabilities, host namespaces, `hostPath`, RBAC wildcards, `cluster-admin`, probes, limits. Mapped to CIS Kubernetes section 5.
- **Terraform (AWS)**: public S3, `0.0.0.0/0` admin ports, public or unencrypted RDS, IMDSv1, `*:*` IAM, hard-coded keys, CloudTrail and EKS settings.
- **Terraform (GCP)**: public buckets and `allUsers` IAM grants, Owner/Editor grants, firewall rules open to the internet, Cloud SQL (open networks, SSL, backups), GKE (legacy ABAC, private nodes, authorised networks, Workload Identity, network policy), VM default service account / serial port / external IP / Shielded VM, service account keys, KMS rotation.
- **GitHub Actions**: poisoned pipeline execution (`pull_request_target` + PR checkout), script injection from PR titles and branch names, unpinned third-party actions, `write-all` tokens, self-hosted runners on public triggers, static cloud keys instead of OIDC, unprotected deployments.
- **GitLab CI/CD**: secrets in pipelines, privileged Docker-in-Docker, unprotected deploy jobs, remote includes, secrets echoed to logs, missing security stages.
- **Dependencies and images** (CLI): known CVEs in lockfiles (`package-lock.json`, `requirements.txt`, `go.sum`, ...) and container images, via Trivy.

Each scan produces:

- a security score out of 100, with a grade
- findings ranked critical, high, medium, low and info, each with an explanation, evidence (secrets masked) and remediation
- a suggested configuration snippet for each finding
- full corrected Dockerfiles and Kubernetes manifests
- a comparison with the project's previous scan
- a downloadable PDF audit report, optionally white-labelled with your company's name, colour and logo
- JSON and SARIF output from the CLI, and a CI gate (`--fail-on high`)

Scanning combines the **CloudGuard built-in rule engine**, which is always available, with **Trivy**, **Checkov** and **Semgrep** when they are installed on the worker.

## Assessment profiles

Every scan uses one profile. A profile selects file types and scanners, and frames the report for its readers.

| Profile | Covers | For |
|---|---|---|
| `full` (default) | everything below | engineering and security leadership |
| `cloud` | Terraform, Kubernetes, Dockerfiles, container images | cloud, platform and DevOps teams |
| `app` | dependency CVEs, container images, Dockerfiles and Kubernetes workloads | product engineering teams |
| `cicd` | GitHub Actions, GitLab CI, third-party actions, base images, lockfiles | DevOps and release engineering |

Each report states what was covered and what was not. No profile covers live API testing or penetration testing.

## Demo: fictional UAE property marketplace

[samples/uae-marketplace/](samples/uae-marketplace/) describes "Dunes Properties", a made-up company. Its stack is AWS
`me-central-1` Terraform, EKS, Go and Node.js APIs and GitHub Actions, provided as a `baseline/` (grade F) and a
`remediated/` (grade A) version. The demo seed adds it as a client project of the "Falcon DevOps Consulting"
organization: three CLI assessments over four weeks, with white-label branding.

## Scan in CI with the CLI

```bash
# local, with Docker
docker run --rm -v "$PWD:/src" ghcr.io/dibyogit/cloudguard-cli scan . --fail-on high --pdf report.pdf

# or from a checkout of this repository
cd backend && python -m app.cli.main scan ../samples/insecure --json out.json --sarif out.sarif

# one profile only
python -m app.cli.main scan ../samples/uae-marketplace/baseline --profile cicd
```

GitLab CI and GitHub Actions templates are in [integrations/](integrations/), and the CLI reference is in
[docs/cli.md](docs/cli.md). With `--upload` and an organization API key (dashboard > Settings), only the normalised
findings, file names and hashes are sent to the dashboard. File contents are never sent.

## Repository layout

```
backend/            FastAPI API, scanners, RQ worker, Alembic migrations, tests
  app/api/v1/       HTTP endpoints (auth, projects, uploads, scans, findings, dashboard, settings, ingest)
  app/cli/          CloudGuard CLI (`python -m app.cli.main scan`) and the demo seeder
  app/services/     upload validation, storage, scan orchestration, scoring, PDF report
  app/repositories/ tenant-scoped database queries
  app/scanners/     builtin/ rules, trivy.py, trivy_vuln.py, checkov.py, semgrep.py, engine.py, normalizer.py
  app/workers/      scan_worker.py
frontend/           Next.js (App Router, TypeScript, Tailwind) + Playwright e2e test
integrations/       GitLab CI template and GitHub Action for the CLI
samples/            deliberately insecure (and secure) example files for demos and tests
docs/               architecture.md, api-design.md, security-model.md
infrastructure/     helper scripts for Windows development
docker-compose.yml  Postgres, Redis, migrations, API, worker, frontend
```

## One-command demo (Windows, no Docker)

```powershell
powershell -ExecutionPolicy Bypass -File infrastructure\scripts\demo.ps1          # add -Reset to start fresh
```

This seeds the demo organization "Falcon DevOps Consulting (demo)" (Advanced package) with: a demo AWS account assessed three times (Cloud security 0 → 70 → 88, FinOps recommendations, 6 months of costs), a demo GCP project assessed twice (Cloud security), a demo EKS cluster with reliability and Kubernetes security checks and Terraform drift (CloudOps), SOC 2 control owners and manual evidence, remediation owners and due dates, and a generated executive report. All of it is labelled *Demo data* in the UI and reports. It also has three DevSecOps projects. `payments-api` improves from 0 to 52 to 100 across three uploaded scans. `platform-infra` covers Terraform and CI. `dunes-properties-platform` is the fictional UAE marketplace, assessed three times with the CLI (0, 43, 100) and reported with white-label branding. Re-running the script on an existing demo database adds any missing demo projects. It then starts the app at http://localhost:3000. Sign in with **demo@example.com / DemoPassw0rd!**. A platform administrator **admin@example.com / AdminPassw0rd!** is created too (development only; change or remove in any shared environment).

## Quick start with Docker (full stack, including all scanners)

Requires Docker Desktop.

```powershell
copy .env.example .env      # then set POSTGRES_PASSWORD, APP_DB_PASSWORD, JWT_SECRET (and DATA_ENCRYPTION_KEY)
docker compose up -d --build
```

- UI: http://localhost:3000
- API docs: http://localhost:8000/docs

Services: `postgres` (app connects as least-privilege `cloudguard_app`, RLS enforced), `redis`, `migrate`, `api`,
`worker` (scanners, no internet), `jobs-worker` (AWS assessments, reports, e-mail), `scheduler`, `frontend`.

Register an account, then upload the files in `samples/insecure/` and click **Analyze**.

## Run without Docker (Windows-friendly)

Requires Python 3.12+ and Node 22+. One-time setup:

```powershell
powershell -ExecutionPolicy Bypass -File infrastructure\scripts\dev-setup.ps1
```

`backend/.env` uses `QUEUE_MODE=inline`, so scans run in a background thread inside the API and Redis is not needed. RQ workers cannot fork on Windows. For the database, use the Postgres container (`docker compose up -d postgres`) or SQLite:

```powershell
cd backend
$env:DATABASE_URL = "sqlite:///./data/dev.db"; mkdir data -Force | Out-Null
.\.venv\Scripts\alembic upgrade head
.\.venv\Scripts\uvicorn app.main:app --reload --port 8000

# second terminal
cd frontend
npm run dev
```

Without Trivy, Checkov or Semgrep on your PATH, scans use only the built-in rules. Those scanners show as *skipped* under **Scope & engines**. To add them locally, install them in a separate virtualenv (`pip install checkov semgrep`) and install the Trivy binary. Semgrep does not support native Windows, so use WSL or Docker.

On Linux, macOS or WSL with Redis running, set `QUEUE_MODE=rq` and start a worker:

```bash
rq worker scans --url redis://localhost:6379/0
```

## Tests

```powershell
cd backend;  .\.venv\Scripts\python -m pytest -q;  .\.venv\Scripts\ruff check app tests
cd frontend; npm run typecheck; npm run lint; npm run build
```

### End-to-end tests

Start the API and the frontend first, then run:

```powershell
cd frontend; npx playwright install chromium; npm run test:e2e
```

The backend tests use SQLite and run scans synchronously (`QUEUE_MODE=eager`). They cover:

- every rule module, against the samples
- hardening (the fixed files pass the rules)
- zip-slip and binary-upload rejection
- the full scan flow with PDF output
- triage and score recalculation
- scan comparison
- the free-plan quota
- **cross-tenant isolation**

## Configuration

All settings are environment variables (see `backend/app/core/config.py`, `.env.example`, `backend/.env.example`):

| Variable | Default | Notes |
|---|---|---|
| `DATABASE_URL` | local Postgres | any SQLAlchemy URL; SQLite works for development (RLS only on PostgreSQL) |
| `QUEUE_MODE` | `rq` | `rq`, `inline` (development), or `eager` (tests) |
| `SCHEDULER_MODE` | `external` | `inline` (thread in the API), `external` (`python -m app.workers.scheduler`), `off` |
| `JWT_SECRET` | development value | 32+ random characters in production |
| `DATA_ENCRYPTION_KEY` | derived (dev only) | Fernet key for secrets at rest (MFA seeds); required in production |
| `COOKIE_SECURE` | `false` | must be `true` in production (HTTPS) |
| `PUBLIC_APP_URL` | `http://localhost:3000` | used in e-mail links |
| `AWS_PLATFORM_ACCOUNT_ID` | empty | the account customers trust in their role |
| `AWS_DEFAULT_REGIONS` | `["us-east-1"]` | JSON list |
| `GCP_PLATFORM_SERVICE_ACCOUNT` | empty | Google identity of the jobs-worker, granted Token Creator by customers (GCP hosted mode only) |
| `GCP_IMPERSONATION_LIFETIME_SECONDS` | 900 | lifetime of impersonated read-only tokens |
| `APP_DB_USER` / `APP_DB_PASSWORD` | empty | least-privilege DB login created by `python -m app.cli.db_setup`; `DATABASE_URL` is then the owner connection (migrations only) |
| `STORAGE_BACKEND` | `local` | `s3` for an S3-compatible bucket (`S3_BUCKET`, `S3_ENDPOINT_URL`, `S3_REGION`, `S3_PREFIX`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_SERVER_SIDE_ENCRYPTION`) |
| `REGISTRATION_MODE` | `open` | `invite`: no self sign-up; tenants are created by a platform admin |
| `CLIENT_IP_HEADER` | empty | real client IP header of a trusted edge proxy (e.g. `cf-connecting-ip`); only set when all traffic must pass that proxy |
| `ORIGIN_SECRET` / `ALLOWED_HOSTS` (frontend) | empty | private staging gate: required request header added by the edge proxy, and allowed host names |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `MAIL_FROM` | empty | without SMTP, mails are stored in the outbox (Admin → Outbox) |
| `RATE_LIMIT_BACKEND` / `API_RATE_LIMIT_PER_MINUTE` | `memory` / 600 | use `redis` with several API instances |
| `MAX_FAILED_LOGINS` / `LOCKOUT_MINUTES` | 8 / 15 | account lockout |
| `DEFAULT_RETENTION_DAYS` | 365 | packages and tenants can override |
| `LOG_FORMAT` | `text` | `json` for structured logs |
| `ENABLED_SCANNERS` | `["builtin","checkov","trivy","semgrep"]` | JSON list |
| `MAX_UPLOAD_BYTES` / `MAX_FILES_PER_SCAN` | 5 MB / 20 | per file / per scan |
| `SCANNER_TIMEOUT_SECONDS` / `SCANNER_MEMORY_LIMIT_MB` | 600 / 2048 | per scanner process |
| `ENFORCE_PLAN_LIMITS` | `true` | package limits |

## Packages

| Package | Modules | Defaults |
|---|---|---|
| Trial | Cloud security, DevSecOps | 1 user, 1 AWS account, 5 assessments/month, 30-day retention |
| Essential ($299/month) | Cloud security, DevSecOps | 5 users, 2 accounts, weekly assessments |
| Professional ($799/month) | + SOC 2 readiness, FinOps | 15 users, 5 accounts, executive reports, white label |
| Advanced ($1,499/month) | + CloudOps | 50 users, 15 accounts, 10 clusters, daily assessments |

Prices and limits are starting hypotheses. They are **configurable at runtime** in Admin → Packages (stored in the
`packages` table; code defaults in `backend/app/core/plans.py`). Billing is not integrated: the platform admin assigns packages.

## Security

Read [docs/security-model.md](docs/security-model.md) before exposing the service publicly. It lists the implemented
controls (MFA, lockout, RLS, External ID roles, untrusted-input handling, audit log, retention) and the checklist that
must be completed before public exposure (TLS, secret manager, ephemeral scanner sandboxes, malware scanning of evidence,
WAF, e-mail verification, penetration test).
