# CloudGuard Auditor

Scan infrastructure configuration and get a prioritised, explainable security assessment, either in your own CI
pipeline with the **CloudGuard CLI** (files never leave your environment) or by uploading files to the dashboard:

- **Docker**: root users, unpinned images, secrets in `ENV`/`ARG`, `curl | sh`, exposed SSH, and more. Mapped to the CIS Docker Benchmark.
- **Kubernetes**: privileged pods, security contexts, capabilities, host namespaces, `hostPath`, RBAC wildcards, `cluster-admin`, probes, limits. Mapped to CIS Kubernetes section 5.
- **Terraform (AWS)**: public S3, `0.0.0.0/0` admin ports, public or unencrypted RDS, IMDSv1, `*:*` IAM, hard-coded keys, CloudTrail and EKS settings.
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

## Scan in CI with the CLI

```bash
# local, with Docker
docker run --rm -v "$PWD:/src" ghcr.io/dibyogit/cloudguard-cli scan . --fail-on high --pdf report.pdf

# or from a checkout of this repository
cd backend && python -m app.cli.main scan ../samples/insecure --json out.json --sarif out.sarif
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

This seeds the organization "Acme Fintech (demo)". It contains the project `payments-api`, whose score improves from 0 to 52 to 100 across three scans, and `platform-infra` (Terraform and CI). It then starts the app at http://localhost:3000. Sign in with **demo@example.com / DemoPassw0rd!**.

## Quick start with Docker (full stack, including all scanners)

Requires Docker Desktop.

```powershell
copy .env.example .env      # then set POSTGRES_PASSWORD and JWT_SECRET
docker compose up -d --build
```

- UI: http://localhost:3000
- API docs: http://localhost:8000/docs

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

All settings are environment variables (see `backend/app/core/config.py`):

| Variable | Default | Notes |
|---|---|---|
| `DATABASE_URL` | local Postgres | any SQLAlchemy URL; SQLite works for development |
| `QUEUE_MODE` | `rq` | `rq`, `inline` (development), or `eager` (tests) |
| `JWT_SECRET` | development value | must be 32 or more random characters when `ENVIRONMENT=production` |
| `COOKIE_SECURE` | `false` | must be `true` in production (HTTPS) |
| `ENABLED_SCANNERS` | `["builtin","checkov","trivy","semgrep"]` | JSON list |
| `MAX_UPLOAD_BYTES` / `MAX_FILES_PER_SCAN` | 5 MB / 20 | per file / per scan |
| `SCANNER_TIMEOUT_SECONDS` / `SCANNER_MEMORY_LIMIT_MB` | 600 / 2048 | per scanner process |
| `ENFORCE_PLAN_LIMITS` | `true` | monthly scan quota per plan |

## Plans

Free: 5 scans a month. Developer: $9. Professional: $29. Consultancy: $79. Professional and Consultancy include white-label reports. CLI uploads count as scans; local CLI runs without `--upload` are not limited. These prices are hypotheses to test with beta customers, and the limits live in `backend/app/core/plans.py`. Billing is not integrated yet. To change an organization's plan, update the `organizations.plan` column.

## Security

Read [docs/security-model.md](docs/security-model.md) before exposing the service publicly. It lists the controls that are implemented and the work still required before untrusted users can upload files: per-scan ephemeral sandboxes, audit events, retention, MFA and row-level security.

## Roadmap (phase 2)

- merge-request comments and scheduled scans
- an AI remediation assistant that explains findings and proposes patches
- Helm charts, and Azure and GCP Terraform rules
- compliance mapping reports (CIS, ISO 27001 and SOC 2 evidence, not certification)
- billing, team invitations and a role-management UI
