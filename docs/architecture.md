# Architecture

CloudGuard Auditor is a **modular monolith with an asynchronous scanning worker**.

```
Browser ──► Next.js (frontend, :3000) ──/api/*──► FastAPI (api, :8000) ──► PostgreSQL
                                                     │   │
                                                     │   └──► local file storage (uploads, PDF reports)
                                                     ▼
                                                   Redis (RQ queue "scans")
                                                     │
                                                     ▼
                                     Scan worker (hardened container, no internet)
                                       ├─ CloudGuard built-in rules (always on)
                                       ├─ Trivy  (trivy config)
                                       ├─ Checkov
                                       └─ Semgrep (bundled secret rules)
                                                     │
                                       Finding normalizer ──► PostgreSQL
```

### CLI and CI mode

```
CI job / laptop ──► cloudguard scan .  (same engine.py + scanners as the worker)
                       ├─ JSON, SARIF, PDF, exit code for --fail-on
                       └─ --upload ──► POST /api/v1/ingest/scans (API key) ──► PostgreSQL
```

The CLI runs the same `app.scanners.engine.run_scanners` as the worker, so a scan gives the same findings and
score in both modes. In CLI mode, file contents stay in the customer's environment, and artifacts are stored
without a `storage_key`.

## Layers

| Layer | Code | Responsibility |
|---|---|---|
| Presentation | `frontend/` | Next.js App Router + Tailwind. Same-origin `/api/*` is proxied to FastAPI. |
| API | `backend/app/api/v1/` | HTTP only: auth, projects, uploads, scans, findings, dashboard. |
| Services | `backend/app/services/` | Upload validation, storage, scan orchestration, scoring, comparison, PDF. |
| Repositories | `backend/app/repositories/` | All tenant-scoped database queries. |
| Scanners | `backend/app/scanners/` | Integrations behind one `Scanner` contract returning `NormalizedFinding`. |
| Worker | `backend/app/workers/scan_worker.py` | Executes a scan job end-to-end. |
| Data | `backend/app/models/`, `backend/migrations/` | SQLAlchemy models, Alembic migrations. |

## Scan lifecycle

1. `POST /api/v1/scans` (multipart) validates files (type, size, UTF-8, safe zip extraction), detects each
   file's kind, stores it under a generated key with its SHA-256, creates the scan as `QUEUED` and enqueues a job.
   The request returns `202` immediately — scanning is never synchronous.
2. The worker marks the scan `RUNNING`, copies artifacts into a fresh temporary directory (read-only files) and runs
   every enabled scanner that applies to the uploaded kinds. Scanners not installed are recorded as `SKIPPED`.
3. Each scanner's output is normalised (severity mapping, secret redaction, truncation) and fingerprinted
   (`sha256(scanner, rule, file, resource)`); duplicates are dropped.
4. The security score is computed (`app/services/scoring.py`) and the scan becomes `COMPLETED`
   (or `FAILED` if no scanner succeeded).
5. The UI polls the scan, then shows findings, corrected configurations, comparison with the previous scan, and the PDF report.

## Normalised finding

Every scanner returns the same structure, so the dashboard, scoring and report never depend on a specific tool:

```json
{
  "rule_id": "CG-K8S-001", "scanner": "cloudguard", "category": "KUBERNETES", "severity": "CRITICAL",
  "title": "Privileged container (container 'web')", "description": "...", "resource": "Deployment/frontend/web",
  "file_path": "k8s/deployment.yaml", "line_number": 23, "remediation": "...", "evidence": "...",
  "fix_snippet": "securityContext:\n  privileged: false", "compliance": "CIS K8s 5.2.2", "status": "OPEN"
}
```

## Security score

`100 − Σ min(count × weight, cap)` per severity — CRITICAL 15 (cap 60), HIGH 6 (cap 30), MEDIUM 2 (cap 20),
LOW 0.5 (cap 10), INFO 0. The same issue reported by several scanners at the same file/line counts once, and
findings triaged as *accepted risk*, *false positive* or *resolved* are excluded. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F.

## Adding a scanner

Implement `Scanner` (`app/scanners/base.py`): `supported_kinds`, `is_available()`, `version()`, `run(ctx)` returning
`NormalizedFinding`s, then register it in `app/scanners/registry.py` and add its name to `ENABLED_SCANNERS`.
Add its name to the profiles that should run it in `app/scanners/profiles.py`.

## Assessment profiles

`app/scanners/profiles.py` defines `full`, `cloud`, `app` and `cicd`. A profile selects:

- the artifact kinds that are scanned (other uploaded files are kept but not assessed),
- the scanners that run (intersected with `ENABLED_SCANNERS` on the worker),
- the report title, audience and the "covered / not covered" statements in the PDF scope section.

The worker, the CLI (`--profile`) and the ingestion API all store the profile on the scan.
