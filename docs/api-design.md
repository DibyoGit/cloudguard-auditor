# API design

Base path: `/api/v1`. Interactive docs: `http://localhost:8000/docs` (disabled when `ENVIRONMENT=production`).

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
