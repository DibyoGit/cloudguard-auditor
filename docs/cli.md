# CloudGuard CLI

The CLI scans a directory in place: on a laptop, in a CI job or in a container. It uses the same rule engine and
scanners as the hosted worker. File contents never leave the machine. With `--upload`, it sends only the normalised
findings, file names, hashes and git metadata.

## Install

| Option | Command |
|---|---|
| Docker (recommended, all scanners included) | `docker run --rm -v "$PWD:/src" ghcr.io/dibyogit/cloudguard-cli scan .` |
| From source | `cd backend && pip install -r requirements.txt && python -m app.cli.main scan <path>` |

Trivy, Checkov and Semgrep are used when they are installed. Otherwise only the built-in rules run, and the
summary shows the other scanners as skipped. Dependency and image CVE scanning needs Trivy and network access to the
Trivy vulnerability database.

## Usage

```
cloudguard scan [PATH] [options]

  --profile {full,cloud,app,cicd}             assessment profile (default full); sets file types, scanners and report framing
  --fail-on {critical,high,medium,low,none}   exit 1 when a finding at this severity or above exists (default none)
  --json FILE        full result document (schema below)
  --sarif FILE       SARIF 2.1.0, e.g. for GitHub code scanning
  --pdf FILE         PDF report
  --image IMAGE      also scan a container image for CVEs (repeatable)
  --scanners LIST    comma list from: builtin, checkov, trivy, semgrep, trivy-vuln (default: the profile's scanners)
  --no-dependencies  do not scan lockfiles for CVEs
  --no-evidence      leave evidence out of the JSON/upload
  --limit N          findings printed to the console (default 25)
  --timeout SECONDS  per scanner
  --upload           send findings to the dashboard (needs CLOUDGUARD_API_KEY)
  --server URL       dashboard URL (env CLOUDGUARD_URL)
  --project NAME     dashboard project (env CLOUDGUARD_PROJECT, default repository name)
  --repository / --branch / --commit   override metadata detected from git or CI variables
```

Exit codes: `0` passed, `1` the `--fail-on` threshold was reached, `2` usage error, upload failure or no scanner
completed.

## What is scanned

Dockerfiles, Kubernetes manifests, Terraform, GitHub Actions workflows, `.gitlab-ci.yml`, and dependency lockfiles, limited to the kinds in the chosen profile. The CLI skips
`node_modules`, `vendor`, `.terraform`, virtual environments, build output and hidden directories other than
`.github` and `.gitlab`. It also skips files over 5 MB and symbolic links.

## CI

- GitLab: include [integrations/gitlab/cloudguard.gitlab-ci.yml](../integrations/gitlab/cloudguard.gitlab-ci.yml).
  It keeps JSON, SARIF and PDF files as job artifacts.
- GitHub: use [integrations/github](../integrations/github/action.yml) with `uses: DibyoGit/cloudguard-auditor/integrations/github@main`,
  then upload `cloudguard.sarif` with `github/codeql-action/upload-sarif`.

Create the API key in the dashboard under **Settings > API keys** and store it as a masked CI secret. A key can only
upload results. Revoke it from the same page.

## JSON document (schema_version 1)

```json
{
  "schema_version": 1,
  "profile": "full",
  "tool": "cloudguard-cli/0.1.0",
  "generated_at": "2026-12-16T10:00:00+00:00",
  "source": {"repository": "acme/payments", "branch": "main", "commit": "…", "ci_url": "https://…"},
  "summary": {"status": "COMPLETED", "security_score": 52, "grade": "D", "total_findings": 31,
              "severity_counts": {"CRITICAL": 2, "HIGH": 9, "MEDIUM": 12, "LOW": 8, "INFO": 0}},
  "scanner_runs": [{"scanner_name": "cloudguard", "scanner_version": "…", "status": "COMPLETED", "findings_count": 31, "error_message": null}],
  "artifacts": [{"path": "Dockerfile", "kind": "DOCKERFILE", "sha256": "…", "size": 512}],
  "findings": [{"fingerprint": "…", "rule_id": "CG-DOCKER-001", "scanner": "cloudguard", "category": "DOCKERFILE",
                "severity": "HIGH", "title": "…", "description": "…", "resource": "…", "file_path": "Dockerfile",
                "line_number": 25, "remediation": "…", "evidence": "…", "fix_snippet": "…",
                "compliance": ["CIS Docker 4.1"], "reference_url": "https://…"}]
}
```

Secrets in evidence are masked before the document is written or uploaded.
