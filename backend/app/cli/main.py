"""CloudGuard command-line scanner.

Runs in the customer's environment (laptop or CI). Files are read in place and never
uploaded; with --upload only the normalised findings and metadata are sent.

    cloudguard scan .                                 # print findings
    cloudguard scan . --fail-on high                  # CI gate (exit code 1)
    cloudguard scan . --json out.json --sarif out.sarif --pdf report.pdf
    cloudguard scan . --image myapp:1.4.2             # also scan a built image for CVEs
    cloudguard scan . --upload --project payments-api # send findings to the dashboard
                                                      # (CLOUDGUARD_URL, CLOUDGUARD_API_KEY)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from app import __version__
from app.models.enums import SEVERITY_ORDER, SEVERITY_RANK, ArtifactKind, Severity
from app.scanners.base import ScanContext, ScanFile
from app.scanners.detect import detect_kind, is_allowed_filename, is_dependency_file
from app.scanners.engine import RunResult, run_scanners, unique_findings
from app.scanners.profiles import DEFAULT_PROFILE, PROFILES, get_profile
from app.scanners.registry import ALL_SCANNER_NAMES, enabled_scanners
from app.services.scoring import ScoreInput, compute_score, grade

SCHEMA_VERSION = 1
TOOL = f"cloudguard-cli/{__version__}"
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".terraform", ".terragrunt-cache", "vendor", ".venv", "venv", "env",
    "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", ".next", "target", ".idea", ".vscode",
    "site-packages", "bower_components", ".gradle", ".cache",
}
KEEP_HIDDEN_DIRS = {".gitlab", ".github"}
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 5000
FAIL_LEVELS = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}


# --- discovery --------------------------------------------------------------------
def collect_files(root: Path, include_dependencies: bool = True) -> list[ScanFile]:
    """Infrastructure files and lockfiles under root. Files are referenced in place, not copied."""
    files: list[ScanFile] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS and (not d.startswith(".") or d in KEEP_HIDDEN_DIRS)
        )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            try:
                if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            if include_dependencies and is_dependency_file(name):
                files.append(ScanFile(rel, path, ArtifactKind.DEPENDENCIES))
            elif is_allowed_filename(name) and not name.lower().endswith(".zip"):
                try:
                    raw = path.read_bytes()
                    if b"\x00" in raw:
                        continue
                    kind = detect_kind(rel, raw.decode("utf-8-sig", errors="replace"))
                except OSError:
                    continue
                if kind != ArtifactKind.UNKNOWN:
                    files.append(ScanFile(rel, path, kind))
            if len(files) >= MAX_FILES:
                return files
    return files


def _git(root: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(  # noqa: S603
            ["git", *args], cwd=root, capture_output=True, text=True, timeout=10, check=False  # noqa: S607
        )
        return out.stdout.strip() or None if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def source_metadata(root: Path, args: argparse.Namespace) -> dict:
    env = os.environ
    repository = (
        args.repository
        or env.get("GITHUB_REPOSITORY")
        or env.get("CI_PROJECT_PATH")
        or env.get("BUILD_REPOSITORY_NAME")
        or root.resolve().name
    )
    branch = (
        args.branch
        or env.get("GITHUB_HEAD_REF")
        or env.get("GITHUB_REF_NAME")
        or env.get("CI_COMMIT_REF_NAME")
        or _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    )
    commit = args.commit or env.get("GITHUB_SHA") or env.get("CI_COMMIT_SHA") or _git(root, "rev-parse", "HEAD")
    ci_url = None
    if env.get("GITHUB_RUN_ID") and env.get("GITHUB_SERVER_URL"):
        ci_url = f"{env['GITHUB_SERVER_URL']}/{env.get('GITHUB_REPOSITORY')}/actions/runs/{env['GITHUB_RUN_ID']}"
    elif env.get("CI_PIPELINE_URL"):
        ci_url = env["CI_PIPELINE_URL"]
    return {"repository": repository, "branch": branch, "commit": commit, "ci_url": ci_url}


# --- result document ---------------------------------------------------------------
def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_document(
    files: list[ScanFile], images: list[str], results: list[RunResult], source: dict, include_evidence: bool
) -> dict:
    unique = unique_findings(results)
    findings = []
    for _, f, fp in unique:
        findings.append(
            {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "scanner": f.scanner,
                "category": str(f.category),
                "severity": str(f.severity),
                "title": f.title,
                "description": f.description,
                "resource": f.resource,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "remediation": f.remediation,
                "evidence": f.evidence if include_evidence else None,
                "fix_snippet": f.fix_snippet,
                "compliance": list(f.compliance),
                "reference_url": f.reference_url,
            }
        )
    findings.sort(key=lambda x: (SEVERITY_RANK[Severity(x["severity"])], x["category"], x["file_path"] or ""))
    counts = Counter(x["severity"] for x in findings)
    score = compute_score(ScoreInput(x["severity"], file_path=x["file_path"], line_number=x["line_number"]) for x in findings)
    completed = any(r.status == "COMPLETED" for r in results)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL,
        "generated_at": datetime.now(UTC).isoformat(),
        "source": source,
        "summary": {
            "status": "COMPLETED" if completed else "FAILED",
            "security_score": score if completed else None,
            "grade": grade(score) if completed else "-",
            "total_findings": len(findings),
            "severity_counts": {s.value: counts.get(s.value, 0) for s in SEVERITY_ORDER},
        },
        "scanner_runs": [
            {
                "scanner_name": r.scanner_name,
                "scanner_version": r.scanner_version,
                "status": str(r.status),
                "findings_count": r.findings_count,
                "error_message": r.error_message,
            }
            for r in results
        ],
        "artifacts": [
            {"path": f.relative_path, "kind": str(f.kind), "sha256": _sha256(f.absolute_path), "size": f.absolute_path.stat().st_size}
            for f in files
        ]
        + [{"path": image, "kind": ArtifactKind.CONTAINER_IMAGE.value, "sha256": "", "size": 0} for image in images],
        "findings": findings,
    }


def to_sarif(doc: dict) -> dict:
    """SARIF 2.1.0, e.g. for GitHub code scanning (`github/codeql-action/upload-sarif`)."""
    level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    rules: dict[str, dict] = {}
    results = []
    for f in doc["findings"]:
        rid = f"{f['scanner']}/{f['rule_id']}"
        rules.setdefault(
            rid,
            {
                "id": rid,
                "name": f["rule_id"],
                "shortDescription": {"text": f["title"][:200]},
                "help": {"text": f.get("remediation") or f["title"]},
                "helpUri": f.get("reference_url") or None,
                "properties": {"tags": ["security", f["category"].lower()], "problem.severity": level[f["severity"]]},
            },
        )
        loc = {"physicalLocation": {"artifactLocation": {"uri": f["file_path"] or "."}}}
        if f.get("line_number"):
            loc["physicalLocation"]["region"] = {"startLine": f["line_number"]}
        results.append(
            {
                "ruleId": rid,
                "level": level[f["severity"]],
                "message": {"text": f"{f['severity']}: {f['title']}" + (f"\n{f['remediation']}" if f.get("remediation") else "")},
                "locations": [loc],
                "partialFingerprints": {"cloudguard/v1": f["fingerprint"]},
            }
        )
    for r in rules.values():
        if r["helpUri"] is None:
            del r["helpUri"]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "CloudGuard", "version": __version__, "rules": list(rules.values())}}, "results": results}],
    }


def write_pdf(doc: dict, path: Path, project_name: str) -> None:
    from app.services.report_pdf import build_report

    summ = doc["summary"]
    c = summ["severity_counts"]
    scan = SimpleNamespace(
        security_score=summ["security_score"],
        total_findings=summ["total_findings"],
        critical_count=c["CRITICAL"], high_count=c["HIGH"], medium_count=c["MEDIUM"], low_count=c["LOW"], info_count=c["INFO"],
        artifacts=[SimpleNamespace(original_name=a["path"], kind=a["kind"], sha256=a["sha256"] or "-") for a in doc["artifacts"]],
        scanner_runs=[SimpleNamespace(scanner_name=r["scanner_name"], scanner_version=r["scanner_version"], status=r["status"]) for r in doc["scanner_runs"]],
    )
    findings = [SimpleNamespace(**{**f, "compliance": ", ".join(f["compliance"]) or None}) for f in doc["findings"]]
    pdf = build_report(
        scan=scan,
        project=SimpleNamespace(name=project_name),
        organization=SimpleNamespace(name=doc["source"].get("repository") or project_name),
        findings=findings,
        comparison=None,
        profile=doc.get("profile"),
    )
    path.write_bytes(pdf)


# --- output ------------------------------------------------------------------------------
_COLORS = {"CRITICAL": "\033[1;31m", "HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[2m"}


def print_summary(doc: dict, limit: int, out=sys.stdout) -> None:
    color = out.isatty() and os.environ.get("NO_COLOR") is None

    def c(sev: str, text: str) -> str:
        return f"{_COLORS[sev]}{text}\033[0m" if color else text

    summ = doc["summary"]
    print(f"\nCloudGuard {__version__} - {len(doc['artifacts'])} files/images scanned", file=out)
    for r in doc["scanner_runs"]:
        extra = f"{r['findings_count']} findings" if r["status"] == "COMPLETED" else (r["error_message"] or "")
        print(f"  {r['scanner_name']:<11} {r['status'].lower():<10} {extra}", file=out)
    print("", file=out)
    for f in doc["findings"][:limit]:
        loc = (f["file_path"] or "-") + (f":{f['line_number']}" if f["line_number"] else "")
        print(f"  {c(f['severity'], f['severity']):<8}  {f['title']}", file=out)
        print(f"            {loc}  [{f['rule_id']}]", file=out)
    if len(doc["findings"]) > limit:
        print(f"\n  ... and {len(doc['findings']) - limit} more (use --json or --pdf for the full list)", file=out)
    counts = summ["severity_counts"]
    print(
        f"\nScore: {summ['security_score'] if summ['security_score'] is not None else '-'}/100 (grade {summ['grade']})  |  "
        + "  ".join(f"{k.title()}: {v}" for k, v in counts.items()),
        file=out,
    )


def upload(doc: dict, server: str, api_key: str, project: str, timeout: int = 60) -> dict:
    body = json.dumps({**doc, "project": project}).encode("utf-8")
    req = urllib.request.Request(  # noqa: S310 - URL is supplied by the operator
        server.rstrip("/") + "/api/v1/ingest/scans",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}", "User-Agent": TOOL},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


# --- entry point ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cloudguard", description="CloudGuard DevSecOps scanner")
    parser.add_argument("--version", action="version", version=TOOL)
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a directory (and optionally container images)")
    scan.add_argument("path", nargs="?", default=".", help="directory to scan (default: current directory)")
    scan.add_argument("--image", action="append", default=[], help="container image to scan for CVEs (repeatable)")
    scan.add_argument(
        "--profile", choices=list(PROFILES), default=DEFAULT_PROFILE,
        help="assessment profile: full, cloud (IaC, images), app (dependencies, images), cicd (pipelines, supply chain)",
    )
    scan.add_argument("--scanners", help=f"comma list from: {', '.join(ALL_SCANNER_NAMES)} (default: the profile's scanners)")
    scan.add_argument("--no-dependencies", action="store_true", help="skip lockfile vulnerability scanning")
    scan.add_argument("--fail-on", choices=[*FAIL_LEVELS, "none"], default="none", help="exit 1 if a finding at this severity or above exists")
    scan.add_argument("--json", dest="json_out", type=Path, help="write the full result document as JSON")
    scan.add_argument("--sarif", type=Path, help="write SARIF 2.1.0 (GitHub code scanning)")
    scan.add_argument("--pdf", type=Path, help="write a PDF report")
    scan.add_argument("--limit", type=int, default=25, help="findings shown in the terminal (default 25)")
    scan.add_argument("--no-evidence", action="store_true", help="drop evidence excerpts from all outputs and uploads")
    scan.add_argument("--timeout", type=int, default=600, help="per-scanner timeout in seconds")
    scan.add_argument("--upload", action="store_true", help="send findings (not files) to the CloudGuard dashboard")
    scan.add_argument("--server", default=os.environ.get("CLOUDGUARD_URL", "http://localhost:8000"), help="dashboard URL (env CLOUDGUARD_URL)")
    scan.add_argument("--project", default=os.environ.get("CLOUDGUARD_PROJECT"), help="dashboard project name (default: repository name)")
    scan.add_argument("--repository", help="override detected repository name")
    scan.add_argument("--branch", help="override detected branch")
    scan.add_argument("--commit", help="override detected commit SHA")

    collect = sub.add_parser("collect", help="collect a read-only configuration snapshot (AWS, Kubernetes, Terraform drift)")
    collect.add_argument("target", choices=["aws", "gcp", "k8s", "terraform"])
    collect.add_argument("--account", default=os.environ.get("CLOUDGUARD_ACCOUNT"),
                         help="account / cluster name as registered in CloudGuard (env CLOUDGUARD_ACCOUNT)")
    collect.add_argument("--profile", help="aws: named AWS profile (default: standard credential chain)")
    collect.add_argument("--region", action="append", default=[], help="aws: region to assess (repeatable)")
    collect.add_argument("--no-costs", action="store_true", help="aws: skip Cost Explorer (FinOps)")
    collect.add_argument("--project", help="gcp: project id to assess (Application Default Credentials)")
    collect.add_argument("--no-scc", action="store_true", help="gcp: do not read Security Command Center findings")
    collect.add_argument("--context", help="k8s: kubeconfig context (default: current)")
    collect.add_argument("--no-helm", action="store_true", help="k8s: do not list Helm releases")
    collect.add_argument("--plan", help="terraform: plan file from `terraform plan -refresh-only -out=FILE`")
    collect.add_argument("--plan-json", help="terraform: output of `terraform show -json FILE`")
    collect.add_argument("--workspace", help="terraform: workspace / stack name")
    collect.add_argument("--output", type=Path, help="write the snapshot to a file (review it before uploading)")
    collect.add_argument("--upload", action="store_true", help="send the snapshot to CloudGuard (needs CLOUDGUARD_API_KEY)")
    collect.add_argument("--server", default=os.environ.get("CLOUDGUARD_URL", "http://localhost:8000"), help="dashboard URL (env CLOUDGUARD_URL)")
    return parser


def run_collect(args: argparse.Namespace) -> int:
    from app.cli import collectors

    kind = {"aws": "aws", "gcp": "gcp", "k8s": "kubernetes", "terraform": "terraform"}[args.target]
    try:
        if args.target == "aws":
            snapshot = collectors.collect_aws(args.profile, args.region, include_costs=not args.no_costs)
            errors = snapshot.get("errors") or []
            print(f"AWS account {snapshot.get('account_id')}: collected with {len(errors)} permission/API error(s)", file=sys.stderr)
        elif args.target == "gcp":
            snapshot = collectors.collect_gcp(args.project or "", include_scc=not args.no_scc)
            errors = snapshot.get("errors") or []
            print(f"GCP project {snapshot['project']['id']}: collected with {len(errors)} permission/API error(s)", file=sys.stderr)
            for e in errors[:10]:
                print(f"  not assessed: {e['service']} ({e['error']})", file=sys.stderr)
        elif args.target == "k8s":
            snapshot = collectors.collect_k8s(args.context, include_helm=not args.no_helm)
            print(f"cluster {snapshot['cluster']['name']}: {len(snapshot['nodes'])} nodes, {len(snapshot['pods'])} pods", file=sys.stderr)
        else:
            snapshot = collectors.collect_terraform(args.plan, args.plan_json, args.workspace)
            print(f"terraform: {len(snapshot['drift'])} drifted, {len(snapshot['changes'])} pending change(s)", file=sys.stderr)
    except collectors.CollectorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.output:
        args.output.write_text(json.dumps(snapshot, indent=2, default=str), encoding="utf-8")
        print(f"snapshot written to {args.output}", file=sys.stderr)
    if args.upload:
        api_key = os.environ.get("CLOUDGUARD_API_KEY")
        if not api_key or not args.account:
            print("error: set CLOUDGUARD_API_KEY and --account to upload", file=sys.stderr)
            return 2
        try:
            resp = collectors.upload_snapshot(args.server, api_key, kind, args.account, snapshot, TOOL)
        except urllib.error.HTTPError as exc:
            print(f"error: upload failed ({exc.code}): {exc.read().decode('utf-8', errors='replace')[:300]}", file=sys.stderr)
            return 2
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"error: could not reach {args.server}: {exc}", file=sys.stderr)
            return 2
        for a in resp.get("assessments", []):
            print(f"{a['module']}: score {a['score']}, {a['findings']} finding(s)", file=sys.stderr)
    elif not args.output:
        json.dump(snapshot, sys.stdout, indent=2, default=str)
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # Windows consoles default to a legacy code page
        if hasattr(stream, "reconfigure") and (stream.encoding or "").lower() not in ("utf-8", "utf8"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    if args.command == "collect":
        return run_collect(args)
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    profile = get_profile(args.profile)
    names = [n.strip() for n in args.scanners.split(",") if n.strip()] if args.scanners else list(profile.scanners)
    unknown = set(names) - set(ALL_SCANNER_NAMES)
    if unknown:
        print(f"error: unknown scanner(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2

    files = [f for f in collect_files(root, include_dependencies=not args.no_dependencies) if f.kind in profile.kinds]
    if not files and not args.image:
        print(f"Nothing to scan for the '{profile.key}' profile in {root}.", file=sys.stderr)
        return 2

    ctx = ScanContext(workdir=root, files=files, timeout_seconds=args.timeout, images=list(args.image))
    print(f"{profile.name} assessment: ", end="", file=sys.stderr)
    print(f"scanning {len(files)} files" + (f" and {len(args.image)} image(s)" if args.image else "") + f" in {root} ...", file=sys.stderr)
    results = run_scanners(ctx, enabled_scanners(names))
    source = source_metadata(root, args)
    doc = build_document(files, list(args.image), results, source, include_evidence=not args.no_evidence)
    doc["profile"] = profile.key

    print_summary(doc, args.limit)
    if args.json_out:
        args.json_out.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        print(f"JSON written to {args.json_out}", file=sys.stderr)
    if args.sarif:
        args.sarif.write_text(json.dumps(to_sarif(doc), indent=2), encoding="utf-8")
        print(f"SARIF written to {args.sarif}", file=sys.stderr)
    if args.pdf:
        write_pdf(doc, args.pdf, args.project or source["repository"])
        print(f"PDF written to {args.pdf}", file=sys.stderr)

    if args.upload:
        api_key = os.environ.get("CLOUDGUARD_API_KEY")
        if not api_key:
            print("error: set CLOUDGUARD_API_KEY to upload results", file=sys.stderr)
            return 2
        try:
            resp = upload(doc, args.server, api_key, args.project or source["repository"])
            print(f"Uploaded to dashboard: {args.server.rstrip('/')}{resp.get('dashboard_path', '')}", file=sys.stderr)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            print(f"error: upload failed ({exc.code}): {detail}", file=sys.stderr)
            return 2
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"error: could not reach {args.server}: {exc}", file=sys.stderr)
            return 2

    if doc["summary"]["status"] != "COMPLETED":
        print("error: no scanner completed successfully", file=sys.stderr)
        return 2
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[FAIL_LEVELS[args.fail_on]]
        failing = [f for f in doc["findings"] if SEVERITY_RANK[Severity(f["severity"])] <= threshold]
        if failing:
            print(f"\nFAILED: {len(failing)} finding(s) at {args.fail_on.upper()} or above.", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
