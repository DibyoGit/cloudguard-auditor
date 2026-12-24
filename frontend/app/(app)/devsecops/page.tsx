"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { CodeBlock } from "@/components/common/CodeBlock";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { SeverityBadge, SeverityCountsRow } from "@/components/common/SeverityBadge";
import { NotEntitled, StatTile } from "@/components/common/Stat";
import { ScoreTrendChart } from "@/components/dashboard/ScoreTrendChart";
import { ScanTable } from "@/components/scans/ScanTable";
import { ApiError, api } from "@/lib/api";
import { CATEGORY_LABEL, formatDate, humanize, scoreColor } from "@/lib/format";
import type { Category, Scan } from "@/types";
import type { DevSecOpsOverview } from "@/types/cloud";

const GITHUB_SNIPPET = `# .github/workflows/cloudguard.yml
name: CloudGuard
on: [push, pull_request]
jobs:
  cloudguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: CloudGuard scan
        run: |
          docker run --rm -v "$PWD:/src" -w /src \\
            -e CLOUDGUARD_URL -e CLOUDGUARD_API_KEY \\
            ghcr.io/dibyogit/cloudguard-cli:latest \\
            scan . --upload --fail-on high
        env:
          CLOUDGUARD_URL: \${{ secrets.CLOUDGUARD_URL }}
          CLOUDGUARD_API_KEY: \${{ secrets.CLOUDGUARD_API_KEY }}`;

const GITLAB_SNIPPET = `# .gitlab-ci.yml
# CLOUDGUARD_URL and CLOUDGUARD_API_KEY: Settings → CI/CD → Variables (masked)
cloudguard:
  stage: test
  image:
    name: ghcr.io/dibyogit/cloudguard-cli:latest
    entrypoint: [""]
  script:
    - cloudguard scan . --upload --fail-on high`;

function label(cat: string): string {
  return CATEGORY_LABEL[cat as Category] ?? humanize(cat);
}

export default function DevSecOpsPage() {
  const [data, setData] = useState<DevSecOpsOverview | null>(null);
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notEntitled, setNotEntitled] = useState(false);

  useEffect(() => {
    Promise.all([api<DevSecOpsOverview>("/devsecops/overview"), api<Scan[]>("/scans?module=devsecops&limit=10")]).then(
      ([ov, sc]) => {
        setData(ov);
        setScans(sc);
      },
      (e: Error) => {
        if (e instanceof ApiError && e.status === 402) setNotEntitled(true);
        else setError(e.message);
      },
    );
  }, []);

  if (notEntitled) return <NotEntitled module="DevSecOps" />;
  if (error) return <ErrorBox message={error} />;
  if (!data || !scans) return <Spinner />;

  const open = data.open_findings;
  const trend = data.history
    .filter((h) => h.score != null)
    .map((h) => ({ id: h.date, date: h.date, score: h.score as number, label: "DevSecOps score" }));
  const categories = Object.entries(data.by_category);

  return (
    <>
      <PageHeader
        title="DevSecOps"
        subtitle="Infrastructure-as-code, pipeline, dependency and container image findings from uploads and CI."
        actions={
          <>
            <Link href="/projects" className="btn-secondary">
              Projects
            </Link>
            <Link href="/scans/new" className="btn-primary">
              New scan
            </Link>
          </>
        }
      />

      <div className="grid gap-4 md:grid-cols-4">
        <StatTile label="DevSecOps score" value={data.score ?? "—"} valueClass={scoreColor(data.score)} hint="average of the latest scan per project" />
        <StatTile label="Projects" value={data.projects.length} href="/projects" />
        <StatTile label="Repositories (CI)" value={data.repositories.length} />
        <StatTile label="Open critical + high" value={open.CRITICAL + open.HIGH} hint={`${open.CRITICAL} critical · ${open.HIGH} high`} />
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-3">
        <section className="card p-5 lg:col-span-2">
          <h2 className="font-semibold">Score trend</h2>
          <p className="text-xs text-ink-2">Weekly, last 12 weeks</p>
          <ScoreTrendChart data={trend} />
        </section>
        <section className="card p-5">
          <h2 className="mb-3 font-semibold">Open findings</h2>
          <SeverityCountsRow counts={open} />
          <h2 className="mb-2 mt-6 font-semibold">By category</h2>
          {categories.length === 0 ? (
            <p className="text-sm text-ink-2">No open findings.</p>
          ) : (
            <ul className="space-y-1 text-sm">
              {categories.map(([cat, n]) => (
                <li key={cat} className="flex justify-between gap-3">
                  <span className="text-ink-2">{label(cat)}</span>
                  <span className="font-semibold tabular">{n}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-2">
        <section className="card p-5">
          <h2 className="mb-3 font-semibold">Projects</h2>
          {data.projects.length === 0 ? (
            <p className="text-sm text-ink-2">
              No projects yet.{" "}
              <Link href="/projects" className="text-brand hover:underline">
                Create one
              </Link>
              .
            </p>
          ) : (
            <ul className="divide-y divide-hair text-sm">
              {data.projects.map((p) => (
                <li key={p.id} className="flex items-center justify-between gap-3 py-2">
                  <Link href={`/projects/${p.id}`} className="text-brand hover:underline">
                    {p.name}
                  </Link>
                  <span className={`font-semibold tabular ${scoreColor(p.score)}`}>{p.score ?? "—"}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="card p-5">
          <h2 className="mb-3 font-semibold">Repositories scanned in CI</h2>
          {data.repositories.length === 0 ? (
            <p className="text-sm text-ink-2">No CI uploads yet. Add the snippet below to a pipeline.</p>
          ) : (
            <ul className="divide-y divide-hair text-sm">
              {data.repositories.map((r) => (
                <li key={r.id} className="flex items-center justify-between gap-3 py-2">
                  <div className="min-w-0">
                    <div className="truncate font-medium">{r.full_name}</div>
                    <div className="text-xs text-ink-2">
                      {humanize(r.provider)}
                      {r.owner_name ? ` · owner ${r.owner_name}` : ""}
                    </div>
                  </div>
                  {r.last_scan_id ? (
                    <Link href={`/scans/${r.last_scan_id}`} className="shrink-0 text-xs text-brand hover:underline">
                      {formatDate(r.last_scan_at)}
                    </Link>
                  ) : (
                    <span className="shrink-0 text-xs text-ink-2">Not scanned</span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="card mt-6 p-5">
        <h2 className="mb-3 font-semibold">Highest risks</h2>
        {data.top_risks.length === 0 ? (
          <p className="text-sm text-ink-2">No open risks.</p>
        ) : (
          <ul className="divide-y divide-hair text-sm">
            {data.top_risks.map((r) => (
              <li key={r.id} className="flex items-start gap-3 py-2">
                <SeverityBadge severity={r.severity} />
                <div className="min-w-0 flex-1">
                  <Link href={`/scans/${r.scan_id}`} className="font-medium text-brand hover:underline">
                    {r.title}
                  </Link>
                  {r.resource && <div className="truncate text-xs text-ink-2">{r.resource}</div>}
                </div>
                <span className="shrink-0 text-xs text-ink-2 tabular">Risk {r.risk_score ?? "—"}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <h2 className="mb-3 mt-8 font-semibold">Recent scans</h2>
      {scans.length === 0 ? (
        <EmptyState title="No scans yet">
          <Link href="/scans/new" className="text-brand hover:underline">
            Upload files
          </Link>{" "}
          or add the CLI to your CI.
        </EmptyState>
      ) : (
        <ScanTable scans={scans} />
      )}

      <section className="card mt-8 space-y-4 p-5">
        <div>
          <h2 className="font-semibold">Scan in CI</h2>
          <p className="mt-1 text-sm text-ink-2">
            Scans run in your CI; only findings are uploaded, not source code. Store <code>CLOUDGUARD_URL</code> and{" "}
            <code>CLOUDGUARD_API_KEY</code> (create one under{" "}
            <Link href="/settings" className="text-brand hover:underline">
              Settings → API keys
            </Link>
            ) as CI secrets. <code>--fail-on high</code> fails the job when a high or critical finding exists.
          </p>
        </div>
        <CodeBlock label="GitHub Actions" code={GITHUB_SNIPPET} />
        <CodeBlock label="GitLab CI" code={GITLAB_SNIPPET} />
      </section>
    </>
  );
}
