"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { ScoreTrendChart } from "@/components/dashboard/ScoreTrendChart";
import { ScanTable } from "@/components/scans/ScanTable";
import { api } from "@/lib/api";
import { SEVERITY_STYLE, scoreColor } from "@/lib/format";
import type { Dashboard, Severity } from "@/types";

function StatTile({ label, value, hint, valueClass = "" }: { label: string; value: React.ReactNode; hint?: string; valueClass?: string }) {
  return (
    <div className="card p-5">
      <div className="text-sm text-ink-2">{label}</div>
      <div className={`mt-1 text-3xl font-bold ${valueClass}`}>{value}</div>
      {hint && <div className="mt-1 text-xs text-ink-2">{hint}</div>}
    </div>
  );
}

export default function DashboardPage() {
  const [data, setData] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<Dashboard>("/dashboard").then(setData, (e: Error) => setError(e.message));
  }, []);

  if (error) return <ErrorBox message={error} />;
  if (!data) return <Spinner />;

  const open = data.open_findings;
  const trend = data.trend
    .filter((t) => t.score != null)
    .map((t) => ({ id: t.scan_id, date: t.created_at, score: t.score as number, label: t.project_name }));

  return (
    <>
      <PageHeader
        title="Security overview"
        subtitle="Current posture across the latest completed scan of each project."
        actions={<Link href="/scans/new" className="btn-primary">New scan</Link>}
      />

      <div className="grid gap-4 md:grid-cols-4">
        <StatTile
          label="Average security score"
          value={data.average_score ?? "—"}
          valueClass={scoreColor(data.average_score)}
          hint="out of 100"
        />
        <StatTile label="Open critical + high" value={open.CRITICAL + open.HIGH} hint={`${open.CRITICAL} critical · ${open.HIGH} high`} />
        <StatTile label="Projects" value={data.project_count} />
        <StatTile
          label="Scans this month"
          value={`${data.usage.scans_used}${data.usage.scans_limit != null ? ` / ${data.usage.scans_limit}` : ""}`}
          hint={`${data.usage.plan_name} plan`}
        />
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-3">
        <section className="card p-5 lg:col-span-2">
          <h2 className="font-semibold">Score trend</h2>
          <p className="text-xs text-ink-2">Last {trend.length} completed scan{trend.length === 1 ? "" : "s"}</p>
          <ScoreTrendChart data={trend} />
        </section>
        <section className="card p-5">
          <h2 className="mb-3 font-semibold">Open findings by severity</h2>
          <ul className="space-y-2">
            {(Object.keys(SEVERITY_STYLE) as Severity[]).map((sev) => (
              <li key={sev} className="flex items-center justify-between text-sm">
                <SeverityBadge severity={sev} />
                <span className="font-semibold tabular">{open[sev]}</span>
              </li>
            ))}
          </ul>
          <h2 className="mb-2 mt-6 font-semibold">Most frequent issues</h2>
          {data.top_rules.length === 0 ? (
            <p className="text-sm text-ink-2">Nothing open. Nice.</p>
          ) : (
            <ul className="space-y-2 text-sm">
              {data.top_rules.slice(0, 5).map((r) => (
                <li key={r.rule_id + r.severity} className="flex items-start justify-between gap-2">
                  <span className="line-clamp-2">{r.title}</span>
                  <span className="shrink-0 tabular text-ink-2">×{r.count}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <h2 className="mb-3 mt-8 font-semibold">Recent scans</h2>
      {data.recent_scans.length === 0 ? (
        <div className="card p-8 text-center text-sm text-ink-2">
          No scans yet. <Link href="/scans/new" className="text-brand hover:underline">Upload your first configuration files</Link>.
        </div>
      ) : (
        <ScanTable scans={data.recent_scans} />
      )}
    </>
  );
}
