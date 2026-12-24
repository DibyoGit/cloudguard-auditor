"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { SeverityBadge, SeverityCountsRow } from "@/components/common/SeverityBadge";
import { DemoBadge, StatTile } from "@/components/common/Stat";
import { Meter } from "@/components/charts/Meter";
import { ScoreTrendChart } from "@/components/dashboard/ScoreTrendChart";
import { ScanTable } from "@/components/scans/ScanTable";
import { api } from "@/lib/api";
import { MODULE_LABEL, formatMoney, scoreColor } from "@/lib/format";
import type { Module } from "@/types";
import type { Overview } from "@/types/platform";

const MODULE_HREF: Record<Module, string> = {
  cspm: "/cloud",
  devsecops: "/devsecops",
  compliance: "/compliance",
  finops: "/finops",
  cloudops: "/cloudops",
};

function ModuleCard({ module, children }: { module: Module; children: React.ReactNode }) {
  return (
    <Link href={MODULE_HREF[module]} className="card block p-5 hover:border-black/25">
      <h2 className="font-semibold">{MODULE_LABEL[module]}</h2>
      <div className="mt-3 space-y-2 text-sm">{children}</div>
    </Link>
  );
}

function Row({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <span className="text-ink-2">{label}</span>
      <span className="font-semibold tabular">{value}</span>
    </div>
  );
}

export default function DashboardPage() {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<Overview>("/overview").then(setData, (e: Error) => setError(e.message));
  }, []);

  if (error) return <ErrorBox message={error} />;
  if (!data) return <Spinner />;

  const open = data.open_findings;
  const trend = data.history
    .filter((h) => h.score != null)
    .map((h) => ({ id: h.date, date: h.date, score: h.score as number, label: "Overall posture" }));
  const nothing = data.recent_assessments.length === 0;

  return (
    <>
      <PageHeader
        title="Security posture"
        subtitle={
          <span className="inline-flex flex-wrap items-center gap-2">
            Latest assessment of every connected account, cluster and repository.
            {data.demo_data && <DemoBadge />}
          </span>
        }
        actions={
          <Link href="/reports" className="btn-secondary">
            Executive report
          </Link>
        }
      />

      {nothing && (
        <div className="card mb-6 p-6">
          <h2 className="font-semibold">Get started</h2>
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm text-ink-2">
            {data.modules.includes("cspm") && (
              <li>
                <Link href="/cloud/accounts/new" className="text-brand hover:underline">Connect an AWS account or GCP project</Link> with a read-only
                cross-account role.
              </li>
            )}
            {data.modules.includes("devsecops") && (
              <li>
                <Link href="/scans/new" className="text-brand hover:underline">Scan IaC / pipeline files</Link> or add the CLI to your CI.
              </li>
            )}
            {data.modules.includes("cloudops") && <li>Run the cluster collector from your own environment (Settings → API keys).</li>}
          </ol>
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-4">
        <StatTile
          label="Posture score"
          value={data.posture_score ?? "—"}
          valueClass={scoreColor(data.posture_score)}
          hint="weighted across cloud, code and cluster assessments"
        />
        <StatTile label="Open critical + high" value={open.CRITICAL + open.HIGH} hint={`${open.CRITICAL} critical · ${open.HIGH} high`} href="/remediation" />
        <StatTile
          label="Remediation"
          value={data.remediation.open}
          hint={`${data.remediation.overdue} overdue · ${data.remediation.resolved_30d} resolved in 30 days`}
          href="/remediation"
        />
        {data.finops ? (
          <StatTile
            label="Potential monthly savings"
            value={formatMoney(data.finops.potential_monthly_savings)}
            hint="open FinOps recommendations; nothing is changed automatically"
            href="/finops"
          />
        ) : (
          <StatTile label="Assessments this month" value={data.usage.scans_used} hint={`${data.organization.package} package`} />
        )}
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-3">
        <section className="card p-5 lg:col-span-2">
          <h2 className="font-semibold">Posture trend</h2>
          <p className="text-xs text-ink-2">Weekly, last 12 weeks</p>
          <ScoreTrendChart data={trend} />
        </section>
        <section className="card p-5">
          <h2 className="mb-3 font-semibold">Open findings</h2>
          <SeverityCountsRow counts={open} />
          <h2 className="mb-2 mt-6 font-semibold">Highest risks</h2>
          {data.top_risks.length === 0 ? (
            <p className="text-sm text-ink-2">No open risks.</p>
          ) : (
            <ul className="space-y-2 text-sm">
              {data.top_risks.slice(0, 6).map((r) => (
                <li key={r.id} className="flex items-start gap-2">
                  <SeverityBadge severity={r.severity} />
                  <span className="line-clamp-2">{r.title}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <div className="mt-6 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {data.cloud && (
          <ModuleCard module="cspm">
            <Row label="Score" value={<span className={scoreColor(data.cloud.score)}>{data.cloud.score ?? "—"}</span>} />
            <Row label="Cloud accounts" value={data.cloud.accounts} />
            <Row label="Public resources" value={data.cloud.public_resources} />
            <Row label="Open critical + high" value={data.cloud.open_findings.CRITICAL + data.cloud.open_findings.HIGH} />
          </ModuleCard>
        )}
        {data.devsecops && (
          <ModuleCard module="devsecops">
            <Row label="Score" value={<span className={scoreColor(data.devsecops.score)}>{data.devsecops.score ?? "—"}</span>} />
            <Row label="Projects" value={data.devsecops.projects} />
            <Row label="Repositories (CI)" value={data.devsecops.repositories} />
            <Row label="Open critical + high" value={data.devsecops.open_findings.CRITICAL + data.devsecops.open_findings.HIGH} />
          </ModuleCard>
        )}
        {data.compliance && (
          <ModuleCard module="compliance">
            <Row label="Technical readiness" value={data.compliance.readiness_pct != null ? `${data.compliance.readiness_pct}%` : "Not assessed"} />
            {data.compliance.readiness_pct != null && <Meter value={data.compliance.readiness_pct} label="SOC 2 technical readiness" />}
            <Row label="Non-compliant controls" value={data.compliance.status_counts.NON_COMPLIANT ?? 0} />
            <Row label="Missing evidence" value={data.compliance.missing_evidence.length} />
            <p className="text-xs text-ink-2">Readiness indicator only; not a SOC 2 attestation.</p>
          </ModuleCard>
        )}
        {data.finops && (
          <ModuleCard module="finops">
            <Row
              label="Last month spend"
              value={formatMoney(data.finops.monthly_totals.length > 1 ? data.finops.monthly_totals[data.finops.monthly_totals.length - 2].amount : null)}
            />
            <Row label="Forecast this month" value={formatMoney(data.finops.forecast_month_end)} />
            <Row label="Potential savings / month" value={formatMoney(data.finops.potential_monthly_savings)} />
          </ModuleCard>
        )}
        {data.cloudops && (
          <ModuleCard module="cloudops">
            <Row label="Score" value={<span className={scoreColor(data.cloudops.score)}>{data.cloudops.score ?? "—"}</span>} />
            <Row label="Clusters" value={data.cloudops.clusters} />
            <Row label="Open critical + high" value={data.cloudops.open_findings.CRITICAL + data.cloudops.open_findings.HIGH} />
          </ModuleCard>
        )}
      </div>

      <h2 className="mb-3 mt-8 font-semibold">Recent assessments</h2>
      {nothing ? (
        <div className="card p-8 text-center text-sm text-ink-2">No assessments yet.</div>
      ) : (
        <ScanTable scans={data.recent_assessments} />
      )}
      <p className="mt-4 text-xs text-ink-2">Data sources: {data.data_sources.join(", ") || "none"}.</p>
    </>
  );
}
