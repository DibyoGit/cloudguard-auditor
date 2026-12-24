"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { CodeBlock } from "@/components/common/CodeBlock";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { SeverityBadge, SeverityCountsRow } from "@/components/common/SeverityBadge";
import { DemoBadge, NotEntitled, Pill, StatTile } from "@/components/common/Stat";
import { ScoreTrendChart } from "@/components/dashboard/ScoreTrendChart";
import { ApiError, api } from "@/lib/api";
import { formatDate, scoreColor } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import { ACCOUNT_STATUS, MODE_LABEL, type CloudAccount, type CloudOpsOverview, type ClusterHealth } from "@/types/cloud";

const HEALTH_ROWS: { key: keyof ClusterHealth; label: string }[] = [
  { key: "nodes_not_ready", label: "Nodes not ready" },
  { key: "failing_containers", label: "Failing containers" },
  { key: "restarting_containers", label: "Restarting containers" },
  { key: "unavailable_workloads", label: "Workloads below desired replicas" },
  { key: "missing_limits", label: "Missing requests / limits" },
  { key: "storage_issues", label: "Storage issues" },
];

export default function CloudOpsPage() {
  const { me } = useMe();
  const [data, setData] = useState<CloudOpsOverview | null>(null);
  const [names, setNames] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [notEntitled, setNotEntitled] = useState(false);

  useEffect(() => {
    api<CloudOpsOverview>("/cloudops/overview").then(setData, (e: Error) => {
      if (e instanceof ApiError && e.status === 402) setNotEntitled(true);
      else setError(e.message);
    });
    api<CloudAccount[]>("/accounts").then(
      (accs) => setNames(Object.fromEntries(accs.map((a) => [a.id, a.name]))),
      () => undefined,
    );
  }, []);

  if (notEntitled) return <NotEntitled module="CloudOps" />;
  if (error) return <ErrorBox message={error} />;
  if (!data) return <Spinner />;

  const canAdmin = me != null && (me.role === "OWNER" || me.role === "ADMIN");
  const open = data.open_findings;
  const trend = data.history
    .filter((h) => h.score != null)
    .map((h) => ({ id: h.date, date: h.date, score: h.score as number, label: "CloudOps score" }));
  const driftTotal = data.terraform_drift.reduce((a, d) => a + (d.drifted ?? 0), 0);

  return (
    <>
      <PageHeader
        title="CloudOps"
        subtitle={
          <span className="inline-flex flex-wrap items-center gap-2">
            Kubernetes reliability and Terraform drift, assessed from snapshots.
            {data.demo_data && <DemoBadge />}
          </span>
        }
        actions={
          canAdmin ? (
            <Link href="/cloud/accounts/new?provider=KUBERNETES" className="btn-primary">
              Add cluster
            </Link>
          ) : undefined
        }
      />

      <div role="note" className="card mb-6 border-[#b7d3f5] bg-[#f4f8fd] p-4 text-sm">
        <p className="font-medium">What CloudOps is — and is not</p>
        <p className="mt-1 text-ink-2">
          CloudOps is a point-in-time health and configuration assessment built from snapshots that the CloudGuard collector takes in your
          own environment and uploads. It is <strong>not</strong> a SIEM, an APM or a 24/7 monitoring system: it does not stream logs or
          metrics, raise real-time alerts or page anyone. Keep your existing monitoring and alerting in place.
        </p>
        <p className="mt-1 text-xs text-ink-2">{data.scope_note}</p>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <StatTile label="CloudOps score" value={data.score ?? "—"} valueClass={scoreColor(data.score)} hint="average of the latest assessment per scope" />
        <StatTile label="Clusters" value={data.clusters.length} />
        <StatTile label="Open critical + high" value={open.CRITICAL + open.HIGH} hint={`${open.CRITICAL} critical · ${open.HIGH} high`} />
        <StatTile label="Resources drifted from Terraform" value={driftTotal} hint={`${data.terraform_drift.length} workspace(s) assessed`} />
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
          <h2 className="mb-2 mt-6 font-semibold">Highest risks</h2>
          {data.top_risks.length === 0 ? (
            <p className="text-sm text-ink-2">No open risks.</p>
          ) : (
            <ul className="space-y-2 text-sm">
              {data.top_risks.slice(0, 6).map((r) => (
                <li key={r.id} className="flex items-start gap-2">
                  <SeverityBadge severity={r.severity} />
                  <span>
                    <span className="line-clamp-2">{r.title}</span>
                    {r.resource && <span className="block truncate text-xs text-ink-2">{r.resource}</span>}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <h2 className="mb-3 mt-8 font-semibold">Clusters</h2>
      {data.clusters.length === 0 ? (
        <EmptyState title="No clusters registered">
          {canAdmin ? (
            <>
              <Link href="/cloud/accounts/new?provider=KUBERNETES" className="text-brand hover:underline">
                Register a cluster
              </Link>
              , then run the collector with a read-only kubeconfig context.
            </>
          ) : (
            "Ask an organization owner or admin to register a cluster."
          )}
        </EmptyState>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {data.clusters.map((c) => {
            const h = data.health[c.id];
            const st = ACCOUNT_STATUS[c.status];
            return (
              <section key={c.id} className="card p-5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <Link href={`/cloud/accounts/${c.id}`} className="font-semibold text-brand hover:underline">
                      {c.name}
                    </Link>
                    <div className="text-xs text-ink-2">
                      {[c.cluster?.platform?.toUpperCase(), c.cluster?.version, MODE_LABEL[c.mode]].filter(Boolean).join(" · ")}
                    </div>
                    {typeof c.cluster?.nodes === "number" && (
                      <div className="text-xs text-ink-2 tabular">
                        {String(c.cluster.nodes_ready ?? "?")}/{c.cluster.nodes} nodes ready · {String(c.cluster.pods ?? "?")} pods
                        {typeof c.cluster.pods_failing === "number" && c.cluster.pods_failing > 0 ? ` · ${c.cluster.pods_failing} failing` : ""}
                      </div>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <Pill tone={st.tone}>{st.label}</Pill>
                    {c.mode === "DEMO" && <DemoBadge />}
                  </div>
                </div>
                <div className="mt-3 flex items-baseline gap-4 text-sm">
                  <span>
                    Score <span className={`text-xl font-bold tabular ${scoreColor(c.score)}`}>{c.score ?? "—"}</span>
                  </span>
                  <span className="text-ink-2">Last assessed {formatDate(c.last_assessed_at)}</span>
                </div>
                {h ? (
                  <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1 text-sm">
                    {HEALTH_ROWS.map((r) => (
                      <div key={r.key} className="flex justify-between gap-2">
                        <dt className="text-ink-2">{r.label}</dt>
                        <dd className={`font-semibold tabular ${h[r.key] > 0 ? "text-[#b42318]" : ""}`}>{h[r.key]}</dd>
                      </div>
                    ))}
                  </dl>
                ) : (
                  <p className="mt-3 text-sm text-ink-2">No snapshot assessed yet.</p>
                )}
                {h && <p className="mt-2 text-xs text-ink-2">Counts are open findings of each type in the latest snapshot.</p>}
                {c.scan_id && (
                  <Link href={`/scans/${c.scan_id}`} className="mt-3 inline-block text-sm text-brand hover:underline">
                    Latest assessment
                  </Link>
                )}
              </section>
            );
          })}
        </div>
      )}

      <h2 className="mb-3 mt-8 font-semibold">Terraform drift</h2>
      {data.terraform_drift.length === 0 ? (
        <EmptyState title="No Terraform drift snapshots">
          Upload one with <code className="font-mono text-xs">cloudguard collect terraform --plan plan.out --account &quot;&lt;name&gt;&quot; --upload</code>.
        </EmptyState>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-hair text-left text-ink-2">
              <tr>
                <th className="px-4 py-2.5 font-medium">Account</th>
                <th className="px-4 py-2.5 font-medium">Workspace</th>
                <th className="px-4 py-2.5 font-medium">Changed outside Terraform</th>
                <th className="px-4 py-2.5 font-medium">Unapplied changes</th>
                <th className="px-4 py-2.5 font-medium">
                  <span className="sr-only">Details</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {data.terraform_drift.map((d) => (
                <tr key={d.scan_id} className="border-b border-hair last:border-0">
                  <td className="px-4 py-3">
                    <Link href={`/cloud/accounts/${d.account_id}`} className="text-brand hover:underline">
                      {names[d.account_id] ?? "Account"}
                    </Link>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs">{d.workspace ?? "default"}</td>
                  <td className="px-4 py-3 font-semibold tabular">{d.drifted ?? "—"}</td>
                  <td className="px-4 py-3 tabular">{d.pending_changes ?? "—"}</td>
                  <td className="px-4 py-3 text-right">
                    <Link href={`/scans/${d.scan_id}`} className="text-brand hover:underline">
                      View findings
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <section className="card mt-8 space-y-3 p-5">
        <h2 className="font-semibold">Adding a cluster</h2>
        <ol className="list-decimal space-y-1 pl-5 text-sm text-ink-2">
          <li>
            {canAdmin ? (
              <Link href="/cloud/accounts/new?provider=KUBERNETES" className="text-brand hover:underline">
                Register the cluster
              </Link>
            ) : (
              "Ask an admin to register the cluster"
            )}{" "}
            in CloudGuard.
          </li>
          <li>Create an API key under Settings → API keys.</li>
          <li>Run the collector where your read-only kubeconfig context works (a laptop, CI job or in-cluster CronJob):</li>
        </ol>
        <CodeBlock label="Collector" code={`export CLOUDGUARD_URL="<your CloudGuard URL>"\nexport CLOUDGUARD_API_KEY="<API key>"\ncloudguard collect k8s --account "<cluster name>" --upload`} />
        <p className="text-xs text-ink-2">The collector reads metadata only (no Secrets) and changes nothing in the cluster.</p>
      </section>
    </>
  );
}
