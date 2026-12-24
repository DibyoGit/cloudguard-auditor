"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { SeverityBadge, SeverityCountsRow } from "@/components/common/SeverityBadge";
import { DemoBadge, NotEntitled, Pill, StatTile } from "@/components/common/Stat";
import { ScoreTrendChart } from "@/components/dashboard/ScoreTrendChart";
import { ApiError, api, post } from "@/lib/api";
import { formatDate, humanize, scoreColor } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import type { Finding, Scan } from "@/types";
import { ACCOUNT_STATUS, COVERAGE_LABEL, MODE_LABEL, type CloudAccount, type CloudOverview } from "@/types/cloud";

export default function CloudPage() {
  const { me } = useMe();
  const [data, setData] = useState<CloudOverview | null>(null);
  const [accounts, setAccounts] = useState<CloudAccount[] | null>(null);
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [notEntitled, setNotEntitled] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [ov, accs, fs] = await Promise.all([
        api<CloudOverview>("/cloud/overview"),
        api<CloudAccount[]>("/accounts"),
        api<Finding[]>("/findings?module=cspm&status=OPEN&sort=risk&limit=10"),
      ]);
      setData(ov);
      setAccounts(accs.filter((a) => a.provider !== "KUBERNETES"));
      setFindings(fs);
    } catch (e) {
      if (e instanceof ApiError && e.status === 402) setNotEntitled(true);
      else setError((e as Error).message);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const canWrite = me != null && me.role !== "VIEWER";
  const canAdmin = me != null && (me.role === "OWNER" || me.role === "ADMIN");

  async function runAssessment(acc: CloudAccount) {
    setBusy(acc.id);
    setError(null);
    setNotice(null);
    try {
      const scans = await post<Scan[]>(`/accounts/${acc.id}/assessments`);
      setNotice(`Assessment queued for ${acc.name} (${scans.length} run${scans.length === 1 ? "" : "s"}). Results appear when it completes.`);
      await load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  if (notEntitled) return <NotEntitled module="Cloud security" />;
  if (error && !data) return <ErrorBox message={error} />;
  if (!data || !accounts || !findings) return <Spinner />;

  const trend = data.history
    .filter((h) => h.score != null)
    .map((h) => ({ id: h.date, date: h.date, score: h.score as number, label: "Cloud security score" }));
  const open = data.open_findings;
  const coverage = Object.entries(data.coverage).sort(([a], [b]) => a.localeCompare(b));
  const categories = Object.entries(data.by_category);

  return (
    <>
      <PageHeader
        title="Cloud security"
        subtitle={
          <span className="inline-flex flex-wrap items-center gap-2">
            Read-only configuration assessment of your AWS accounts and Google Cloud projects. CloudGuard never changes your resources.
            {data.demo_data && <DemoBadge />}
          </span>
        }
        actions={
          canAdmin ? (
            <Link href="/cloud/accounts/new" className="btn-primary">
              Add account
            </Link>
          ) : undefined
        }
      />

      <div className="mb-4 space-y-3">
        <ErrorBox message={error} />
        {notice && (
          <div role="status" className="rounded-lg border border-[#b7d3f5] bg-[#e8f1fc] px-3 py-2 text-sm text-[#1757ac]">
            {notice}
          </div>
        )}
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <StatTile label="Cloud security score" value={data.score ?? "—"} valueClass={scoreColor(data.score)} hint="average of the latest assessment per account" />
        <StatTile label="Accounts" value={data.accounts.length} />
        <StatTile label="Open critical + high" value={open.CRITICAL + open.HIGH} hint={`${open.CRITICAL} critical · ${open.HIGH} high`} />
        <StatTile label="Open findings" value={Object.values(open).reduce((a, b) => a + b, 0)} />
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
                  <span className="text-ink-2">{humanize(cat)}</span>
                  <span className="font-semibold tabular">{n}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <h2 className="mb-3 mt-8 font-semibold">Accounts</h2>
      {accounts.length === 0 ? (
        <EmptyState title="No cloud accounts connected">
          {canAdmin ? (
            <>
              <Link href="/cloud/accounts/new" className="text-brand hover:underline">
                Connect an AWS account or GCP project
              </Link>{" "}
              with read-only access (cross-account role or service account impersonation), or upload a snapshot from the CloudGuard collector.
            </>
          ) : (
            "Ask an organization owner or admin to connect an AWS account or GCP project."
          )}
        </EmptyState>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-hair text-left text-ink-2">
              <tr>
                <th className="px-4 py-2.5 font-medium">Account</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Integration</th>
                <th className="px-4 py-2.5 font-medium">Last assessed</th>
                <th className="px-4 py-2.5 font-medium">Latest score</th>
                <th className="px-4 py-2.5 font-medium">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {accounts.map((a) => {
                const score = a.latest.cspm?.score ?? null;
                const st = ACCOUNT_STATUS[a.status];
                return (
                  <tr key={a.id} className="border-b border-hair last:border-0 hover:bg-neutral-50">
                    <td className="px-4 py-3">
                      <Link href={`/cloud/accounts/${a.id}`} className="font-medium text-brand hover:underline">
                        {a.name}
                      </Link>
                      <div className="text-xs text-ink-2">
                        {a.provider}
                        {a.external_account_id ? ` · ${a.external_account_id}` : ""}
                        {a.environment ? ` · ${a.environment}` : ""}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <Pill tone={st.tone}>{st.label}</Pill>
                    </td>
                    <td className="px-4 py-3">
                      <span className="inline-flex items-center gap-2">
                        {MODE_LABEL[a.integration_mode]}
                        {a.is_demo && <DemoBadge />}
                      </span>
                    </td>
                    <td className="px-4 py-3 tabular">{formatDate(a.last_assessed_at)}</td>
                    <td className={`px-4 py-3 font-semibold tabular ${scoreColor(score)}`}>{score ?? "—"}</td>
                    <td className="px-4 py-3 text-right">
                      {canWrite && a.status !== "DISABLED" && (
                        <button
                          type="button"
                          className="btn-secondary !px-3 !py-1"
                          disabled={busy === a.id}
                          onClick={() => void runAssessment(a)}
                          aria-label={`Run assessment for ${a.name}`}
                        >
                          {busy === a.id ? "Starting…" : "Run assessment"}
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div className="mt-8 grid gap-4 lg:grid-cols-3">
        <section className="card p-5 lg:col-span-2">
          <h2 className="mb-3 font-semibold">Top open risks</h2>
          {findings.length === 0 ? (
            <p className="text-sm text-ink-2">No open cloud security findings.</p>
          ) : (
            <ul className="divide-y divide-hair text-sm">
              {findings.map((f) => (
                <li key={f.id} className="flex items-start gap-3 py-2">
                  <SeverityBadge severity={f.severity} />
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">{f.title}</div>
                    <div className="truncate text-xs text-ink-2">
                      {f.resource ?? "—"}
                      {f.region ? ` · ${f.region}` : ""}
                    </div>
                  </div>
                  <span className="shrink-0 text-xs text-ink-2 tabular">Risk {f.risk_score ?? "—"}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="card p-5">
          <h2 className="font-semibold">Service coverage</h2>
          <p className="mb-3 text-xs text-ink-2">From the latest assessment of each account. Not assessed usually means a missing permission.</p>
          {coverage.length === 0 ? (
            <p className="text-sm text-ink-2">No assessments yet.</p>
          ) : (
            <ul className="space-y-1 text-sm">
              {coverage.map(([svc, state]) => (
                <li key={svc} className="flex items-center justify-between gap-3">
                  <span>{svc}</span>
                  <Pill tone={COVERAGE_LABEL[state]?.tone ?? "neutral"}>{COVERAGE_LABEL[state]?.label ?? state}</Pill>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}
