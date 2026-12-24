"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ColumnChart } from "@/components/charts/ColumnChart";
import { Meter } from "@/components/charts/Meter";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { DemoBadge, NotEntitled, Pill, StatTile } from "@/components/common/Stat";
import { ApiError, api, del, post } from "@/lib/api";
import { formatMoney } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import {
  REMEDIATION_STATUS_META,
  type AccountLite,
  type Budget,
  type BudgetIn,
  type BudgetStatus,
  type FinopsOverview,
  type RemediationItem,
} from "@/types/modules";

const BAR = "#257de0";

function monthLabel(iso: string, long = false): string {
  return new Date(`${iso.slice(0, 10)}T00:00:00Z`).toLocaleDateString(undefined, {
    month: long ? "long" : "short",
    year: long ? "numeric" : "2-digit",
    timeZone: "UTC",
  });
}

export default function FinopsPage() {
  const { me } = useMe();
  const canWrite = me != null && me.role !== "VIEWER";
  const [data, setData] = useState<FinopsOverview | null>(null);
  const [accounts, setAccounts] = useState<AccountLite[]>([]);
  const [scopeById, setScopeById] = useState<Map<string, string | null>>(new Map());
  const [error, setError] = useState<string | null>(null);
  const [notEntitled, setNotEntitled] = useState(false);

  const load = useCallback(() => {
    api<FinopsOverview>("/finops/overview").then(setData, (e: Error) => {
      if (e instanceof ApiError && e.status === 402) setNotEntitled(true);
      else setError(e.message);
    });
  }, []);

  useEffect(() => {
    load();
    api<AccountLite[]>("/accounts").then(setAccounts, () => setAccounts([]));
    // The overview's recommendations carry no account; the remediation list does (scope_name).
    api<RemediationItem[]>("/remediations?module=finops&status=open&limit=2000").then(
      (rows) => setScopeById(new Map(rows.map((r) => [r.id, r.scope_name]))),
      () => setScopeById(new Map()),
    );
  }, [load]);

  const accountName = useMemo(() => new Map(accounts.map((a) => [a.id, a.name])), [accounts]);

  if (notEntitled) return <NotEntitled module="FinOps" />;
  if (error) return <ErrorBox message={error} />;
  if (!data) return <Spinner />;

  const currentMonth = new Date().toISOString().slice(0, 7);
  const chart = data.monthly_totals.map((m) => ({
    label: monthLabel(m.month),
    value: m.amount,
    note: m.month.startsWith(currentMonth) ? "Month to date" : undefined,
  }));
  const lastComplete = data.last_complete_month ? data.monthly_totals.find((m) => m.month === data.last_complete_month) : undefined;
  const maxService = Math.max(...data.by_service.map((s) => s.amount), 0);
  const noData = data.monthly_totals.length === 0 && data.recommendations.length === 0;

  return (
    <>
      <PageHeader
        title="FinOps"
        subtitle={
          <span className="inline-flex flex-wrap items-center gap-2">
            Cloud spend, forecasts and cost-saving recommendations from the latest FinOps assessments.
            {data.demo_data && <DemoBadge />}
          </span>
        }
      />

      {noData && (
        <div className="mb-6">
          <EmptyState title="No cost data yet">
            Connect an AWS account with the FinOps module and run an assessment to see spend and recommendations.
          </EmptyState>
        </div>
      )}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatTile label="Month to date" value={formatMoney(data.month_to_date)} hint="Current calendar month" />
        <StatTile
          label="Forecast month end"
          value={data.forecast_month_end == null ? "—" : formatMoney(data.forecast_month_end)}
          hint={data.forecast_month_end == null ? "No forecast available" : "Provider forecast"}
        />
        <StatTile
          label="Last complete month"
          value={lastComplete ? formatMoney(lastComplete.amount) : "—"}
          hint={data.last_complete_month ? monthLabel(data.last_complete_month, true) : "No complete month yet"}
        />
        <StatTile
          label="Potential savings"
          value={formatMoney(data.potential_monthly_savings)}
          hint={`per month · ${data.recommendations.length} open recommendation${data.recommendations.length === 1 ? "" : "s"}`}
        />
      </div>

      <section className="card mt-6 p-5">
        <h2 className="font-semibold">Monthly spend</h2>
        <ColumnChart
          data={chart}
          format={(v) => formatMoney(v)}
          caption={`Total monthly spend (${data.currency}); the current month is month to date.`}
          empty="No monthly cost data yet."
        />
      </section>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <section className="card p-5">
          <h2 className="font-semibold">
            Spend by service {data.last_complete_month && <span className="font-normal text-ink-2">· {monthLabel(data.last_complete_month, true)}</span>}
          </h2>
          {data.by_service.length === 0 ? (
            <p className="mt-3 text-sm text-ink-2">No complete month of cost data yet.</p>
          ) : (
            <table className="mt-3 w-full text-sm">
              <thead className="sr-only">
                <tr>
                  <th scope="col">Service</th>
                  <th scope="col">Share</th>
                  <th scope="col">Amount</th>
                </tr>
              </thead>
              <tbody>
                {data.by_service.map((s) => (
                  <tr key={s.service} className="border-t border-hair">
                    <td className="py-1.5 pr-3">{s.service}</td>
                    <td className="w-2/5 py-1.5 pr-3" aria-hidden="true">
                      <div className="h-2 rounded-r" style={{ width: `${maxService ? (s.amount / maxService) * 100 : 0}%`, background: BAR, minWidth: 2 }} />
                    </td>
                    <td className="py-1.5 text-right tabular">{formatMoney(s.amount)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>

        <Budgets
          budgets={data.budgets}
          accounts={accounts}
          accountName={accountName}
          canWrite={canWrite}
          onChanged={load}
        />
      </div>

      <section className="card mt-6 overflow-x-auto">
        <div className="border-b border-hair px-5 py-3">
          <h2 className="font-semibold">Recommendations</h2>
          <p className="mt-1 text-sm text-ink-2">
            CloudGuard never stops, deletes or resizes resources; each recommendation requires your approval and is carried out by your team.
          </p>
        </div>
        {data.recommendations.length === 0 ? (
          <p className="px-5 py-4 text-sm text-ink-2">No open cost recommendations.</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-ink-2">
              <tr>
                <th scope="col" className="px-5 py-2 font-medium">Rule</th>
                <th scope="col" className="px-3 py-2 font-medium">Recommendation</th>
                <th scope="col" className="px-3 py-2 font-medium">Resource</th>
                <th scope="col" className="px-3 py-2 font-medium">Account</th>
                <th scope="col" className="px-3 py-2 text-right font-medium">Est. monthly savings</th>
                <th scope="col" className="px-5 py-2 font-medium">Status</th>
              </tr>
            </thead>
            <tbody>
              {data.recommendations.map((r) => (
                <tr key={r.id} className="border-t border-hair align-top">
                  <td className="px-5 py-2 font-mono text-xs">{r.rule_id}</td>
                  <td className="px-3 py-2">
                    {r.title}
                    {r.owner_name && <div className="text-xs text-ink-2">Owner: {r.owner_name}</div>}
                  </td>
                  <td className="break-all px-3 py-2 font-mono text-xs">{r.resource ?? "—"}</td>
                  <td className="px-3 py-2">{scopeById.get(r.id) ?? "—"}</td>
                  <td className="px-3 py-2 text-right tabular">
                    {r.estimated_monthly_savings == null ? "—" : formatMoney(r.estimated_monthly_savings)}
                  </td>
                  <td className="px-5 py-2">
                    <Pill tone={REMEDIATION_STATUS_META[r.status]?.tone ?? "neutral"}>{REMEDIATION_STATUS_META[r.status]?.label ?? r.status}</Pill>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="border-t border-hair px-5 py-3 text-xs text-ink-2">
          {data.notes.map((n) => (
            <p key={n}>{n}</p>
          ))}
          <p className="mt-1">
            Track owners and due dates in the{" "}
            <Link href="/remediation" className="text-brand hover:underline">
              remediation tracker
            </Link>
            .
          </p>
        </div>
      </section>
    </>
  );
}

function Budgets({
  budgets,
  accounts,
  accountName,
  canWrite,
  onChanged,
}: {
  budgets: BudgetStatus[];
  accounts: AccountLite[];
  accountName: Map<string, string>;
  canWrite: boolean;
  onChanged: () => void;
}) {
  const [form, setForm] = useState({ name: "", account_id: "", monthly_limit: "", alert_threshold_pct: "80" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const create = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setError(null);
    const limit = Number(form.monthly_limit);
    const threshold = Number(form.alert_threshold_pct);
    if (!form.name.trim()) return setError("Enter a budget name.");
    if (!(limit > 0)) return setError("The monthly limit must be greater than zero.");
    if (!(threshold >= 1 && threshold <= 200)) return setError("The alert threshold must be between 1 and 200%.");
    const body: BudgetIn = { name: form.name.trim(), account_id: form.account_id || null, monthly_limit: limit, alert_threshold_pct: threshold };
    setBusy(true);
    try {
      await post<Budget>("/finops/budgets", body);
      setForm({ name: "", account_id: "", monthly_limit: "", alert_threshold_pct: "80" });
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const remove = async (b: BudgetStatus) => {
    if (!window.confirm(`Delete budget "${b.name}"?`)) return;
    setError(null);
    try {
      await del(`/finops/budgets/${b.id}`);
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <section className="card p-5">
      <h2 className="font-semibold">Budgets</h2>
      {budgets.length === 0 ? (
        <p className="mt-3 text-sm text-ink-2">No budgets yet.</p>
      ) : (
        <ul className="mt-3 space-y-4">
          {budgets.map((b) => {
            const usedPct = b.monthly_limit ? Math.round((100 * b.month_to_date) / b.monthly_limit) : null;
            const state =
              b.forecast_pct == null ? null : b.forecast_pct >= 100 ? "Forecast over budget" : b.forecast_pct >= b.alert_threshold_pct ? "Forecast above alert threshold" : null;
            return (
              <li key={b.id}>
                <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
                  <span className="font-medium">
                    {b.name}{" "}
                    <span className="font-normal text-ink-2">· {b.account_id ? (accountName.get(b.account_id) ?? "Account") : "All accounts"}</span>
                  </span>
                  <span className="tabular">
                    {formatMoney(b.month_to_date)} of {formatMoney(b.monthly_limit)}
                    {usedPct != null && <span className="text-ink-2"> ({usedPct}%)</span>}
                  </span>
                </div>
                <div className="mt-1.5">
                  <Meter
                    value={b.month_to_date}
                    max={b.monthly_limit}
                    warnAt={(b.monthly_limit * b.alert_threshold_pct) / 100}
                    critAt={b.monthly_limit}
                    label={`${b.name}: month to date against budget`}
                  />
                </div>
                <div className="mt-1 flex flex-wrap items-center justify-between gap-2 text-xs text-ink-2">
                  <span className="inline-flex items-center gap-2">
                    Forecast {formatMoney(b.forecast)}
                    {b.forecast_pct != null && ` (${b.forecast_pct}%)`} · alert at {b.alert_threshold_pct}%
                    {state && <Pill tone={b.forecast_pct != null && b.forecast_pct >= 100 ? "critical" : "warning"}>{state}</Pill>}
                  </span>
                  {canWrite && (
                    <button className="text-[#b42318] hover:underline" onClick={() => remove(b)}>
                      Delete<span className="sr-only"> budget {b.name}</span>
                    </button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {canWrite && (
        <form className="mt-5 grid gap-3 border-t border-hair pt-4 sm:grid-cols-2" onSubmit={create}>
          <h3 className="text-sm font-semibold sm:col-span-2">Add a budget</h3>
          <div>
            <label className="label" htmlFor="b-name">
              Name
            </label>
            <input id="b-name" className="input" maxLength={200} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </div>
          <div>
            <label className="label" htmlFor="b-account">
              Account
            </label>
            <select id="b-account" className="input" value={form.account_id} onChange={(e) => setForm({ ...form, account_id: e.target.value })}>
              <option value="">All accounts</option>
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="label" htmlFor="b-limit">
              Monthly limit (USD)
            </label>
            <input
              id="b-limit"
              className="input"
              type="number"
              min={1}
              step="any"
              value={form.monthly_limit}
              onChange={(e) => setForm({ ...form, monthly_limit: e.target.value })}
            />
          </div>
          <div>
            <label className="label" htmlFor="b-threshold">
              Alert threshold (%)
            </label>
            <input
              id="b-threshold"
              className="input"
              type="number"
              min={1}
              max={200}
              value={form.alert_threshold_pct}
              onChange={(e) => setForm({ ...form, alert_threshold_pct: e.target.value })}
            />
          </div>
          <div className="sm:col-span-2">
            <ErrorBox message={error} />
          </div>
          <div className="sm:col-span-2">
            <button className="btn-primary" type="submit" disabled={busy}>
              {busy ? "Saving…" : "Add budget"}
            </button>
          </div>
        </form>
      )}
      {!canWrite && <ErrorBox message={error} />}
    </section>
  );
}
