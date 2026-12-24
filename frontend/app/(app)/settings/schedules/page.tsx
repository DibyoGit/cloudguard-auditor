"use client";

import { useCallback, useEffect, useState } from "react";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { Pill } from "@/components/common/Stat";
import { api, ApiError, del, patch, post } from "@/lib/api";
import { formatDate, humanize } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import type { AccountChoice, Frequency, Schedule } from "@/types/account";

const FREQUENCIES: Frequency[] = ["DAILY", "WEEKLY", "MONTHLY"];

function errorMessage(err: unknown): string {
  if (err instanceof ApiError && err.status === 402) return `Not included in your package: ${err.message}`;
  return (err as Error).message;
}

function parseRecipients(raw: FormDataEntryValue | null): string[] {
  return String(raw ?? "")
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export default function SchedulesPage() {
  const { me } = useMe();
  const [schedules, setSchedules] = useState<Schedule[] | null>(null);
  const [accounts, setAccounts] = useState<AccountChoice[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setSchedules(await api<Schedule[]>("/schedules"));
    } catch (err) {
      setError(errorMessage(err));
    }
  }, []);

  useEffect(() => {
    void load();
    api<AccountChoice[]>("/accounts").then(setAccounts, () => setAccounts([]));
  }, [load]);

  if (!me) return <Spinner />;
  const isAdmin = me.role === "OWNER" || me.role === "ADMIN";
  const features = me.package.features;
  const assessmentsIncluded = !!features.scheduled_assessments;
  const allowed = (Array.isArray(features.schedule_frequencies) ? features.schedule_frequencies : []) as Frequency[];
  const reportsIncluded = !!features.executive_reports;
  const accountName = (id: string | null) => accounts.find((a) => a.id === id)?.name ?? "Removed account";

  async function update(s: Schedule, body: Partial<Pick<Schedule, "enabled" | "frequency" | "recipients">>) {
    setError(null);
    try {
      const updated = await patch<Schedule>(`/schedules/${s.id}`, body);
      setSchedules((list) => list?.map((x) => (x.id === s.id ? updated : x)) ?? null);
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function remove(s: Schedule) {
    if (!confirm("Delete this schedule?")) return;
    setError(null);
    try {
      await del(`/schedules/${s.id}`);
      await load();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function editRecipients(s: Schedule) {
    const raw = prompt("Recipients (comma-separated e-mail addresses, up to 20):", s.recipients.join(", "));
    if (raw === null) return;
    await update(s, { recipients: parseRecipients(raw) });
  }

  return (
    <>
      <PageHeader title="Schedules" subtitle="Recurring assessments of your cloud accounts and the monthly executive report." />
      <div className="space-y-8">
        <ErrorBox message={error} />
        <section className="card p-5" aria-labelledby="sched-list">
          <h2 id="sched-list" className="font-semibold">Active schedules</h2>
          <div className="mt-4">
            {!schedules ? (
              <Spinner />
            ) : schedules.length === 0 ? (
              <p className="text-sm text-ink-2">Nothing is scheduled yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="border-b border-hair text-left text-ink-2">
                    <tr>
                      <th className="py-2 font-medium">What</th>
                      <th className="py-2 font-medium">Frequency</th>
                      <th className="py-2 font-medium">Recipients</th>
                      <th className="py-2 font-medium">Next run</th>
                      <th className="py-2 font-medium">Last run</th>
                      <th className="py-2 font-medium">Enabled</th>
                      <th className="py-2" />
                    </tr>
                  </thead>
                  <tbody>
                    {schedules.map((s) => {
                      const isReport = s.kind === "EXECUTIVE_REPORT";
                      return (
                        <tr key={s.id} className="border-b border-hair last:border-0 align-top">
                          <td className="py-2">
                            <div className="font-medium">{isReport ? "Executive report" : "Assessment"}</div>
                            {!isReport && <div className="text-xs text-ink-2">{accountName(s.account_id)}</div>}
                          </td>
                          <td className="py-2">
                            {isAdmin && !isReport ? (
                              <select
                                aria-label="Frequency"
                                className="input w-auto py-1"
                                value={s.frequency}
                                onChange={(e) => update(s, { frequency: e.target.value as Frequency })}
                              >
                                {FREQUENCIES.filter((f) => allowed.includes(f) || f === s.frequency).map((f) => (
                                  <option key={f} value={f}>{humanize(f)}</option>
                                ))}
                              </select>
                            ) : (
                              humanize(s.frequency)
                            )}
                          </td>
                          <td className="py-2 text-ink-2">
                            <div className="max-w-56 break-words">{s.recipients.length ? s.recipients.join(", ") : "—"}</div>
                            {isAdmin && (
                              <button type="button" className="text-xs text-brand hover:underline" onClick={() => editRecipients(s)}>
                                Edit
                              </button>
                            )}
                          </td>
                          <td className="py-2 text-ink-2">{s.enabled ? formatDate(s.next_run_at) : "Paused"}</td>
                          <td className="py-2 text-ink-2">
                            {s.last_run_at ? formatDate(s.last_run_at) : "Never"}
                            {s.last_status && (
                              <div>
                                <Pill tone={/fail|error/i.test(s.last_status) ? "critical" : "neutral"}>{humanize(s.last_status)}</Pill>
                              </div>
                            )}
                          </td>
                          <td className="py-2">
                            <input
                              type="checkbox"
                              aria-label={s.enabled ? "Pause schedule" : "Resume schedule"}
                              checked={s.enabled}
                              disabled={!isAdmin}
                              onChange={(e) => update(s, { enabled: e.target.checked })}
                            />
                          </td>
                          <td className="py-2 text-right">
                            {isAdmin && (
                              <button type="button" className="text-[#b42318] hover:underline" onClick={() => remove(s)}>Delete</button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>

        {!isAdmin ? (
          <p className="text-sm text-ink-2">Only owners and admins can create or change schedules.</p>
        ) : (
          <>
            <NewAssessment accounts={accounts} allowed={allowed} included={assessmentsIncluded} onCreated={load} onError={setError} />
            <NewReport included={reportsIncluded} defaultRecipient={me.email} onCreated={load} onError={setError} />
          </>
        )}
      </div>
    </>
  );
}

function NewAssessment({
  accounts,
  allowed,
  included,
  onCreated,
  onError,
}: {
  accounts: AccountChoice[];
  allowed: Frequency[];
  included: boolean;
  onCreated: () => Promise<void>;
  onError: (m: string | null) => void;
}) {
  const [busy, setBusy] = useState(false);
  const schedulable = accounts.filter((a) => a.integration_mode !== "COLLECTOR");
  const collectors = accounts.filter((a) => a.integration_mode === "COLLECTOR");

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formEl = e.currentTarget;
    const form = new FormData(formEl);
    onError(null);
    setBusy(true);
    try {
      await post("/schedules", {
        kind: "ASSESSMENT",
        account_id: form.get("account_id"),
        frequency: form.get("frequency"),
        recipients: parseRecipients(form.get("recipients")),
      });
      formEl.reset();
      await onCreated();
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card p-5" aria-labelledby="new-assessment">
      <h2 id="new-assessment" className="font-semibold">Schedule an assessment</h2>
      <p className="mt-1 text-sm text-ink-2">
        CloudGuard re-assesses the account automatically and records the result in history and remediation tracking.
      </p>
      {!included || allowed.length === 0 ? (
        <p className="mt-4 rounded-lg bg-neutral-50 p-3 text-sm text-ink-2">
          Scheduled assessments are not included in your package. Ask your CloudGuard administrator to upgrade it.
        </p>
      ) : schedulable.length === 0 && collectors.length === 0 ? (
        <div className="mt-4">
          <EmptyState title="No cloud accounts connected">Connect an account under Cloud security first.</EmptyState>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="mt-4 grid gap-4 md:grid-cols-3">
          <div>
            <label className="label" htmlFor="account_id">Account</label>
            <select id="account_id" name="account_id" required className="input" defaultValue="">
              <option value="" disabled>Choose an account…</option>
              {schedulable.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                  {a.environment ? ` (${a.environment})` : ""}
                  {a.integration_mode === "DEMO" ? " (demo)" : ""}
                </option>
              ))}
              {collectors.map((a) => (
                <option key={a.id} value={a.id} disabled>
                  {a.name} — collector, schedule in your CI
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="label" htmlFor="frequency">Frequency</label>
            <select id="frequency" name="frequency" required className="input" defaultValue={allowed.includes("WEEKLY") ? "WEEKLY" : allowed[0]}>
              {FREQUENCIES.map((f) => (
                <option key={f} value={f} disabled={!allowed.includes(f)}>
                  {humanize(f)}
                  {allowed.includes(f) ? "" : " (not in your package)"}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="label" htmlFor="assess-recipients">Notify (optional)</label>
            <input id="assess-recipients" name="recipients" className="input" placeholder="sec@company.com, cto@company.com" autoComplete="off" />
          </div>
          {collectors.length > 0 && (
            <p className="text-xs text-ink-2 md:col-span-3">
              Accounts connected with the collector are assessed from inside your own environment, so CloudGuard cannot start them.
              Schedule them in your CI instead, for example a weekly pipeline that runs <code className="font-mono">cloudguard collect</code>.
            </p>
          )}
          <div className="md:col-span-3">
            <button type="submit" disabled={busy || schedulable.length === 0} className="btn-primary">
              {busy ? "Saving…" : "Create schedule"}
            </button>
          </div>
        </form>
      )}
    </section>
  );
}

function NewReport({
  included,
  defaultRecipient,
  onCreated,
  onError,
}: {
  included: boolean;
  defaultRecipient: string;
  onCreated: () => Promise<void>;
  onError: (m: string | null) => void;
}) {
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const recipients = parseRecipients(new FormData(e.currentTarget).get("recipients"));
    onError(null);
    setBusy(true);
    try {
      await post("/schedules", { kind: "EXECUTIVE_REPORT", frequency: "MONTHLY", recipients });
      await onCreated();
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card p-5" aria-labelledby="new-report">
      <h2 id="new-report" className="font-semibold">Monthly executive report</h2>
      <p className="mt-1 text-sm text-ink-2">
        A short PDF for the CTO or founder: posture score and trend, open critical risks, what was fixed and potential savings. Generated
        on the first day of each month for the previous month and e-mailed to the recipients.
      </p>
      {!included ? (
        <p className="mt-4 rounded-lg bg-neutral-50 p-3 text-sm text-ink-2">
          Executive reports are not included in your package. Ask your CloudGuard administrator to upgrade it.
        </p>
      ) : (
        <form onSubmit={onSubmit} className="mt-4 flex flex-wrap items-end gap-3">
          <div className="min-w-72 flex-1">
            <label className="label" htmlFor="report-recipients">Recipients</label>
            <input
              id="report-recipients"
              name="recipients"
              required
              defaultValue={defaultRecipient}
              className="input"
              autoComplete="off"
              aria-describedby="report-recipients-help"
            />
            <p id="report-recipients-help" className="mt-1 text-xs text-ink-2">Comma-separated e-mail addresses, up to 20.</p>
          </div>
          <button type="submit" disabled={busy} className="btn-primary">{busy ? "Saving…" : "Schedule monthly report"}</button>
        </form>
      )}
    </section>
  );
}
