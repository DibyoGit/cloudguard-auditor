"use client";

import { Fragment, useCallback, useEffect, useState } from "react";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { SeverityBadge, SeverityCountsRow } from "@/components/common/SeverityBadge";
import { DemoBadge, Pill, StatTile } from "@/components/common/Stat";
import { api, patch } from "@/lib/api";
import { MODULE_LABEL, SEVERITY_STYLE, formatDate, formatDay, formatMoney } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import type { Module, Severity } from "@/types";
import {
  MANUAL_REMEDIATION_STATUSES,
  REMEDIATION_STATUS_META,
  type Member,
  type RemediationItem,
  type RemediationStatus,
  type RemediationSummary,
  type RemediationUpdate,
} from "@/types/modules";

const STATUS_FILTERS: { value: string; label: string }[] = [
  { value: "open", label: "Open and in progress" },
  { value: "all", label: "All" },
  ...(Object.keys(REMEDIATION_STATUS_META) as RemediationStatus[]).map((s) => ({ value: s, label: REMEDIATION_STATUS_META[s].label })),
];
const ALL_MODULES: Module[] = ["cspm", "devsecops", "compliance", "finops", "cloudops"];
const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

export default function RemediationPage() {
  const { me } = useMe();
  const canWrite = me != null && me.role !== "VIEWER";
  const [status, setStatus] = useState("open");
  const [module, setModule] = useState("");
  const [severity, setSeverity] = useState("");
  const [overdue, setOverdue] = useState(false);
  const [search, setSearch] = useState("");
  const [q, setQ] = useState("");
  const [items, setItems] = useState<RemediationItem[] | null>(null);
  const [summary, setSummary] = useState<RemediationSummary | null>(null);
  const [members, setMembers] = useState<Member[]>([]);
  const [editing, setEditing] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadSummary = useCallback(() => {
    api<RemediationSummary>("/remediations/summary").then(setSummary, (e: Error) => setError(e.message));
  }, []);

  const loadItems = useCallback(() => {
    const qs = new URLSearchParams({ status });
    if (module) qs.set("module", module);
    if (severity) qs.set("severity", severity);
    if (overdue) qs.set("overdue", "true");
    if (q) qs.set("q", q);
    setItems(null);
    api<RemediationItem[]>(`/remediations?${qs.toString()}`).then(setItems, (e: Error) => setError(e.message));
  }, [status, module, severity, overdue, q]);

  useEffect(() => {
    loadSummary();
    api<Member[]>("/members").then(setMembers, () => setMembers([]));
  }, [loadSummary]);

  useEffect(() => {
    loadItems();
  }, [loadItems]);

  // Debounced free-text search.
  useEffect(() => {
    const t = setTimeout(() => setQ(search.trim()), 300);
    return () => clearTimeout(t);
  }, [search]);

  const onSaved = (updated: RemediationItem) => {
    setItems((rows) => rows?.map((r) => (r.id === updated.id ? updated : r)) ?? rows);
    setEditing(null);
    loadSummary();
  };

  const modules = me?.modules?.length ? ALL_MODULES.filter((m) => me.modules.includes(m)) : ALL_MODULES;

  return (
    <>
      <PageHeader
        title="Remediation"
        subtitle={
          <span className="inline-flex flex-wrap items-center gap-2">
            Outstanding actions from every module, with owners and due dates.
            {me?.organization.is_demo && <DemoBadge />}
          </span>
        }
      />

      <ErrorBox message={error} />

      {summary && (
        <>
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <StatTile label="Open actions" value={summary.open} />
            <StatTile label="Overdue" value={summary.overdue} valueClass={summary.overdue > 0 ? "text-[#b42318]" : ""} />
            <StatTile label="Unassigned critical / high" value={summary.unassigned_critical_high} />
            <StatTile label="Open savings" value={formatMoney(summary.open_savings)} hint="Estimated, per month" />
          </div>
          <div className="card mt-4 p-4">
            <div className="mb-2 text-sm text-ink-2">Open actions by severity</div>
            <SeverityCountsRow
              compact
              counts={{
                CRITICAL: summary.by_severity.CRITICAL ?? 0,
                HIGH: summary.by_severity.HIGH ?? 0,
                MEDIUM: summary.by_severity.MEDIUM ?? 0,
                LOW: summary.by_severity.LOW ?? 0,
                INFO: 0,
              }}
            />
          </div>
        </>
      )}

      <div className="card mt-6 flex flex-wrap items-end gap-4 p-4">
        <div>
          <label className="label" htmlFor="f-status">
            Status
          </label>
          <select id="f-status" className="input" value={status} onChange={(e) => setStatus(e.target.value)}>
            {STATUS_FILTERS.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="label" htmlFor="f-module">
            Module
          </label>
          <select id="f-module" className="input" value={module} onChange={(e) => setModule(e.target.value)}>
            <option value="">All modules</option>
            {modules.map((m) => (
              <option key={m} value={m}>
                {MODULE_LABEL[m]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="label" htmlFor="f-severity">
            Severity
          </label>
          <select id="f-severity" className="input" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {SEVERITY_STYLE[s].label}
              </option>
            ))}
          </select>
        </div>
        <div className="min-w-56 flex-1">
          <label className="label" htmlFor="f-q">
            Search title or resource
          </label>
          <input id="f-q" className="input" type="search" maxLength={200} value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        <label className="flex items-center gap-2 pb-2 text-sm">
          <input type="checkbox" checked={overdue} onChange={(e) => setOverdue(e.target.checked)} />
          Overdue only
        </label>
      </div>

      <p className="mt-3 text-xs text-ink-2">
        <strong>Resolved</strong> is set automatically when a re-assessment no longer reports the issue; it cannot be chosen by hand. Marking an
        item as risk accepted or false positive also updates the underlying finding.
        {!canWrite && " Viewers can see actions but cannot edit them."}
      </p>

      <div className="mt-3">
        {items == null ? (
          <Spinner />
        ) : items.length === 0 ? (
          <EmptyState title="No remediation actions match these filters" />
        ) : (
          <div className="card overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="text-left text-ink-2">
                <tr>
                  <th scope="col" className="px-4 py-2 font-medium">Severity</th>
                  <th scope="col" className="px-3 py-2 font-medium">Action</th>
                  <th scope="col" className="px-3 py-2 font-medium">Scope</th>
                  <th scope="col" className="px-3 py-2 font-medium">Module</th>
                  <th scope="col" className="px-3 py-2 font-medium">Owner</th>
                  <th scope="col" className="px-3 py-2 font-medium">Due</th>
                  <th scope="col" className="px-3 py-2 font-medium">Status</th>
                  <th scope="col" className="px-3 py-2 font-medium">First / last seen</th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">Savings / mo</th>
                  {canWrite && (
                    <th scope="col" className="px-4 py-2 font-medium">
                      <span className="sr-only">Edit</span>
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {items.map((r) => (
                  <Fragment key={r.id}>
                    <tr className={`border-t border-hair align-top ${r.overdue ? "bg-[#fdf3f3]" : ""}`}>
                      <td className="px-4 py-2">
                        <SeverityBadge severity={r.severity} />
                      </td>
                      <td className="px-3 py-2">
                        <div>{r.title}</div>
                        <div className="font-mono text-xs text-ink-2">{r.rule_id}</div>
                        {r.resource && <div className="break-all font-mono text-xs text-ink-2">{r.resource}</div>}
                      </td>
                      <td className="px-3 py-2">{r.scope_name ?? "—"}</td>
                      <td className="px-3 py-2">{MODULE_LABEL[r.module] ?? r.module}</td>
                      <td className="px-3 py-2">{r.owner_name ?? <span className="text-ink-2">Unassigned</span>}</td>
                      <td className="whitespace-nowrap px-3 py-2">
                        {formatDayOrDash(r.due_date)}
                        {r.overdue && (
                          <div>
                            <Pill tone="critical">Overdue</Pill>
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <Pill tone={REMEDIATION_STATUS_META[r.status]?.tone ?? "neutral"}>{REMEDIATION_STATUS_META[r.status]?.label ?? r.status}</Pill>
                        {r.resolved_at && <div className="mt-1 text-xs text-ink-2">{formatDate(r.resolved_at)}</div>}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 text-xs">
                        <div>{formatDayOrDash(r.first_seen_at)}</div>
                        <div className="text-ink-2">{formatDayOrDash(r.last_seen_at)}</div>
                      </td>
                      <td className="px-3 py-2 text-right tabular">
                        {r.estimated_monthly_savings == null ? "—" : formatMoney(r.estimated_monthly_savings)}
                      </td>
                      {canWrite && (
                        <td className="px-4 py-2 text-right">
                          <button
                            className="text-brand hover:underline"
                            aria-expanded={editing === r.id}
                            onClick={() => setEditing(editing === r.id ? null : r.id)}
                          >
                            {editing === r.id ? "Close" : "Edit"}
                            <span className="sr-only"> {r.title}</span>
                          </button>
                        </td>
                      )}
                    </tr>
                    {canWrite && editing === r.id && (
                      <tr className="border-t border-hair bg-neutral-50">
                        <td colSpan={10} className="px-4 py-4">
                          <EditRow item={r} members={members} onSaved={onSaved} onCancel={() => setEditing(null)} />
                        </td>
                      </tr>
                    )}
                    {r.notes && editing !== r.id ? (
                      <tr className={r.overdue ? "bg-[#fdf3f3]" : ""}>
                        <td />
                        <td colSpan={canWrite ? 9 : 8} className="px-3 pb-2 text-xs text-ink-2">
                          Notes: {r.notes}
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

function formatDayOrDash(iso: string | null): string {
  if (!iso) return "—";
  // Date-only values (due dates) are calendar days: avoid a time-zone shift.
  return iso.length === 10 ? formatDay(`${iso}T00:00:00`) : formatDay(iso);
}

function EditRow({
  item,
  members,
  onSaved,
  onCancel,
}: {
  item: RemediationItem;
  members: Member[];
  onSaved: (r: RemediationItem) => void;
  onCancel: () => void;
}) {
  const [status, setStatus] = useState<RemediationStatus>(item.status);
  const [ownerId, setOwnerId] = useState(item.owner_id ?? "");
  const [due, setDue] = useState(item.due_date ?? "");
  const [notes, setNotes] = useState(item.notes ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const idp = `edit-${item.id}`;

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setError(null);
    const body: RemediationUpdate = {};
    if (status !== item.status) body.status = status;
    if ((ownerId || null) !== item.owner_id) body.owner_id = ownerId || null;
    if ((due || null) !== item.due_date) body.due_date = due || null;
    if ((notes.trim() || null) !== item.notes) body.notes = notes.trim() || null;
    if (Object.keys(body).length === 0) return onCancel();
    setBusy(true);
    try {
      onSaved(await patch<RemediationItem>(`/remediations/${item.id}`, body));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  // RESOLVED cannot be set by hand; keep it visible as the current value only.
  const statusOptions = item.status === "RESOLVED" ? (["RESOLVED", ...MANUAL_REMEDIATION_STATUSES] as RemediationStatus[]) : MANUAL_REMEDIATION_STATUSES;

  return (
    <form className="grid gap-4 md:grid-cols-4" onSubmit={submit} aria-label={`Edit ${item.title}`}>
      <div>
        <label className="label" htmlFor={`${idp}-status`}>
          Status
        </label>
        <select id={`${idp}-status`} className="input" value={status} onChange={(e) => setStatus(e.target.value as RemediationStatus)}>
          {statusOptions.map((s) => (
            <option key={s} value={s} disabled={s === "RESOLVED"}>
              {REMEDIATION_STATUS_META[s].label}
              {s === "RESOLVED" ? " (automatic)" : ""}
            </option>
          ))}
        </select>
      </div>
      <div>
        <label className="label" htmlFor={`${idp}-owner`}>
          Owner
        </label>
        <select id={`${idp}-owner`} className="input" value={ownerId} onChange={(e) => setOwnerId(e.target.value)}>
          <option value="">{item.owner_name && !item.owner_id ? `${item.owner_name} (not a member)` : "Unassigned"}</option>
          {members.map((m) => (
            <option key={m.user_id} value={m.user_id}>
              {m.full_name ? `${m.full_name} (${m.email})` : m.email}
            </option>
          ))}
        </select>
      </div>
      <div>
        <label className="label" htmlFor={`${idp}-due`}>
          Due date
        </label>
        <input id={`${idp}-due`} className="input" type="date" value={due} onChange={(e) => setDue(e.target.value)} />
      </div>
      <div className="md:col-span-4">
        <label className="label" htmlFor={`${idp}-notes`}>
          Notes
        </label>
        <textarea id={`${idp}-notes`} className="input" rows={3} maxLength={5000} value={notes} onChange={(e) => setNotes(e.target.value)} />
      </div>
      <div className="md:col-span-4">
        <ErrorBox message={error} />
      </div>
      <div className="flex gap-2 md:col-span-4">
        <button className="btn-primary" type="submit" disabled={busy}>
          {busy ? "Saving…" : "Save"}
        </button>
        <button className="btn-secondary" type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
