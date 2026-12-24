"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { Pill, StatTile } from "@/components/common/Stat";
import { api, ApiError, patch, post, put, setActiveOrg } from "@/lib/api";
import { formatDate, formatDay, formatMoney, humanize, MODULE_LABEL, scoreColor } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import type { Module } from "@/types";
import type {
  AdminAssessment,
  AdminStats,
  AdminTenant,
  AdminUser,
  AuditEvent,
  Frequency,
  OrgStatus,
  OutboxMessage,
  PackageInfo,
} from "@/types/account";
import { AuditTable } from "../settings/audit/AuditTable";

type Tab = "overview" | "tenants" | "packages" | "users" | "activity" | "outbox";
const TABS: [Tab, string][] = [
  ["overview", "Overview"],
  ["tenants", "Tenants"],
  ["packages", "Packages"],
  ["users", "Users"],
  ["activity", "Audit log"],
  ["outbox", "E-mail outbox"],
];
const STATUSES: OrgStatus[] = ["TRIAL", "ACTIVE", "SUSPENDED"];
const ALL_MODULES = Object.keys(MODULE_LABEL) as Module[];
const FREQUENCIES: Frequency[] = ["DAILY", "WEEKLY", "MONTHLY"];
const LIMIT_KEYS: [string, string][] = [
  ["scans_per_month", "Assessments / month"],
  ["max_members", "Users"],
  ["max_cloud_accounts", "Cloud accounts"],
  ["max_clusters", "Kubernetes clusters"],
  ["max_projects", "DevSecOps projects"],
  ["retention_days", "Retention (days)"],
];
const BOOL_FEATURES: [string, string][] = [
  ["pdf_reports", "PDF reports"],
  ["scan_history", "Assessment history"],
  ["white_label", "White-label reports"],
  ["scheduled_assessments", "Scheduled assessments"],
  ["executive_reports", "Executive reports"],
  ["extended_reporting", "Extended reporting"],
];

const errMsg = (e: unknown) => (e as Error).message;

export default function AdminPage() {
  const { me } = useMe();
  const [stats, setStats] = useState<AdminStats | null>(null);
  const [gate, setGate] = useState<"ok" | "notfound" | "mfa" | "error" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [packages, setPackages] = useState<PackageInfo[]>([]);
  const [tenants, setTenants] = useState<AdminTenant[] | null>(null);

  const loadPackages = useCallback(() => api<PackageInfo[]>("/admin/packages").then(setPackages, (e) => setError(errMsg(e))), []);
  const loadTenants = useCallback(() => api<AdminTenant[]>("/admin/tenants").then(setTenants, (e) => setError(errMsg(e))), []);
  const loadStats = useCallback(() => api<AdminStats>("/admin/stats").then(setStats, (e) => setError(errMsg(e))), []);

  useEffect(() => {
    if (!me) return;
    if (!me.is_platform_admin) {
      setGate("notfound");
      return;
    }
    api<AdminStats>("/admin/stats").then(
      (s) => {
        setStats(s);
        setGate("ok");
        void loadPackages();
        void loadTenants();
      },
      (e) => {
        if (e instanceof ApiError && e.status === 404) setGate("notfound");
        else if (e instanceof ApiError && e.status === 403) setGate("mfa");
        else {
          setError(errMsg(e));
          setGate("error");
        }
      },
    );
  }, [me, loadPackages, loadTenants]);

  const orgName = useCallback((id: string | null | undefined) => (id ? (tenants?.find((t) => t.id === id)?.name ?? id.slice(0, 8)) : "Platform"), [tenants]);

  if (!me || gate === null) return <Spinner />;
  if (gate === "notfound") {
    return <EmptyState title="Not found">The page you are looking for does not exist.</EmptyState>;
  }
  if (gate === "mfa") {
    return (
      <EmptyState title="Two-factor authentication required">
        Platform administration requires two-factor authentication.{" "}
        <Link href="/settings/security" className="text-brand hover:underline">Set it up</Link>.
      </EmptyState>
    );
  }
  if (gate === "error") return <ErrorBox message={error} />;

  return (
    <>
      <PageHeader
        title="Platform administration"
        subtitle="CloudGuard operator console. Every change here is written to the audit log; tenant data is visible only as metadata."
      />
      <div className="mb-6 flex flex-wrap gap-1 border-b border-hair" role="tablist" aria-label="Admin sections">
        {TABS.map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={tab === key}
            onClick={() => setTab(key)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === key ? "border-brand font-medium text-ink" : "border-transparent text-ink-2 hover:text-ink"}`}
          >
            {label}
          </button>
        ))}
      </div>
      <div className="space-y-4">
        <ErrorBox message={error} />
        {tab === "overview" && stats && <Overview stats={stats} />}
        {tab === "tenants" && (
          <Tenants
            tenants={tenants}
            packages={packages}
            reload={async () => {
              await Promise.all([loadTenants(), loadStats()]);
            }}
          />
        )}
        {tab === "packages" && <Packages packages={packages} reload={loadPackages} />}
        {tab === "users" && <Users selfId={me.id} />}
        {tab === "activity" && <Activity tenants={tenants ?? []} orgName={orgName} />}
        {tab === "outbox" && <Outbox orgName={orgName} />}
      </div>
    </>
  );
}

// --- overview ---------------------------------------------------------------------------
function Overview({ stats }: { stats: AdminStats }) {
  const [assessments, setAssessments] = useState<AdminAssessment[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api<AdminAssessment[]>("/admin/assessments?limit=50").then(setAssessments, (e) => setError(errMsg(e)));
  }, []);

  return (
    <div className="space-y-6">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatTile label="Tenants" value={stats.tenants} hint={`${stats.active_tenants} active`} />
        <StatTile label="Users" value={stats.users} />
        <StatTile
          label="Assessments (7 days)"
          value={stats.assessments_7d}
          hint={stats.failed_assessments_7d ? `${stats.failed_assessments_7d} failed` : "none failed"}
        />
        <StatTile label="List-price MRR" value={formatMoney(stats.list_price_mrr_usd)} hint={stats.mrr_note} />
      </div>
      <section className="card p-5">
        <h2 className="font-semibold">Tenants by package</h2>
        <dl className="mt-3 flex flex-wrap gap-x-8 gap-y-2 text-sm">
          {Object.entries(stats.tenants_by_plan).map(([plan, n]) => (
            <div key={plan}>
              <dt className="text-ink-2">{humanize(plan)}</dt>
              <dd className="text-lg font-semibold tabular">{n}</dd>
            </div>
          ))}
        </dl>
      </section>
      <section className="card p-5">
        <h2 className="font-semibold">Recent assessments</h2>
        <ErrorBox message={error} />
        {!assessments ? (
          <Spinner />
        ) : assessments.length === 0 ? (
          <p className="mt-3 text-sm text-ink-2">No assessments yet.</p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-hair text-left text-ink-2">
                <tr>
                  <th className="py-2 pr-3 font-medium">When</th>
                  <th className="py-2 pr-3 font-medium">Tenant</th>
                  <th className="py-2 pr-3 font-medium">Module</th>
                  <th className="py-2 pr-3 font-medium">Source</th>
                  <th className="py-2 pr-3 font-medium">Status</th>
                  <th className="py-2 pr-3 text-right font-medium">Score</th>
                  <th className="py-2 pr-3 text-right font-medium">Findings</th>
                </tr>
              </thead>
              <tbody>
                {assessments.map((a) => (
                  <tr key={a.id} className="border-b border-hair last:border-0 align-top">
                    <td className="py-2 pr-3 whitespace-nowrap text-ink-2">{formatDate(a.created_at)}</td>
                    <td className="py-2 pr-3">{a.organization ?? "—"}</td>
                    <td className="py-2 pr-3">{a.module ? MODULE_LABEL[a.module] ?? a.module : "—"}</td>
                    <td className="py-2 pr-3 text-ink-2">{humanize(a.source)}</td>
                    <td className="py-2 pr-3">
                      <Pill tone={a.status === "COMPLETED" ? "good" : a.status === "FAILED" ? "critical" : "neutral"}>{humanize(a.status)}</Pill>
                      {a.error && <div className="mt-1 max-w-xs text-xs text-[#b42318]">{a.error}</div>}
                    </td>
                    <td className={`py-2 pr-3 text-right font-semibold tabular ${scoreColor(a.score)}`}>{a.score ?? "—"}</td>
                    <td className="py-2 pr-3 text-right tabular">{a.findings}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

// --- tenants ----------------------------------------------------------------------------
function Tenants({ tenants, packages, reload }: { tenants: AdminTenant[] | null; packages: PackageInfo[]; reload: () => Promise<void> }) {
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<AdminTenant | null>(null);
  const [busy, setBusy] = useState(false);

  async function update(t: AdminTenant, body: Partial<Pick<AdminTenant, "plan" | "status" | "is_demo" | "require_mfa">>) {
    if (body.status === "SUSPENDED" && !confirm(`Suspend ${t.name}? Its users lose access until it is reactivated.`)) return;
    setError(null);
    try {
      await patch<AdminTenant>(`/admin/tenants/${t.id}`, body);
      await reload();
    } catch (e) {
      setError(errMsg(e));
    }
  }

  async function onCreate(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formEl = e.currentTarget;
    const form = new FormData(formEl);
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const t = await post<AdminTenant>("/admin/tenants", {
        name: String(form.get("name") ?? "").trim(),
        plan: form.get("plan"),
        owner_email: form.get("owner_email"),
        status: form.get("status"),
        is_demo: form.get("is_demo") === "on",
      });
      setNotice(`${t.name} created. An owner invitation was e-mailed to ${t.contact_email}.`);
      formEl.reset();
      await reload();
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  }

  async function grantAccess(t: AdminTenant) {
    if (!confirm(`Add yourself to ${t.name} as an admin? This is visible to the tenant in its member list and audit log.`)) return;
    try {
      const res = await post<{ organization_id: string }>(`/admin/tenants/${t.id}/access`);
      setActiveOrg(res.organization_id);
      window.location.href = "/dashboard";
    } catch (e) {
      setError(errMsg(e));
    }
  }

  async function onDelete(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!deleting) return;
    const confirmName = String(new FormData(e.currentTarget).get("confirm_name") ?? "");
    setBusy(true);
    setError(null);
    try {
      await post(`/admin/tenants/${deleting.id}/delete`, { confirm_name: confirmName });
      setNotice(`${deleting.name} and all its data were deleted.`);
      setDeleting(null);
      await reload();
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <ErrorBox message={error} />
      {notice && <p role="status" className="rounded-lg border border-[#b7dfb9] bg-[#edf7ee] p-3 text-sm">{notice}</p>}

      {deleting && (
        <section className="card border-[#f5c2c2] p-5" aria-labelledby="delete-heading">
          <h2 id="delete-heading" className="font-semibold text-[#b42318]">Delete {deleting.name}</h2>
          <p className="mt-1 text-sm text-ink-2">
            Permanently deletes the tenant, its members&apos; access, accounts, assessments, findings, evidence and files. This cannot be
            undone. Type the tenant name to confirm.
          </p>
          <form onSubmit={onDelete} className="mt-4 flex flex-wrap items-end gap-3">
            <div className="min-w-64 flex-1">
              <label className="label" htmlFor="confirm_name">Tenant name</label>
              <input id="confirm_name" name="confirm_name" required className="input" autoComplete="off" placeholder={deleting.name} />
            </div>
            <button type="submit" disabled={busy} className="btn-primary bg-[#b42318] hover:bg-[#8f1c13]">
              {busy ? "Deleting…" : "Delete permanently"}
            </button>
            <button type="button" className="btn-secondary" onClick={() => setDeleting(null)}>Cancel</button>
          </form>
        </section>
      )}

      <section className="card p-5" aria-labelledby="tenants-heading">
        <h2 id="tenants-heading" className="font-semibold">Tenants</h2>
        {!tenants ? (
          <Spinner />
        ) : tenants.length === 0 ? (
          <p className="mt-3 text-sm text-ink-2">No tenants yet.</p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-hair text-left text-ink-2">
                <tr>
                  <th className="py-2 pr-3 font-medium">Tenant</th>
                  <th className="py-2 pr-3 font-medium">Package</th>
                  <th className="py-2 pr-3 font-medium">Status</th>
                  <th className="py-2 pr-3 font-medium">Demo</th>
                  <th className="py-2 pr-3 font-medium">Require 2FA</th>
                  <th className="py-2 pr-3 font-medium">Usage</th>
                  <th className="py-2 pr-3 font-medium">Last activity</th>
                  <th className="py-2" />
                </tr>
              </thead>
              <tbody>
                {tenants.map((t) => (
                  <tr key={t.id} className="border-b border-hair last:border-0 align-top">
                    <td className="py-2 pr-3">
                      <div className="font-medium">{t.name}</div>
                      <div className="text-xs text-ink-2">{t.contact_email ?? "—"} · since {formatDay(t.created_at)}</div>
                    </td>
                    <td className="py-2 pr-3">
                      <select aria-label={`Package of ${t.name}`} className="input w-auto py-1" value={t.plan} onChange={(e) => update(t, { plan: e.target.value })}>
                        {!packages.some((p) => p.code === t.plan) && <option value={t.plan}>{t.package}</option>}
                        {packages.map((p) => (
                          <option key={p.code} value={p.code}>{p.name}</option>
                        ))}
                      </select>
                    </td>
                    <td className="py-2 pr-3">
                      <select
                        aria-label={`Status of ${t.name}`}
                        className="input w-auto py-1"
                        value={t.status}
                        onChange={(e) => update(t, { status: e.target.value as OrgStatus })}
                      >
                        {STATUSES.map((s) => (
                          <option key={s} value={s}>{humanize(s)}</option>
                        ))}
                      </select>
                    </td>
                    <td className="py-2 pr-3">
                      <input type="checkbox" aria-label={`${t.name} is a demo tenant`} checked={t.is_demo} onChange={(e) => update(t, { is_demo: e.target.checked })} />
                    </td>
                    <td className="py-2 pr-3">
                      <input
                        type="checkbox"
                        aria-label={`${t.name} requires two-factor authentication`}
                        checked={t.require_mfa}
                        onChange={(e) => update(t, { require_mfa: e.target.checked })}
                      />
                    </td>
                    <td className="py-2 pr-3 text-xs text-ink-2 tabular">
                      {t.members} users · {t.accounts} accounts · {t.projects} projects
                      <br />
                      {t.assessments_this_month} assessments this month
                    </td>
                    <td className="py-2 pr-3 text-ink-2">{t.last_activity_at ? formatDate(t.last_activity_at) : "Never"}</td>
                    <td className="py-2 text-right whitespace-nowrap">
                      <button type="button" className="text-brand hover:underline" onClick={() => grantAccess(t)}>Open as admin</button>
                      <button type="button" className="ml-3 text-[#b42318] hover:underline" onClick={() => setDeleting(t)}>Delete</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card p-5" aria-labelledby="new-tenant">
        <h2 id="new-tenant" className="font-semibold">Onboard a customer</h2>
        <p className="mt-1 text-sm text-ink-2">Creates the tenant and e-mails an owner invitation; the owner chooses their own password.</p>
        <form onSubmit={onCreate} className="mt-4 grid gap-4 md:grid-cols-3">
          <div>
            <label className="label" htmlFor="t-name">Company name</label>
            <input id="t-name" name="name" required minLength={2} maxLength={200} className="input" autoComplete="off" />
          </div>
          <div>
            <label className="label" htmlFor="t-owner">Owner e-mail</label>
            <input id="t-owner" name="owner_email" type="email" required className="input" autoComplete="off" />
          </div>
          <div>
            <label className="label" htmlFor="t-plan">Package</label>
            <select id="t-plan" name="plan" required className="input" defaultValue={packages.find((p) => p.code === "ESSENTIAL")?.code ?? packages[0]?.code}>
              {packages.map((p) => (
                <option key={p.code} value={p.code}>
                  {p.name}
                  {p.monthly_price_usd != null ? ` (${formatMoney(p.monthly_price_usd)}/mo)` : ""}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="label" htmlFor="t-status">Status</label>
            <select id="t-status" name="status" className="input" defaultValue="ACTIVE">
              {STATUSES.map((s) => (
                <option key={s} value={s}>{humanize(s)}</option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-2 pt-6">
            <input id="t-demo" name="is_demo" type="checkbox" />
            <label htmlFor="t-demo" className="text-sm">Demo tenant (may use demo fixtures)</label>
          </div>
          <div className="flex items-end">
            <button type="submit" disabled={busy || packages.length === 0} className="btn-primary">{busy ? "Creating…" : "Create tenant"}</button>
          </div>
        </form>
      </section>
    </div>
  );
}

// --- packages ---------------------------------------------------------------------------
function Packages({ packages, reload }: { packages: PackageInfo[]; reload: () => Promise<void> }) {
  const [editing, setEditing] = useState<string | null>(null); // package code, or "" for a new one
  const current = useMemo(() => packages.find((p) => p.code === editing) ?? null, [packages, editing]);

  return (
    <div className="space-y-6">
      <section className="card p-5" aria-labelledby="pkg-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id="pkg-heading" className="font-semibold">Packages</h2>
          <button type="button" className="btn-secondary" onClick={() => setEditing("")}>New package</button>
        </div>
        <p className="mt-1 text-sm text-ink-2">Changes apply to every tenant on the package within about 30 seconds. Prices are list prices; billing is not integrated.</p>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-hair text-left text-ink-2">
              <tr>
                <th className="py-2 pr-3 font-medium">Package</th>
                <th className="py-2 pr-3 text-right font-medium">Price / month</th>
                <th className="py-2 pr-3 font-medium">Modules</th>
                <th className="py-2 pr-3 font-medium">Public</th>
                <th className="py-2" />
              </tr>
            </thead>
            <tbody>
              {packages.map((p) => (
                <tr key={p.code} className="border-b border-hair last:border-0 align-top">
                  <td className="py-2 pr-3">
                    <div className="font-medium">{p.name}</div>
                    <div className="font-mono text-xs text-ink-2">{p.code}</div>
                  </td>
                  <td className="py-2 pr-3 text-right tabular">{formatMoney(p.monthly_price_usd)}</td>
                  <td className="py-2 pr-3 text-ink-2">{p.modules.map((m) => MODULE_LABEL[m] ?? m).join(", ")}</td>
                  <td className="py-2 pr-3">{p.is_public ? <Pill tone="good">Public</Pill> : <Pill>Hidden</Pill>}</td>
                  <td className="py-2 text-right">
                    <button type="button" className="text-brand hover:underline" onClick={() => setEditing(p.code)}>Edit</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      {editing !== null && (
        <PackageEditor
          key={editing || "new"}
          pkg={current}
          onDone={async () => {
            setEditing(null);
            await reload();
          }}
          onCancel={() => setEditing(null)}
        />
      )}
    </div>
  );
}

function PackageEditor({ pkg, onDone, onCancel }: { pkg: PackageInfo | null; onDone: () => Promise<void>; onCancel: () => void }) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const limitKeys = useMemo(() => {
    const extra = Object.keys(pkg?.limits ?? {}).filter((k) => !LIMIT_KEYS.some(([key]) => key === k));
    return [...LIMIT_KEYS, ...extra.map((k): [string, string] => [k, humanize(k)])];
  }, [pkg]);
  const freqs = (Array.isArray(pkg?.features.schedule_frequencies) ? pkg?.features.schedule_frequencies : []) as string[];

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const code = (pkg?.code ?? String(form.get("code") ?? "")).trim().toUpperCase();
    if (!/^[A-Z_][A-Z0-9_]{0,29}$/.test(code)) return setError("Codes are upper-case identifiers (letters, digits, underscore), up to 30 characters.");
    const limits: Record<string, number | null> = {};
    for (const [k] of limitKeys) {
      const v = String(form.get(`limit_${k}`) ?? "").trim();
      limits[k] = v === "" ? null : Number(v);
    }
    // Keep features this editor does not know about.
    const features: Record<string, unknown> = { ...(pkg?.features ?? {}) };
    for (const [k] of BOOL_FEATURES) features[k] = form.get(`feat_${k}`) === "on";
    features.schedule_frequencies = FREQUENCIES.filter((f) => form.get(`freq_${f}`) === "on");
    const price = String(form.get("monthly_price_usd") ?? "").trim();
    setBusy(true);
    setError(null);
    try {
      await put(`/admin/packages/${encodeURIComponent(code)}`, {
        name: String(form.get("name") ?? "").trim(),
        description: String(form.get("description") ?? "").trim() || null,
        monthly_price_usd: price === "" ? null : Number(price),
        modules: ALL_MODULES.filter((m) => form.get(`mod_${m}`) === "on"),
        limits,
        features,
        is_public: form.get("is_public") === "on",
        sort_order: Number(form.get("sort_order") || 0),
      });
      await onDone();
    } catch (err) {
      setError(errMsg(err));
      setBusy(false);
    }
  }

  return (
    <section className="card p-5" aria-labelledby="pkg-edit-heading">
      <h2 id="pkg-edit-heading" className="font-semibold">{pkg ? `Edit ${pkg.name}` : "New package"}</h2>
      <form onSubmit={onSubmit} className="mt-4 space-y-6">
        <ErrorBox message={error} />
        <div className="grid gap-4 md:grid-cols-4">
          <div>
            <label className="label" htmlFor="p-code">Code</label>
            <input
              id="p-code"
              name="code"
              required
              defaultValue={pkg?.code ?? ""}
              readOnly={!!pkg}
              maxLength={30}
              pattern="[A-Za-z_][A-Za-z0-9_]*"
              className="input font-mono uppercase"
              autoComplete="off"
            />
          </div>
          <div>
            <label className="label" htmlFor="p-name">Name</label>
            <input id="p-name" name="name" required maxLength={100} defaultValue={pkg?.name ?? ""} className="input" autoComplete="off" />
          </div>
          <div>
            <label className="label" htmlFor="p-price">Price / month (USD)</label>
            <input id="p-price" name="monthly_price_usd" type="number" min={0} max={1000000} defaultValue={pkg?.monthly_price_usd ?? ""} className="input tabular" />
          </div>
          <div>
            <label className="label" htmlFor="p-order">Sort order</label>
            <input id="p-order" name="sort_order" type="number" defaultValue={pkg?.sort_order ?? 0} className="input tabular" />
          </div>
          <div className="md:col-span-4">
            <label className="label" htmlFor="p-desc">Description</label>
            <textarea id="p-desc" name="description" rows={2} maxLength={2000} defaultValue={pkg?.description ?? ""} className="input" />
          </div>
          <div className="flex items-center gap-2 md:col-span-4">
            <input id="p-public" name="is_public" type="checkbox" defaultChecked={pkg?.is_public ?? true} />
            <label htmlFor="p-public" className="text-sm">Public (shown in the package catalogue)</label>
          </div>
        </div>

        <fieldset>
          <legend className="label">Modules</legend>
          <div className="flex flex-wrap gap-x-6 gap-y-2">
            {ALL_MODULES.map((m) => (
              <label key={m} className="flex items-center gap-2 text-sm">
                <input type="checkbox" name={`mod_${m}`} defaultChecked={pkg?.modules.includes(m) ?? false} />
                {MODULE_LABEL[m]}
              </label>
            ))}
          </div>
        </fieldset>

        <fieldset>
          <legend className="label">Limits <span className="font-normal text-ink-2">(empty = unlimited)</span></legend>
          <div className="grid gap-4 md:grid-cols-3">
            {limitKeys.map(([k, label]) => (
              <div key={k}>
                <label className="text-sm text-ink-2" htmlFor={`limit_${k}`}>{label}</label>
                <input
                  id={`limit_${k}`}
                  name={`limit_${k}`}
                  type="number"
                  min={0}
                  defaultValue={pkg?.limits[k] ?? ""}
                  placeholder="Unlimited"
                  className="input tabular"
                />
              </div>
            ))}
          </div>
        </fieldset>

        <fieldset>
          <legend className="label">Features</legend>
          <div className="flex flex-wrap gap-x-6 gap-y-2">
            {BOOL_FEATURES.map(([k, label]) => (
              <label key={k} className="flex items-center gap-2 text-sm">
                <input type="checkbox" name={`feat_${k}`} defaultChecked={pkg ? !!pkg.features[k] : k === "pdf_reports" || k === "scan_history"} />
                {label}
              </label>
            ))}
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
            <span className="text-ink-2">Schedule frequencies:</span>
            {FREQUENCIES.map((f) => (
              <label key={f} className="flex items-center gap-2">
                <input type="checkbox" name={`freq_${f}`} defaultChecked={freqs.includes(f)} />
                {humanize(f)}
              </label>
            ))}
          </div>
        </fieldset>

        <div className="flex gap-3">
          <button type="submit" disabled={busy} className="btn-primary">{busy ? "Saving…" : "Save package"}</button>
          <button type="button" className="btn-secondary" onClick={onCancel}>Cancel</button>
        </div>
      </form>
    </section>
  );
}

// --- users ------------------------------------------------------------------------------
function Users({ selfId }: { selfId: string }) {
  const [users, setUsers] = useState<AdminUser[] | null>(null);
  const [q, setQ] = useState("");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (query: string) => {
    setError(null);
    try {
      setUsers(await api<AdminUser[]>(`/admin/users${query ? `?q=${encodeURIComponent(query)}` : ""}`));
    } catch (e) {
      setError(errMsg(e));
    }
  }, []);
  useEffect(() => {
    void load("");
  }, [load]);

  async function update(u: AdminUser, body: { is_active?: boolean; unlock?: boolean; reset_mfa?: boolean }, question?: string) {
    if (question && !confirm(question)) return;
    setError(null);
    try {
      await patch(`/admin/users/${u.id}`, body);
      await load(q);
    } catch (e) {
      setError(errMsg(e));
    }
  }

  return (
    <section className="card p-5" aria-labelledby="users-heading">
      <h2 id="users-heading" className="font-semibold">Users</h2>
      <form
        className="mt-3 flex flex-wrap items-end gap-3"
        role="search"
        onSubmit={(e) => {
          e.preventDefault();
          void load(q);
        }}
      >
        <div className="min-w-64">
          <label className="label" htmlFor="user-q">Search by e-mail</label>
          <input id="user-q" type="search" value={q} onChange={(e) => setQ(e.target.value)} className="input" autoComplete="off" />
        </div>
        <button type="submit" className="btn-secondary">Search</button>
      </form>
      <div className="mt-3">
        <ErrorBox message={error} />
      </div>
      {!users ? (
        <Spinner />
      ) : users.length === 0 ? (
        <p className="mt-3 text-sm text-ink-2">No users match.</p>
      ) : (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-hair text-left text-ink-2">
              <tr>
                <th className="py-2 pr-3 font-medium">User</th>
                <th className="py-2 pr-3 font-medium">Organizations</th>
                <th className="py-2 pr-3 font-medium">State</th>
                <th className="py-2 pr-3 font-medium">Last sign-in</th>
                <th className="py-2" />
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id} className="border-b border-hair last:border-0 align-top">
                  <td className="py-2 pr-3">
                    <div className="font-medium">{u.email}</div>
                    {u.full_name && <div className="text-xs text-ink-2">{u.full_name}</div>}
                  </td>
                  <td className="py-2 pr-3 text-xs text-ink-2">
                    {u.organizations.length ? u.organizations.map((o) => `${o.name} (${humanize(o.role)})`).join(", ") : "—"}
                  </td>
                  <td className="py-2 pr-3">
                    <div className="flex flex-wrap gap-1">
                      {u.is_active ? <Pill tone="good">Active</Pill> : <Pill tone="critical">Deactivated</Pill>}
                      {u.locked && <Pill tone="warning">Locked</Pill>}
                      {u.mfa_enabled ? <Pill tone="info">2FA</Pill> : <Pill>No 2FA</Pill>}
                      {u.is_platform_admin && <Pill tone="warning">Platform admin</Pill>}
                    </div>
                  </td>
                  <td className="py-2 pr-3 text-ink-2">{u.last_login_at ? formatDate(u.last_login_at) : "Never"}</td>
                  <td className="py-2 text-right whitespace-nowrap">
                    {u.locked && (
                      <button type="button" className="text-brand hover:underline" onClick={() => update(u, { unlock: true })}>Unlock</button>
                    )}
                    {u.mfa_enabled && (
                      <button
                        type="button"
                        className="ml-3 text-brand hover:underline"
                        onClick={() => update(u, { reset_mfa: true }, `Reset two-factor authentication for ${u.email}? Verify their identity first; they will be signed out.`)}
                      >
                        Reset 2FA
                      </button>
                    )}
                    {u.id !== selfId &&
                      (u.is_active ? (
                        <button
                          type="button"
                          className="ml-3 text-[#b42318] hover:underline"
                          onClick={() => update(u, { is_active: false }, `Deactivate ${u.email}? They are signed out everywhere.`)}
                        >
                          Deactivate
                        </button>
                      ) : (
                        <button type="button" className="ml-3 text-brand hover:underline" onClick={() => update(u, { is_active: true })}>Reactivate</button>
                      ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

// --- activity ---------------------------------------------------------------------------
function Activity({ tenants, orgName }: { tenants: AdminTenant[]; orgName: (id: string | null | undefined) => string }) {
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [action, setAction] = useState("");
  const [applied, setApplied] = useState(""); // action filter applies on submit
  const [org, setOrg] = useState("");
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    let cancelled = false;
    const qs = new URLSearchParams({ limit: "300" });
    if (applied) qs.set("action", applied);
    if (org) qs.set("org_id", org);
    setEvents(null);
    setError(null);
    api<AuditEvent[]>(`/admin/audit-events?${qs}`).then(
      (rows) => !cancelled && setEvents(rows),
      (e) => {
        if (cancelled) return;
        setError(errMsg(e));
        setEvents([]);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [applied, org, nonce]);

  return (
    <section className="card p-5" aria-labelledby="activity-heading">
      <h2 id="activity-heading" className="font-semibold">Audit log (all tenants)</h2>
      <form
        className="mt-3 mb-4 flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          setApplied(action.trim());
          setNonce((n) => n + 1);
        }}
      >
        <div>
          <label className="label" htmlFor="a-org">Tenant</label>
          <select id="a-org" className="input w-auto" value={org} onChange={(e) => setOrg(e.target.value)}>
            <option value="">All tenants</option>
            {tenants.map((t) => (
              <option key={t.id} value={t.id}>{t.name}</option>
            ))}
          </select>
        </div>
        <div>
          <label className="label" htmlFor="a-action">Action starts with</label>
          <input id="a-action" value={action} onChange={(e) => setAction(e.target.value)} placeholder="auth. / admin. / member." className="input font-mono" autoComplete="off" />
        </div>
        <button type="submit" className="btn-secondary">Filter</button>
      </form>
      <ErrorBox message={error} />
      {!events ? <Spinner /> : <AuditTable events={events} orgName={orgName} />}
    </section>
  );
}

// --- outbox -----------------------------------------------------------------------------
function Outbox({ orgName }: { orgName: (id: string | null | undefined) => string }) {
  const [messages, setMessages] = useState<OutboxMessage[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api<OutboxMessage[]>("/admin/outbox?limit=200").then(setMessages, (e) => setError(errMsg(e)));
  }, []);

  return (
    <section className="card p-5" aria-labelledby="outbox-heading">
      <h2 id="outbox-heading" className="font-semibold">E-mail outbox</h2>
      <p className="mt-1 text-sm text-ink-2">
        Every e-mail the platform sent or logged. Messages containing sign-in links are hidden in production.
      </p>
      <ErrorBox message={error} />
      {!messages ? (
        <Spinner />
      ) : messages.length === 0 ? (
        <p className="mt-3 text-sm text-ink-2">No e-mail yet.</p>
      ) : (
        <ul className="mt-3 divide-y divide-hair">
          {messages.map((m) => (
            <li key={m.id} className="py-3 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <Pill tone={/fail|error/i.test(m.status) ? "critical" : /sent/i.test(m.status) ? "good" : "neutral"}>{humanize(m.status)}</Pill>
                <span className="font-medium">{m.subject}</span>
              </div>
              <div className="mt-0.5 text-xs text-ink-2">
                {formatDate(m.created_at)} · to {m.recipient} · {humanize(m.kind)} · {orgName(m.organization_id)}
              </div>
              {m.error && <div className="mt-1 text-xs text-[#b42318]">{m.error}</div>}
              <details className="mt-1">
                <summary className="cursor-pointer text-xs text-ink-2">Body</summary>
                <pre className="mt-1 max-h-64 overflow-auto rounded bg-neutral-50 p-2 text-xs whitespace-pre-wrap">{m.body}</pre>
              </details>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
