"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { DemoBadge, Pill } from "@/components/common/Stat";
import { ScanTable } from "@/components/scans/ScanTable";
import { ApiError, api, del, patch, post } from "@/lib/api";
import { MODULE_LABEL, formatDate, formatMoney, humanize, scoreColor } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import type { Finding, Module, Scan } from "@/types";
import { ACCOUNT_STATUS, MODE_LABEL, type CloudAccount, type CloudResource } from "@/types/cloud";

type Tab = "findings" | "assessments" | "resources";

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-ink-2">{label}</dt>
      <dd className="mt-0.5 text-sm">{children}</dd>
    </div>
  );
}

function FindingsTab({ account }: { account: CloudAccount }) {
  const modules = account.modules.length ? account.modules : (["cspm"] as Module[]);
  const [module, setModule] = useState<Module>(modules[0]);
  const [status, setStatus] = useState("OPEN");
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);

  useEffect(() => {
    setFindings(null);
    setError(null);
    const qs = new URLSearchParams({ account_id: account.id, module, sort: module === "finops" ? "savings" : "risk", limit: "500" });
    if (status) qs.set("status", status);
    api<Finding[]>(`/findings?${qs}`).then(setFindings, (e: Error) =>
      setError(e instanceof ApiError && e.status === 402 ? `${MODULE_LABEL[module]} is not included in your package.` : e.message),
    );
  }, [account.id, module, status]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-3">
        {modules.length > 1 && (
          <div>
            <label className="label" htmlFor="f-module">Module</label>
            <select id="f-module" className="input" value={module} onChange={(e) => setModule(e.target.value as Module)}>
              {modules.map((m) => (
                <option key={m} value={m}>
                  {MODULE_LABEL[m]}
                </option>
              ))}
            </select>
          </div>
        )}
        <div>
          <label className="label" htmlFor="f-status">Status</label>
          <select id="f-status" className="input" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="OPEN">Open</option>
            <option value="ACCEPTED_RISK">Accepted risk</option>
            <option value="FALSE_POSITIVE">False positive</option>
            <option value="RESOLVED">Resolved</option>
            <option value="">All</option>
          </select>
        </div>
        <p className="pb-2 text-xs text-ink-2">From the latest assessment of this account.</p>
      </div>
      <ErrorBox message={error} />
      {!findings && !error && <Spinner />}
      {findings && findings.length === 0 && <EmptyState title="No findings match these filters" />}
      {findings && findings.length > 0 && (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-hair text-left text-ink-2">
              <tr>
                <th className="px-4 py-2.5 font-medium">Severity</th>
                <th className="px-4 py-2.5 font-medium">Finding</th>
                <th className="px-4 py-2.5 font-medium">Region</th>
                <th className="px-4 py-2.5 font-medium">{module === "finops" ? "Est. savings / month" : "Risk"}</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => {
                const expanded = open === f.id;
                return (
                  <FindingRow key={f.id} f={f} expanded={expanded} finops={module === "finops"} onToggle={() => setOpen(expanded ? null : f.id)} />
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function FindingRow({ f, expanded, finops, onToggle }: { f: Finding; expanded: boolean; finops: boolean; onToggle: () => void }) {
  return (
    <>
      <tr className="border-b border-hair align-top last:border-0">
        <td className="px-4 py-3">
          <SeverityBadge severity={f.severity} />
        </td>
        <td className="px-4 py-3">
          <button type="button" className="text-left font-medium text-brand hover:underline" aria-expanded={expanded} onClick={onToggle}>
            {f.title}
          </button>
          <div className="break-all text-xs text-ink-2">
            {f.resource ?? "—"}
            {f.resource_type ? ` · ${f.resource_type}` : ""}
          </div>
        </td>
        <td className="px-4 py-3 font-mono text-xs">{f.region ?? "—"}</td>
        <td className="px-4 py-3 tabular">{finops ? formatMoney(f.estimated_monthly_savings) : (f.risk_score ?? "—")}</td>
        <td className="px-4 py-3">{humanize(f.status)}</td>
      </tr>
      {expanded && (
        <tr className="border-b border-hair bg-neutral-50">
          <td colSpan={5} className="space-y-2 px-4 py-3 text-sm">
            <div className="text-xs text-ink-2">
              {f.rule_id} · {humanize(f.category)}
              {f.compliance ? ` · ${f.compliance}` : ""}
            </div>
            {f.description && <p>{f.description}</p>}
            {f.remediation && (
              <p>
                <span className="font-medium">Remediation: </span>
                {f.remediation}
              </p>
            )}
            {f.evidence && <pre className="overflow-x-auto rounded border border-hair bg-white p-2 font-mono text-xs">{f.evidence}</pre>}
            {f.reference_url && (
              <a href={f.reference_url} target="_blank" rel="noreferrer" className="text-brand hover:underline">
                Reference
              </a>
            )}
          </td>
        </tr>
      )}
    </>
  );
}

function AssessmentsTab({ accountId }: { accountId: string }) {
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api<Scan[]>(`/accounts/${accountId}/assessments`).then(setScans, (e: Error) => setError(e.message));
  }, [accountId]);
  if (error) return <ErrorBox message={error} />;
  if (!scans) return <Spinner />;
  if (scans.length === 0) return <EmptyState title="No assessments yet" />;
  return <ScanTable scans={scans} showProject={false} />;
}

function ResourcesTab({ accountId }: { accountId: string }) {
  const [resources, setResources] = useState<CloudResource[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [type, setType] = useState("");
  const [publicOnly, setPublicOnly] = useState(false);

  useEffect(() => {
    api<CloudResource[]>(`/accounts/${accountId}/resources?limit=2000`).then(setResources, (e: Error) => setError(e.message));
  }, [accountId]);

  const types = useMemo(() => Array.from(new Set((resources ?? []).map((r) => r.resource_type))).sort(), [resources]);
  const shown = (resources ?? []).filter((r) => (!type || r.resource_type === type) && (!publicOnly || r.is_public));

  if (error) return <ErrorBox message={error} />;
  if (!resources) return <Spinner />;
  if (resources.length === 0) return <EmptyState title="No resources inventoried yet">Inventory is built during assessments.</EmptyState>;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-4">
        <div>
          <label className="label" htmlFor="r-type">Resource type</label>
          <select id="r-type" className="input" value={type} onChange={(e) => setType(e.target.value)}>
            <option value="">All types ({resources.length})</option>
            {types.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </div>
        <label className="flex items-center gap-2 pb-2 text-sm">
          <input type="checkbox" checked={publicOnly} onChange={(e) => setPublicOnly(e.target.checked)} />
          Publicly exposed only
        </label>
        <span className="pb-2 text-sm text-ink-2 tabular">{shown.length} shown</span>
      </div>
      <div className="card overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="border-b border-hair text-left text-ink-2">
            <tr>
              <th className="px-4 py-2.5 font-medium">Name</th>
              <th className="px-4 py-2.5 font-medium">Type</th>
              <th className="px-4 py-2.5 font-medium">Region</th>
              <th className="px-4 py-2.5 font-medium">Exposure</th>
              <th className="px-4 py-2.5 font-medium">Last seen</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => (
              <tr key={r.id} className="border-b border-hair last:border-0">
                <td className="px-4 py-2.5">
                  <div className="font-medium">{r.name ?? r.resource_id}</div>
                  {r.name && <div className="break-all text-xs text-ink-2">{r.resource_id}</div>}
                </td>
                <td className="px-4 py-2.5 text-xs">{r.resource_type}</td>
                <td className="px-4 py-2.5 font-mono text-xs">{r.region ?? "—"}</td>
                <td className="px-4 py-2.5">{r.is_public ? <Pill tone="critical">Public</Pill> : <span className="text-ink-2">Private</span>}</td>
                <td className="px-4 py-2.5 tabular">{formatDate(r.last_seen_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function AccountDetailPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const { me } = useMe();
  const [account, setAccount] = useState<CloudAccount | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState<Tab>("findings");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);

  const load = useCallback(() => api<CloudAccount>(`/accounts/${id}`).then(setAccount, (e: Error) => setError(e.message)), [id]);
  useEffect(() => {
    void load();
  }, [load]);

  const canWrite = me != null && me.role !== "VIEWER";
  const canAdmin = me != null && (me.role === "OWNER" || me.role === "ADMIN");

  async function act(fn: () => Promise<unknown>, done?: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn();
      if (done) setNotice(done);
      await load();
      setRefreshKey((k) => k + 1);
    } catch (e) {
      setError((e as Error).message);
      void load();
    } finally {
      setBusy(false);
    }
  }

  if (!account) return error ? <ErrorBox message={error} /> : <Spinner />;

  const st = ACCOUNT_STATUS[account.status];
  const backHref = account.provider === "KUBERNETES" ? "/cloudops" : "/cloud";
  const tabs: { key: Tab; label: string }[] = [
    { key: "findings", label: "Findings" },
    { key: "assessments", label: "Assessments" },
    { key: "resources", label: "Resources" },
  ];

  return (
    <>
      <Link href={backHref} className="text-sm text-brand hover:underline">
        ← {account.provider === "KUBERNETES" ? "CloudOps" : "Cloud security"}
      </Link>
      <PageHeader
        title={account.name}
        subtitle={
          <span className="inline-flex flex-wrap items-center gap-2">
            <Pill tone={st.tone}>{st.label}</Pill>
            {account.is_demo && <DemoBadge />}
            {account.status_message && <span className="text-[#b42318]">{account.status_message}</span>}
          </span>
        }
        actions={
          <>
            {canWrite && account.status !== "DISABLED" && (
              <button
                type="button"
                className="btn-primary"
                disabled={busy}
                onClick={() =>
                  void act(async () => {
                    const scans = await post<Scan[]>(`/accounts/${id}/assessments`);
                    setTab("assessments");
                    return scans;
                  }, "Assessment queued. Refresh the Assessments tab to follow progress.")
                }
              >
                Run assessment
              </button>
            )}
            {canWrite && (account.provider === "AWS" || account.provider === "GCP") && account.integration_mode === "ASSUME_ROLE" && account.status !== "DISABLED" && (
              <button type="button" className="btn-secondary" disabled={busy} onClick={() => void act(() => post(`/accounts/${id}/verify`), "Connection verified.")}>
                Verify
              </button>
            )}
            {canAdmin && (
              <button
                type="button"
                className="btn-secondary"
                disabled={busy}
                onClick={() => void act(() => patch(`/accounts/${id}`, { disabled: account.status !== "DISABLED" }))}
              >
                {account.status === "DISABLED" ? "Enable" : "Disable"}
              </button>
            )}
            {canAdmin && (
              <button type="button" className="btn-secondary text-[#b42318]" disabled={busy} onClick={() => setConfirmDelete(true)}>
                Delete
              </button>
            )}
          </>
        }
      />

      <div className="mb-4 space-y-3">
        <ErrorBox message={error} />
        {notice && (
          <div role="status" className="rounded-lg border border-[#b7d3f5] bg-[#e8f1fc] px-3 py-2 text-sm text-[#1757ac]">
            {notice}
          </div>
        )}
        {confirmDelete && (
          <div role="alertdialog" aria-labelledby="del-title" aria-describedby="del-desc" className="card border-[#f5c2c2] p-4">
            <h2 id="del-title" className="font-semibold">
              Delete {account.name}?
            </h2>
            <p id="del-desc" className="mt-1 text-sm text-ink-2">
              This removes the account from CloudGuard together with all of its assessments, findings, inventory and cost data. Nothing in
              your cloud account is changed; remove the IAM role yourself if you no longer need it.
            </p>
            <div className="mt-3 flex gap-2">
              <button
                type="button"
                className="btn-primary bg-[#b42318] hover:bg-[#8f1c13]"
                disabled={busy}
                onClick={() =>
                  void (async () => {
                    setBusy(true);
                    try {
                      await del(`/accounts/${id}`);
                      router.push(backHref);
                    } catch (e) {
                      setError((e as Error).message);
                      setBusy(false);
                    }
                  })()
                }
              >
                Delete account
              </button>
              <button type="button" className="btn-secondary" onClick={() => setConfirmDelete(false)} autoFocus>
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>

      <dl className="card grid gap-4 p-5 sm:grid-cols-2 lg:grid-cols-4">
        <Field label="Provider">{account.provider}</Field>
        <Field label="Integration">
          <span className="inline-flex items-center gap-2">
            {MODE_LABEL[account.integration_mode]}
            {account.is_demo && <DemoBadge />}
          </span>
        </Field>
        <Field label="Environment">{account.environment ?? "—"}</Field>
        <Field label={account.provider === "AWS" ? "AWS account ID" : account.provider === "GCP" ? "GCP project ID" : "External account ID"}>
          <span className="font-mono">{account.external_account_id ?? "—"}</span>
        </Field>
        {account.provider === "AWS" && (
          <Field label="Regions">
            <span className="font-mono text-xs">{account.regions.length ? account.regions.join(", ") : "—"}</span>
          </Field>
        )}
        <Field label="Modules">{account.modules.map((m) => MODULE_LABEL[m] ?? m).join(", ") || "—"}</Field>
        <Field label="Last verified">{formatDate(account.last_verified_at)}</Field>
        <Field label="Last assessed">{formatDate(account.last_assessed_at)}</Field>
        {account.role_arn && (
          <Field label="Role ARN">
            <span className="break-all font-mono text-xs">{account.role_arn}</span>
          </Field>
        )}
        {account.service_account && (
          <Field label="Service account">
            <span className="break-all font-mono text-xs">{account.service_account}</span>
          </Field>
        )}
        {Object.entries(account.latest).map(([m, l]) =>
          l ? (
            <Field key={m} label={`Latest ${MODULE_LABEL[m as Module] ?? m} score`}>
              <span className={`font-semibold tabular ${scoreColor(l.score)}`}>{l.score ?? "—"}</span>
              <span className="ml-2 text-xs text-ink-2">
                {l.critical} critical · {l.high} high · {l.total} total
              </span>
              {l.source === "DEMO" && (
                <span className="ml-2">
                  <DemoBadge />
                </span>
              )}
            </Field>
          ) : null,
        )}
      </dl>

      {account.integration_mode === "COLLECTOR" && (
        <p className="mt-3 text-sm text-ink-2">
          This account is assessed from collector snapshots. Run{" "}
          <code className="font-mono text-xs">
            {account.provider === "KUBERNETES"
              ? `cloudguard collect k8s --account "${account.name}" --upload`
              : account.provider === "GCP"
                ? `cloudguard collect gcp --project ${account.external_account_id ?? "<project-id>"} --account "${account.name}" --upload`
                : `cloudguard collect aws --account "${account.name}" --upload`}
          </code>{" "}
          in your environment to refresh it.
        </p>
      )}

      <div className="mb-4 mt-6 flex gap-1 border-b border-hair" role="tablist" aria-label="Account sections">
        {tabs.map((t) => (
          <button
            key={t.key}
            type="button"
            role="tab"
            aria-selected={tab === t.key}
            className={`-mb-px border-b-2 px-4 py-2 text-sm ${tab === t.key ? "border-brand font-medium text-brand" : "border-transparent text-ink-2 hover:text-ink"}`}
            onClick={() => setTab(t.key)}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div role="tabpanel" key={`${tab}-${refreshKey}`}>
        {tab === "findings" && <FindingsTab account={account} />}
        {tab === "assessments" && <AssessmentsTab accountId={account.id} />}
        {tab === "resources" && <ResourcesTab accountId={account.id} />}
      </div>
    </>
  );
}
