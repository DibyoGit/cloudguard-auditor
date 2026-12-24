"use client";

import { useCallback, useEffect, useState } from "react";
import { ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { Pill } from "@/components/common/Stat";
import { api, del, patch, post } from "@/lib/api";
import { formatDate, formatDay, formatMoney, humanize, MODULE_LABEL } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import type { Module, Role } from "@/types";
import type { Invitation, Member, OrganizationSettings } from "@/types/account";

const ROLES: Role[] = ["OWNER", "ADMIN", "MEMBER", "VIEWER"];
const ROLE_HELP: Record<Role, string> = {
  OWNER: "Everything, including owners and organization deletion requests",
  ADMIN: "Manage members, settings, accounts and schedules",
  MEMBER: "Run assessments and work on findings",
  VIEWER: "Read-only",
};

const LIMIT_LABEL: Record<string, string> = {
  scans_per_month: "Assessments per month",
  max_members: "Users",
  max_cloud_accounts: "Cloud accounts",
  max_clusters: "Kubernetes clusters",
  max_projects: "DevSecOps projects",
  retention_days: "Data retention (days)",
};

const FEATURE_LABEL: Record<string, string> = {
  pdf_reports: "PDF reports",
  scan_history: "Assessment history",
  white_label: "White-label reports",
  scheduled_assessments: "Scheduled assessments",
  executive_reports: "Monthly executive reports",
  extended_reporting: "Extended reporting",
};

export default function OrganizationPage() {
  const { me } = useMe();
  const [org, setOrg] = useState<OrganizationSettings | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<OrganizationSettings>("/organization").then(setOrg, (e: Error) => setError(e.message));
  }, []);

  if (error) return <ErrorBox message={error} />;
  if (!org || !me) return <Spinner />;
  const isAdmin = me.role === "OWNER" || me.role === "ADMIN";

  return (
    <>
      <PageHeader title="Organization & team" subtitle={`Settings and people for ${org.name}.`} />
      <div className="space-y-8">
        <OrgSettings org={org} onSaved={setOrg} canEdit={isAdmin} />
        <Members canEdit={isAdmin} />
        {isAdmin && <Invitations />}
        <PackageSection org={org} />
      </div>
    </>
  );
}

function OrgSettings({ org, onSaved, canEdit }: { org: OrganizationSettings; onSaved: (o: OrganizationSettings) => void; canEdit: boolean }) {
  const { me, refresh } = useMe();
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const maxRetention = org.package.limits.retention_days ?? 3650;

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const requireMfa = form.get("require_mfa") === "on";
    if (requireMfa && !org.require_mfa && !confirm("Everyone in the organization will have to set up two-factor authentication at their next visit. Continue?")) return;
    const retention = String(form.get("retention_days") ?? "").trim();
    setError(null);
    setSaved(false);
    setBusy(true);
    try {
      const updated = await patch<OrganizationSettings>("/organization", {
        name: String(form.get("name") ?? "").trim(),
        contact_email: String(form.get("contact_email") ?? "").trim() || null,
        require_mfa: requireMfa,
        retention_days: retention ? Number(retention) : null, // null = package default
      });
      onSaved(updated);
      setSaved(true);
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card p-5" aria-labelledby="org-heading">
      <div className="flex flex-wrap items-center gap-3">
        <h2 id="org-heading" className="font-semibold">Organization</h2>
        <Pill tone={org.status === "ACTIVE" ? "good" : org.status === "SUSPENDED" ? "critical" : "info"}>{humanize(org.status)}</Pill>
        {org.is_demo && <Pill tone="warning">Demo tenant</Pill>}
      </div>
      <p className="mt-1 text-sm text-ink-2">Created {formatDay(org.created_at)}.{!canEdit && " Only owners and admins can change these settings."}</p>
      <form onSubmit={onSubmit} className="mt-4 grid gap-4 md:grid-cols-2">
        <div className="md:col-span-2">
          <ErrorBox message={error} />
        </div>
        <div>
          <label className="label" htmlFor="org-name">Name</label>
          <input id="org-name" name="name" required minLength={2} maxLength={200} defaultValue={org.name} className="input" disabled={!canEdit} autoComplete="organization" />
        </div>
        <div>
          <label className="label" htmlFor="contact_email">Contact e-mail</label>
          <input
            id="contact_email"
            name="contact_email"
            type="email"
            defaultValue={org.contact_email ?? ""}
            className="input"
            disabled={!canEdit}
            autoComplete="email"
            aria-describedby="contact-help"
          />
          <p id="contact-help" className="mt-1 text-xs text-ink-2">Receives security and service notices.</p>
        </div>
        <div>
          <label className="label" htmlFor="retention_days">Data retention (days)</label>
          <input
            id="retention_days"
            name="retention_days"
            type="number"
            min={30}
            max={maxRetention}
            defaultValue={org.retention_override ?? ""}
            placeholder={String(org.retention_days)}
            className="input tabular"
            disabled={!canEdit}
            aria-describedby="retention-help"
          />
          <p id="retention-help" className="mt-1 text-xs text-ink-2">
            Currently {org.retention_days} days. Assessments, findings and evidence older than this are deleted. Between 30 and{" "}
            {maxRetention} days on your package; leave empty for the package default.
          </p>
        </div>
        <div className="flex items-start gap-2 pt-6">
          <input
            id="require_mfa"
            name="require_mfa"
            type="checkbox"
            defaultChecked={org.require_mfa}
            disabled={!canEdit}
            className="mt-1"
            aria-describedby="mfa-help"
          />
          <div>
            <label htmlFor="require_mfa" className="text-sm font-medium">Require two-factor authentication</label>
            <p id="mfa-help" className="text-xs text-ink-2">
              Members without it are sent to set it up before they can use CloudGuard.
              {!me?.mfa_enabled && " Turn it on for your own account first (Your security)."}
            </p>
          </div>
        </div>
        {canEdit && (
          <div className="flex items-center gap-3 md:col-span-2">
            <button type="submit" disabled={busy} className="btn-primary">{busy ? "Saving…" : "Save"}</button>
            {saved && <span role="status" className="text-sm text-[#006c10]">Saved.</span>}
          </div>
        )}
      </form>
    </section>
  );
}

function Members({ canEdit }: { canEdit: boolean }) {
  const { me } = useMe();
  const [members, setMembers] = useState<Member[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const isOwner = me?.role === "OWNER";

  const load = useCallback(() => api<Member[]>("/members").then(setMembers, (e: Error) => setError(e.message)), []);
  useEffect(() => {
    void load();
  }, [load]);

  async function changeRole(m: Member, role: Role) {
    setError(null);
    try {
      const updated = await patch<Member>(`/members/${m.id}`, { role });
      setMembers((list) => list?.map((x) => (x.id === m.id ? updated : x)) ?? null);
    } catch (err) {
      setError((err as Error).message);
      await load();
    }
  }

  async function remove(m: Member) {
    if (!confirm(`Remove ${m.email} from the organization? They lose access immediately.`)) return;
    setError(null);
    try {
      await del(`/members/${m.id}`);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section className="card p-5" aria-labelledby="members-heading">
      <h2 id="members-heading" className="font-semibold">Members</h2>
      <p className="mt-1 text-sm text-ink-2">
        {ROLES.map((r) => (
          <span key={r} className="mr-3 inline-block">
            <strong className="font-medium text-ink">{humanize(r)}</strong>: {ROLE_HELP[r]}.
          </span>
        ))}
      </p>
      <div className="mt-4 space-y-3">
        <ErrorBox message={error} />
        {!members ? (
          <Spinner />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-hair text-left text-ink-2">
                <tr>
                  <th className="py-2 font-medium">Person</th>
                  <th className="py-2 font-medium">Role</th>
                  <th className="py-2 font-medium">2FA</th>
                  <th className="py-2 font-medium">Last sign-in</th>
                  <th className="py-2 font-medium">Joined</th>
                  <th className="py-2" />
                </tr>
              </thead>
              <tbody>
                {members.map((m) => {
                  const self = m.user_id === me?.id;
                  const editable = canEdit && (isOwner || m.role !== "OWNER");
                  return (
                    <tr key={m.id} className="border-b border-hair last:border-0">
                      <td className="py-2">
                        <div className="font-medium">{m.full_name || m.email}{self && <span className="ml-1 text-ink-2">(you)</span>}</div>
                        {m.full_name && <div className="text-xs text-ink-2">{m.email}</div>}
                      </td>
                      <td className="py-2">
                        {editable ? (
                          <select
                            aria-label={`Role of ${m.email}`}
                            className="input w-auto py-1"
                            value={m.role}
                            onChange={(e) => changeRole(m, e.target.value as Role)}
                          >
                            {ROLES.filter((r) => isOwner || r !== "OWNER").map((r) => (
                              <option key={r} value={r}>{humanize(r)}</option>
                            ))}
                          </select>
                        ) : (
                          humanize(m.role)
                        )}
                      </td>
                      <td className="py-2">{m.mfa_enabled ? <Pill tone="good">On</Pill> : <Pill tone="neutral">Off</Pill>}</td>
                      <td className="py-2 text-ink-2">{m.last_login_at ? formatDate(m.last_login_at) : "Never"}</td>
                      <td className="py-2 text-ink-2">{formatDay(m.created_at)}</td>
                      <td className="py-2 text-right">
                        {editable && !self && (
                          <button type="button" className="text-[#b42318] hover:underline" onClick={() => remove(m)}>Remove</button>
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
  );
}

function Invitations() {
  const { me } = useMe();
  const [invites, setInvites] = useState<Invitation[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [sentTo, setSentTo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => api<Invitation[]>("/members/invitations").then(setInvites, (e: Error) => setError(e.message)), []);
  useEffect(() => {
    void load();
  }, [load]);

  async function onInvite(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formEl = e.currentTarget;
    const form = new FormData(formEl);
    setError(null);
    setSentTo(null);
    setBusy(true);
    try {
      const inv = await post<Invitation>("/members/invitations", { email: form.get("email"), role: form.get("role") });
      setSentTo(inv.email);
      formEl.reset();
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function revoke(inv: Invitation) {
    if (!confirm(`Revoke the invitation for ${inv.email}? The link in their e-mail stops working.`)) return;
    try {
      await del(`/members/invitations/${inv.id}`);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section className="card p-5" aria-labelledby="invites-heading">
      <h2 id="invites-heading" className="font-semibold">Invite people</h2>
      <p className="mt-1 text-sm text-ink-2">
        We e-mail the invitation link directly to the person; it is never shown here. They choose their own password when accepting.
      </p>
      <div className="mt-4 space-y-3">
        <ErrorBox message={error} />
        {sentTo && <p role="status" className="text-sm text-[#006c10]">Invitation e-mailed to {sentTo}.</p>}
        <form onSubmit={onInvite} className="flex flex-wrap items-end gap-3">
          <div className="min-w-64 flex-1">
            <label className="label" htmlFor="invite-email">E-mail</label>
            <input id="invite-email" name="email" type="email" required className="input" autoComplete="off" placeholder="name@company.com" />
          </div>
          <div>
            <label className="label" htmlFor="invite-role">Role</label>
            <select id="invite-role" name="role" defaultValue="MEMBER" className="input w-auto">
              {ROLES.filter((r) => me?.role === "OWNER" || r !== "OWNER").map((r) => (
                <option key={r} value={r}>{humanize(r)}</option>
              ))}
            </select>
          </div>
          <button type="submit" disabled={busy} className="btn-primary">{busy ? "Sending…" : "Send invitation"}</button>
        </form>
        {!invites ? (
          <Spinner />
        ) : invites.length === 0 ? (
          <p className="text-sm text-ink-2">No pending invitations.</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="border-b border-hair text-left text-ink-2">
              <tr>
                <th className="py-2 font-medium">Pending invitation</th>
                <th className="py-2 font-medium">Role</th>
                <th className="py-2 font-medium">Sent</th>
                <th className="py-2 font-medium">Expires</th>
                <th className="py-2" />
              </tr>
            </thead>
            <tbody>
              {invites.map((inv) => (
                <tr key={inv.id} className="border-b border-hair last:border-0">
                  <td className="py-2">{inv.email}</td>
                  <td className="py-2">{humanize(inv.role)}</td>
                  <td className="py-2 text-ink-2">{formatDate(inv.created_at)}</td>
                  <td className="py-2 text-ink-2">{formatDate(inv.expires_at)}</td>
                  <td className="py-2 text-right">
                    <button type="button" className="text-[#b42318] hover:underline" onClick={() => revoke(inv)}>Revoke</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

function formatFeature(v: unknown): string {
  if (typeof v === "boolean") return v ? "Included" : "Not included";
  if (Array.isArray(v)) return v.length ? v.map((x) => humanize(String(x))).join(", ") : "None";
  return String(v);
}

function PackageSection({ org }: { org: OrganizationSettings }) {
  const pkg = org.package;
  const usage = org.usage;
  const featureEntries = Object.entries(pkg.features).filter(([k]) => k !== "schedule_frequencies");
  const frequencies = pkg.features.schedule_frequencies;
  return (
    <section className="card p-5" aria-labelledby="package-heading">
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <h2 id="package-heading" className="font-semibold">Package: {pkg.name}</h2>
        {pkg.monthly_price_usd != null && <span className="text-sm text-ink-2 tabular">{formatMoney(pkg.monthly_price_usd)} / month (list price)</span>}
      </div>
      {pkg.description && <p className="mt-1 text-sm text-ink-2">{pkg.description}</p>}
      <p className="mt-1 text-xs text-ink-2">To change your package, contact your CloudGuard account manager.</p>

      <div className="mt-4 grid gap-6 md:grid-cols-3">
        <div>
          <h3 className="text-sm font-medium">Modules</h3>
          <ul className="mt-2 space-y-1 text-sm">
            {(Object.keys(MODULE_LABEL) as Module[]).map((m) => (
              <li key={m} className="flex items-center justify-between gap-2">
                <span className={pkg.modules.includes(m) ? "" : "text-ink-2"}>{MODULE_LABEL[m]}</span>
                {pkg.modules.includes(m) ? <Pill tone="good">Included</Pill> : <Pill>Not included</Pill>}
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3 className="text-sm font-medium">Limits</h3>
          <dl className="mt-2 space-y-1 text-sm">
            <div className="flex justify-between gap-2">
              <dt className="text-ink-2">Assessments this month</dt>
              <dd className="tabular">
                {usage.scans_used} / {usage.scans_limit ?? "unlimited"}
              </dd>
            </div>
            {Object.entries(pkg.limits)
              .filter(([k]) => k !== "scans_per_month")
              .map(([k, v]) => (
                <div key={k} className="flex justify-between gap-2">
                  <dt className="text-ink-2">{LIMIT_LABEL[k] ?? humanize(k)}</dt>
                  <dd className="tabular">{v ?? "Unlimited"}</dd>
                </div>
              ))}
          </dl>
          {usage.scans_limit != null && (
            <div
              className="mt-3 h-2 overflow-hidden rounded-full bg-neutral-100"
              role="progressbar"
              aria-label="Assessments used this month"
              aria-valuemin={0}
              aria-valuemax={usage.scans_limit}
              aria-valuenow={usage.scans_used}
            >
              <div className="h-full bg-brand" style={{ width: `${Math.min(100, (usage.scans_used / Math.max(1, usage.scans_limit)) * 100)}%` }} />
            </div>
          )}
        </div>
        <div>
          <h3 className="text-sm font-medium">Features</h3>
          <dl className="mt-2 space-y-1 text-sm">
            {featureEntries.map(([k, v]) => (
              <div key={k} className="flex justify-between gap-2">
                <dt className="text-ink-2">{FEATURE_LABEL[k] ?? humanize(k)}</dt>
                <dd>{formatFeature(v)}</dd>
              </div>
            ))}
            {frequencies !== undefined && (
              <div className="flex justify-between gap-2">
                <dt className="text-ink-2">Schedule frequencies</dt>
                <dd>{formatFeature(frequencies)}</dd>
              </div>
            )}
          </dl>
        </div>
      </div>
    </section>
  );
}
