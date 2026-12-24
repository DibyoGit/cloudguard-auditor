"use client";

import { useCallback, useEffect, useState } from "react";
import { ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { api, ApiError } from "@/lib/api";
import type { AuditEvent } from "@/types/account";
import { AuditTable } from "./AuditTable";

// The backend filters by action prefix (e.g. "auth." matches auth.login, auth.mfa_enabled…).
const ACTION_FILTERS: [string, string][] = [
  ["", "All activity"],
  ["auth.", "Sign-ins & security"],
  ["member.", "Members & invitations"],
  ["organization.", "Organization settings"],
  ["account.", "Cloud accounts"],
  ["assessment.", "Assessments"],
  ["finding.", "Finding triage"],
  ["remediation.", "Remediation"],
  ["evidence.", "Compliance evidence"],
  ["schedule.", "Schedules"],
  ["report.", "Reports"],
  ["admin.", "CloudGuard staff"],
];

export default function AuditPage() {
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [action, setAction] = useState("");
  const [limit, setLimit] = useState(200);

  const load = useCallback(async () => {
    setError(null);
    setEvents(null);
    const qs = new URLSearchParams({ limit: String(limit) });
    if (action) qs.set("action", action);
    try {
      setEvents(await api<AuditEvent[]>(`/audit-events?${qs}`));
    } catch (err) {
      setError(err instanceof ApiError && err.status === 403 ? "Only owners and admins can view the audit log." : (err as Error).message);
      setEvents([]);
    }
  }, [action, limit]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <>
      <PageHeader
        title="Audit log"
        subtitle="Who did what in your organization: sign-ins, settings, members, assessments, reports and any access by CloudGuard staff."
      />
      <div className="card p-5">
        <div className="mb-4 flex flex-wrap items-end gap-3">
          <div>
            <label className="label" htmlFor="audit-action">Activity</label>
            <select id="audit-action" className="input w-auto" value={action} onChange={(e) => setAction(e.target.value)}>
              {ACTION_FILTERS.map(([v, l]) => (
                <option key={v} value={v}>{l}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="label" htmlFor="audit-limit">Show</label>
            <select id="audit-limit" className="input w-auto" value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
              {[100, 200, 500, 1000].map((n) => (
                <option key={n} value={n}>Latest {n}</option>
              ))}
            </select>
          </div>
          <button type="button" className="btn-secondary" onClick={() => void load()}>Refresh</button>
        </div>
        <ErrorBox message={error} />
        {!events ? <Spinner /> : <AuditTable events={events} />}
      </div>
    </>
  );
}
