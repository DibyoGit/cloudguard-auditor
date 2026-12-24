import { formatDate } from "@/lib/format";
import type { AuditEvent } from "@/types/account";

// Shared by the tenant audit log and the platform admin console.
export function AuditTable({ events, orgName }: { events: AuditEvent[]; orgName?: (id: string | null | undefined) => string }) {
  if (events.length === 0) return <p className="py-6 text-sm text-ink-2">No events match.</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead className="border-b border-hair text-left text-ink-2">
          <tr>
            <th className="py-2 pr-3 font-medium">Time</th>
            {orgName && <th className="py-2 pr-3 font-medium">Tenant</th>}
            <th className="py-2 pr-3 font-medium">Actor</th>
            <th className="py-2 pr-3 font-medium">Action</th>
            <th className="py-2 pr-3 font-medium">Target</th>
            <th className="py-2 pr-3 font-medium">IP address</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id} className="border-b border-hair last:border-0 align-top">
              <td className="py-2 pr-3 whitespace-nowrap text-ink-2">{formatDate(e.created_at)}</td>
              {orgName && <td className="py-2 pr-3">{orgName(e.organization_id)}</td>}
              <td className="py-2 pr-3">
                <div>{e.actor_label ?? "—"}</div>
                <div className="text-xs text-ink-2">{e.actor_type.toLowerCase()}</div>
              </td>
              <td className="py-2 pr-3">
                <code className="font-mono text-xs">{e.action}</code>
                {e.details && Object.keys(e.details).length > 0 && (
                  <details className="mt-1">
                    <summary className="cursor-pointer text-xs text-ink-2">Details</summary>
                    <pre className="mt-1 max-w-md overflow-x-auto rounded bg-neutral-50 p-2 text-xs">{JSON.stringify(e.details, null, 2)}</pre>
                  </details>
                )}
              </td>
              <td className="py-2 pr-3 text-ink-2">
                {e.target_type ? (
                  <>
                    <div>{e.target_type}</div>
                    {e.target_id && <div className="max-w-48 truncate font-mono text-xs" title={e.target_id}>{e.target_id}</div>}
                  </>
                ) : (
                  "—"
                )}
              </td>
              <td className="py-2 pr-3 font-mono text-xs text-ink-2">{e.ip_address ?? "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
