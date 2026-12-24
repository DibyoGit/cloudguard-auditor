import Link from "next/link";
import { ScoreBadge } from "@/components/common/ScoreBadge";
import { SeverityCountsRow } from "@/components/common/SeverityBadge";
import { StatusBadge } from "@/components/common/StatusBadge";
import { MODULE_LABEL, formatDate } from "@/lib/format";
import type { Scan } from "@/types";

export function ScanTable({ scans, showProject = true }: { scans: Scan[]; showProject?: boolean }) {
  return (
    <div className="card overflow-x-auto">
      <table className="w-full text-sm">
        <thead className="border-b border-hair text-left text-ink-2">
          <tr>
            <th className="px-4 py-2.5 font-medium">Scan</th>
            {showProject && <th className="px-4 py-2.5 font-medium">Scope</th>}
            <th className="px-4 py-2.5 font-medium">Status</th>
            <th className="px-4 py-2.5 font-medium">Score</th>
            <th className="px-4 py-2.5 font-medium">Findings</th>
          </tr>
        </thead>
        <tbody>
          {scans.map((s) => (
            <tr key={s.id} className="border-b border-hair last:border-0 hover:bg-neutral-50">
              <td className="px-4 py-3">
                <Link href={`/scans/${s.id}`} className="font-medium text-brand hover:underline">
                  {formatDate(s.created_at)}
                </Link>
                {s.source === "CLI" && (
                  <span className="ml-2 rounded bg-neutral-100 px-1.5 py-0.5 text-xs text-ink-2" title={[s.repository, s.branch].filter(Boolean).join(" @ ")}>
                    CLI{s.branch ? ` · ${s.branch}` : ""}
                  </span>
                )}
                {(s.source === "DEMO" || s.source === "COLLECTOR" || s.source === "AWS_API" || s.source === "GCP_API") && (
                  <span className="ml-2 rounded bg-neutral-100 px-1.5 py-0.5 text-xs text-ink-2">
                    {s.source === "DEMO" ? "Demo data" : s.source === "COLLECTOR" ? "Collector" : s.source === "GCP_API" ? "GCP API" : "AWS API"}
                  </span>
                )}
              </td>
              {showProject && (
                <td className="px-4 py-3">
                  <div>{s.project_name ?? "—"}</div>
                  {s.module && <div className="text-xs text-ink-2">{MODULE_LABEL[s.module]}</div>}
                </td>
              )}
              <td className="px-4 py-3">
                <StatusBadge status={s.status} />
              </td>
              <td className="px-4 py-3">
                <ScoreBadge score={s.security_score} grade={s.grade} />
              </td>
              <td className="px-4 py-3">
                {s.status === "COMPLETED" ? <SeverityCountsRow counts={s.severity_counts} compact /> : "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
