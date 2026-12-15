import { SEVERITY_STYLE } from "@/lib/format";
import type { Severity } from "@/types";

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY_STYLE[severity];
  return (
    <span className={`inline-flex shrink-0 items-center rounded px-2 py-0.5 text-xs font-semibold uppercase ${s.badge}`}>
      {s.label}
    </span>
  );
}

export function SeverityCountsRow({ counts, compact = false }: { counts: Record<Severity, number>; compact?: boolean }) {
  const order: Severity[] = compact ? ["CRITICAL", "HIGH", "MEDIUM", "LOW"] : ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  return (
    <div className="flex flex-wrap gap-3 text-sm">
      {order.map((sev) => (
        <span key={sev} className="inline-flex items-center gap-1.5 tabular" title={SEVERITY_STYLE[sev].label}>
          <span className="h-2.5 w-2.5 rounded-full" style={{ background: SEVERITY_STYLE[sev].dot }} aria-hidden="true" />
          <span className="font-semibold">{counts[sev] ?? 0}</span>
          <span className="text-ink-2">{SEVERITY_STYLE[sev].label}</span>
        </span>
      ))}
    </div>
  );
}
