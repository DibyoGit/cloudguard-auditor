// Single headline numbers. A stat tile is not a chart: no colour encoding beyond the value ink.
export function StatTile({
  label,
  value,
  hint,
  valueClass = "",
  href,
}: {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  valueClass?: string;
  href?: string;
}) {
  const body = (
    <>
      <div className="text-sm text-ink-2">{label}</div>
      <div className={`mt-1 text-3xl font-bold tabular ${valueClass}`}>{value}</div>
      {hint && <div className="mt-1 text-xs text-ink-2">{hint}</div>}
    </>
  );
  return href ? (
    <a href={href} className="card block p-5 hover:border-black/25">
      {body}
    </a>
  ) : (
    <div className="card p-5">{body}</div>
  );
}

// Labelled status pill for non-severity states (account status, control status, remediation status).
const TONES = {
  good: "bg-[#e6f4ea] text-[#006c10]",
  warning: "bg-[#fff4d6] text-[#7a4a00]",
  critical: "bg-[#fdecec] text-[#b42318]",
  neutral: "bg-neutral-100 text-neutral-700",
  info: "bg-[#e8f1fc] text-[#1757ac]",
} as const;

export type Tone = keyof typeof TONES;

export function Pill({ tone = "neutral", children }: { tone?: Tone; children: React.ReactNode }) {
  return <span className={`inline-flex shrink-0 items-center rounded px-2 py-0.5 text-xs font-medium ${TONES[tone]}`}>{children}</span>;
}

export function DemoBadge() {
  return (
    <span className="inline-flex items-center rounded border border-dashed border-[#a15c00] px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[#a15c00]">
      Demo data
    </span>
  );
}

// Shown on pages whose module is not part of the tenant's package (the API answers 402).
export function NotEntitled({ module }: { module: string }) {
  return (
    <div className="card px-6 py-12 text-center">
      <p className="font-medium">{module} is not included in your package</p>
      <p className="mt-1 text-sm text-ink-2">Ask your CloudGuard administrator to enable it for your organization.</p>
    </div>
  );
}
