import type { ScanStatus } from "@/types";

const STYLE: Record<ScanStatus, string> = {
  PENDING: "bg-neutral-100 text-neutral-700",
  QUEUED: "bg-neutral-100 text-neutral-700",
  RUNNING: "bg-[#e8f1fc] text-[#1757ac]",
  COMPLETED: "bg-[#e7f6e9] text-[#006c10]",
  FAILED: "bg-[#fdecec] text-[#b42318]",
  CANCELLED: "bg-neutral-100 text-neutral-500",
};

export function StatusBadge({ status }: { status: ScanStatus }) {
  const active = status === "RUNNING" || status === "QUEUED" || status === "PENDING";
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${STYLE[status]}`}>
      {active && <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-current" aria-hidden="true" />}
      {status.charAt(0) + status.slice(1).toLowerCase()}
    </span>
  );
}
