import { scoreColor } from "@/lib/format";

export function ScoreBadge({ score, grade, size = "md" }: { score: number | null; grade?: string; size?: "md" | "lg" }) {
  const big = size === "lg";
  return (
    <div className="flex items-baseline gap-1">
      <span className={`${big ? "text-5xl" : "text-xl"} font-bold ${scoreColor(score)}`}>{score ?? "—"}</span>
      <span className={`${big ? "text-base" : "text-xs"} text-ink-2`}>/100{grade && grade !== "-" ? ` · ${grade}` : ""}</span>
    </div>
  );
}
