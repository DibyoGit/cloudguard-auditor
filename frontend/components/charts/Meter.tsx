// Horizontal part-of-whole meter for a single value (readiness %, budget used). Value is always
// printed as text next to it; the colour only reinforces the threshold state.
export function Meter({ value, max = 100, label, warnAt, critAt }: { value: number; max?: number; label: string; warnAt?: number; critAt?: number }) {
  const pct = Math.max(0, Math.min(100, (value / max) * 100));
  const color = critAt != null && value >= critAt ? "#dc3c3d" : warnAt != null && value >= warnAt ? "#fbb315" : "#257de0";
  return (
    <div className="h-2 w-full overflow-hidden rounded-full bg-neutral-100" role="meter" aria-label={label} aria-valuenow={value} aria-valuemin={0} aria-valuemax={max}>
      <div className="h-full rounded-full" style={{ width: `${pct}%`, background: color }} />
    </div>
  );
}
