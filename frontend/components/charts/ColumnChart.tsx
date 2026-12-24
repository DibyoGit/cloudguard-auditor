"use client";

import { useState } from "react";

export interface ColumnDatum {
  label: string;
  value: number;
  note?: string;
}

const W = 640;
const H = 200;
const PAD = { top: 12, right: 8, bottom: 28, left: 56 };
const FILL = "#257de0";

// Single-series column chart (e.g. monthly spend). Thin columns with 4px rounded tops anchored to
// the baseline, 2px gaps, recessive grid, per-column hover tooltip and a table view.
export function ColumnChart({
  data,
  format = (v) => v.toLocaleString(),
  empty = "No data yet.",
  caption,
}: {
  data: ColumnDatum[];
  format?: (v: number) => string;
  empty?: string;
  caption: string;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const [table, setTable] = useState(false);
  if (data.length === 0) return <p className="py-10 text-center text-sm text-ink-2">{empty}</p>;

  const max = Math.max(...data.map((d) => d.value), 1);
  const nice = niceMax(max);
  const innerW = W - PAD.left - PAD.right;
  const innerH = H - PAD.top - PAD.bottom;
  const slot = innerW / data.length;
  const barW = Math.max(4, Math.min(36, slot - 2));
  const ticks = [0, nice / 2, nice];

  return (
    <figure className="mt-3">
      <div className="relative">
        <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img" aria-label={caption}>
          {ticks.map((t) => {
            const y = PAD.top + innerH - (t / nice) * innerH;
            return (
              <g key={t}>
                <line x1={PAD.left} x2={W - PAD.right} y1={y} y2={y} stroke="#e7e7e7" strokeWidth={1} />
                <text x={PAD.left - 6} y={y + 4} textAnchor="end" fontSize={11} fill="#666">
                  {format(t)}
                </text>
              </g>
            );
          })}
          {data.map((d, i) => {
            const h = (d.value / nice) * innerH;
            const x = PAD.left + i * slot + (slot - barW) / 2;
            const y = PAD.top + innerH - h;
            const r = Math.min(4, barW / 2, h);
            return (
              <g key={d.label} onPointerEnter={() => setHover(i)} onPointerLeave={() => setHover(null)}>
                <rect x={PAD.left + i * slot} y={PAD.top} width={slot} height={innerH} fill="transparent" />
                <path
                  d={`M${x},${y + h} V${y + r} Q${x},${y} ${x + r},${y} H${x + barW - r} Q${x + barW},${y} ${x + barW},${y + r} V${y + h} Z`}
                  fill={FILL}
                  opacity={hover == null || hover === i ? 1 : 0.55}
                />
                {(data.length <= 12 || i % Math.ceil(data.length / 12) === 0) && (
                  <text x={x + barW / 2} y={H - 8} textAnchor="middle" fontSize={11} fill="#666">
                    {d.label}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
        {hover != null && (
          <div
            className="pointer-events-none absolute top-0 rounded-md border border-black/10 bg-white px-2 py-1 text-xs shadow-sm"
            style={{ left: `${((PAD.left + (hover + 0.5) * slot) / W) * 100}%`, transform: "translateX(-50%)" }}
          >
            <div className="font-medium">{data[hover].label}</div>
            <div className="tabular">{format(data[hover].value)}</div>
            {data[hover].note && <div className="text-ink-2">{data[hover].note}</div>}
          </div>
        )}
      </div>
      <figcaption className="mt-1 flex justify-between text-xs text-ink-2">
        <span>{caption}</span>
        <button className="hover:text-ink" onClick={() => setTable((t) => !t)}>
          {table ? "Hide table" : "Show table"}
        </button>
      </figcaption>
      {table && (
        <table className="mt-2 w-full text-sm">
          <tbody>
            {data.map((d) => (
              <tr key={d.label} className="border-t border-hair">
                <td className="py-1">{d.label}</td>
                <td className="py-1 text-right tabular">{format(d.value)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </figure>
  );
}

function niceMax(v: number): number {
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}
