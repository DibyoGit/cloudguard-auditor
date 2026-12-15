"use client";

import { useMemo, useRef, useState } from "react";
import { formatDate } from "@/lib/format";

export interface TrendDatum {
  id: string;
  date: string;
  score: number;
  label: string | null;
}

const W = 640;
const H = 220;
const PAD = { top: 12, right: 16, bottom: 28, left: 36 };
const LINE = "#257de0";

// Single-series line: 2px line, 8px markers with a surface ring, recessive grid,
// crosshair + tooltip on hover, and a table view for screen readers and exact values.
export function ScoreTrendChart({ data }: { data: TrendDatum[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const [showTable, setShowTable] = useState(false);
  const svgRef = useRef<SVGSVGElement>(null);

  const pts = useMemo(() => {
    const innerW = W - PAD.left - PAD.right;
    const innerH = H - PAD.top - PAD.bottom;
    const step = data.length > 1 ? innerW / (data.length - 1) : 0;
    return data.map((d, i) => ({
      ...d,
      x: PAD.left + (data.length > 1 ? i * step : innerW / 2),
      y: PAD.top + innerH - (d.score / 100) * innerH,
    }));
  }, [data]);

  if (data.length === 0) {
    return <p className="py-10 text-center text-sm text-ink-2">Complete a scan to see your score trend.</p>;
  }

  function onMove(e: React.PointerEvent<SVGRectElement>) {
    const svg = svgRef.current;
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    const x = ((e.clientX - rect.left) / rect.width) * W;
    let best = 0;
    pts.forEach((p, i) => {
      if (Math.abs(p.x - x) < Math.abs(pts[best].x - x)) best = i;
    });
    setHover(best);
  }

  const path = pts.map((p, i) => `${i ? "L" : "M"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const h = hover != null ? pts[hover] : null;

  return (
    <div>
      <div className="mb-2 flex justify-end">
        <button className="text-xs text-ink-2 underline-offset-2 hover:underline" onClick={() => setShowTable((v) => !v)}>
          {showTable ? "Show chart" : "Show table"}
        </button>
      </div>
      {showTable ? (
        <table className="w-full text-sm">
          <thead className="text-left text-ink-2">
            <tr>
              <th className="py-1 font-medium">Date</th>
              <th className="py-1 font-medium">Project</th>
              <th className="py-1 text-right font-medium">Score</th>
            </tr>
          </thead>
          <tbody className="tabular">
            {data.map((d) => (
              <tr key={d.id} className="border-t border-hair">
                <td className="py-1">{formatDate(d.date)}</td>
                <td className="py-1">{d.label ?? "—"}</td>
                <td className="py-1 text-right">{d.score}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div className="relative">
          <svg ref={svgRef} viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img" aria-label="Security score over recent scans">
            {[0, 25, 50, 75, 100].map((v) => {
              const y = PAD.top + (H - PAD.top - PAD.bottom) * (1 - v / 100);
              return (
                <g key={v}>
                  <line x1={PAD.left} x2={W - PAD.right} y1={y} y2={y} stroke={v === 0 ? "#c2c2c2" : "#e7e7e7"} strokeWidth={1} />
                  <text x={PAD.left - 8} y={y + 4} textAnchor="end" fontSize={11} fill="#666666" className="tabular">
                    {v}
                  </text>
                </g>
              );
            })}
            {pts.length > 1 && <path d={path} fill="none" stroke={LINE} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />}
            {h && <line x1={h.x} x2={h.x} y1={PAD.top} y2={H - PAD.bottom} stroke="#c2c2c2" strokeWidth={1} />}
            {pts.map((p, i) => (
              <circle key={p.id} cx={p.x} cy={p.y} r={hover === i ? 5 : 4} fill={LINE} stroke="#ffffff" strokeWidth={2} />
            ))}
            <text x={PAD.left} y={H - 8} fontSize={11} fill="#666666">
              {new Date(data[0].date).toLocaleDateString()}
            </text>
            {data.length > 1 && (
              <text x={W - PAD.right} y={H - 8} fontSize={11} fill="#666666" textAnchor="end">
                {new Date(data[data.length - 1].date).toLocaleDateString()}
              </text>
            )}
            <rect
              x={PAD.left}
              y={PAD.top}
              width={W - PAD.left - PAD.right}
              height={H - PAD.top - PAD.bottom}
              fill="transparent"
              onPointerMove={onMove}
              onPointerLeave={() => setHover(null)}
            />
          </svg>
          {h && (
            <div
              className="pointer-events-none absolute z-10 rounded-lg border border-black/10 bg-white px-3 py-2 text-xs shadow-md"
              style={{
                left: `${(h.x / W) * 100}%`,
                top: `${(h.y / H) * 100}%`,
                transform: `translate(${h.x > W * 0.7 ? "calc(-100% - 12px)" : "12px"}, -50%)`,
              }}
            >
              <div className="text-ink-2">{formatDate(h.date)}</div>
              <div className="font-medium text-ink">{h.label ?? "Scan"}</div>
              <div className="tabular text-ink">
                Score <span className="font-semibold">{h.score}</span>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
