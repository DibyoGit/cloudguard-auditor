"use client";

import { useMemo, useState } from "react";
import { EmptyState } from "@/components/common/Feedback";
import { FindingCard } from "@/components/findings/FindingCard";
import { CATEGORY_LABEL, SEVERITIES, SEVERITY_STYLE } from "@/lib/format";
import type { Category, Finding, Severity } from "@/types";

export function FindingsPanel({
  findings,
  canTriage,
  onTriaged,
}: {
  findings: Finding[];
  canTriage: boolean;
  onTriaged: (f: Finding) => void;
}) {
  const [severity, setSeverity] = useState<Severity | "ALL">("ALL");
  const [category, setCategory] = useState<Category | "ALL">("ALL");
  const [query, setQuery] = useState("");

  const categories = useMemo(() => Array.from(new Set(findings.map((f) => f.category))), [findings]);
  const shown = findings.filter(
    (f) =>
      (severity === "ALL" || f.severity === severity) &&
      (category === "ALL" || f.category === category) &&
      (!query || `${f.title} ${f.rule_id} ${f.file_path} ${f.resource}`.toLowerCase().includes(query.toLowerCase())),
  );

  if (findings.length === 0) return <EmptyState title="No findings">The assessed configuration passed every check.</EmptyState>;

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <select className="input w-auto" value={severity} onChange={(e) => setSeverity(e.target.value as Severity | "ALL")} aria-label="Severity">
          <option value="ALL">All severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {SEVERITY_STYLE[s].label} ({findings.filter((f) => f.severity === s).length})
            </option>
          ))}
        </select>
        <select className="input w-auto" value={category} onChange={(e) => setCategory(e.target.value as Category | "ALL")} aria-label="Module">
          <option value="ALL">All modules</option>
          {categories.map((c) => (
            <option key={c} value={c}>{CATEGORY_LABEL[c]}</option>
          ))}
        </select>
        <input className="input max-w-xs" placeholder="Search title, rule, file…" value={query} onChange={(e) => setQuery(e.target.value)} />
        <span className="ml-auto text-sm text-ink-2 tabular">
          {shown.length} of {findings.length}
        </span>
      </div>
      <div className="space-y-2">
        {shown.map((f) => (
          <FindingCard key={f.id} finding={f} canTriage={canTriage} onTriaged={onTriaged} />
        ))}
      </div>
    </div>
  );
}
