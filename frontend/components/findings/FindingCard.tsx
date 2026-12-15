"use client";

import { useState } from "react";
import { CodeBlock } from "@/components/common/CodeBlock";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { patch } from "@/lib/api";
import { CATEGORY_LABEL } from "@/lib/format";
import type { Finding, FindingStatus } from "@/types";

const STATUS_LABEL: Record<FindingStatus, string> = {
  OPEN: "Open",
  ACCEPTED_RISK: "Accepted risk",
  FALSE_POSITIVE: "False positive",
  RESOLVED: "Resolved",
};

export function FindingCard({
  finding,
  canTriage,
  onTriaged,
}: {
  finding: Finding;
  canTriage: boolean;
  onTriaged?: (f: Finding) => void;
}) {
  const [open, setOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const f = finding;
  const location = f.file_path ? `${f.file_path}${f.line_number ? `:${f.line_number}` : ""}` : null;

  async function triage(status: FindingStatus) {
    setSaving(true);
    try {
      onTriaged?.(await patch<Finding>(`/findings/${f.id}`, { status }));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className={`card ${f.status !== "OPEN" ? "opacity-60" : ""}`}>
      <button type="button" onClick={() => setOpen((v) => !v)} className="flex w-full items-start gap-3 px-4 py-3 text-left" aria-expanded={open}>
        <SeverityBadge severity={f.severity} />
        <div className="min-w-0 flex-1">
          <div className="font-medium">{f.title}</div>
          <div className="mt-0.5 flex flex-wrap gap-x-3 text-xs text-ink-2">
            <span>{CATEGORY_LABEL[f.category]}</span>
            {location && <span className="font-mono">{location}</span>}
            {f.resource && <span className="font-mono">{f.resource}</span>}
            <span>
              {f.rule_id} · {f.scanner}
            </span>
            {f.status !== "OPEN" && <span className="font-medium">{STATUS_LABEL[f.status]}</span>}
          </div>
        </div>
        <span className="text-ink-2" aria-hidden="true">{open ? "−" : "+"}</span>
      </button>
      {open && (
        <div className="space-y-4 border-t border-hair px-4 py-4 text-sm">
          {f.description && <p>{f.description}</p>}
          {f.compliance && (
            <p className="text-xs">
              <span className="font-semibold text-ink-2">Mapped controls: </span>
              {f.compliance}
            </p>
          )}
          {f.evidence && <CodeBlock code={f.evidence} label="Evidence" />}
          {f.remediation && (
            <div>
              <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-2">How to fix</div>
              <p>{f.remediation}</p>
            </div>
          )}
          {f.fix_snippet && <CodeBlock code={f.fix_snippet} label="Suggested configuration" />}
          {f.reference_url && /^https?:\/\//.test(f.reference_url) && (
            <a href={f.reference_url} target="_blank" rel="noopener noreferrer" className="text-xs text-brand hover:underline">
              Reference documentation ↗
            </a>
          )}
          {canTriage && (
            <div className="flex items-center gap-2 border-t border-hair pt-3">
              <label htmlFor={`st-${f.id}`} className="text-xs text-ink-2">Triage</label>
              <select
                id={`st-${f.id}`}
                className="input w-auto py-1 text-xs"
                value={f.status}
                disabled={saving}
                onChange={(e) => triage(e.target.value as FindingStatus)}
              >
                {(Object.keys(STATUS_LABEL) as FindingStatus[]).map((s) => (
                  <option key={s} value={s}>{STATUS_LABEL[s]}</option>
                ))}
              </select>
              <span className="text-xs text-ink-2">Accepted risks and false positives do not lower the score.</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
