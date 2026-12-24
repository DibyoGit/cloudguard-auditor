"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { DemoBadge, NotEntitled, Pill, StatTile } from "@/components/common/Stat";
import { Meter } from "@/components/charts/Meter";
import { ApiError, api, downloadFile } from "@/lib/api";
import { useMe } from "@/lib/useMe";
import { CONTROL_STATUS_META, CONTROL_STATUSES, EVIDENCE_STATE_META, type ControlRow, type Soc2Response } from "@/types/modules";

const CATEGORY_ORDER = [
  { key: "Security", label: "Security (CC)" },
  { key: "Availability", label: "Availability (A)" },
  { key: "Confidentiality", label: "Confidentiality (C)" },
];

function EvidenceFreshness({ control }: { control: ControlRow }) {
  if (control.evidence.length === 0) return <span className="text-ink-2">No evidence required</span>;
  const count = (s: string) => control.evidence.filter((e) => e.state === s).length;
  return (
    <span className="flex flex-wrap gap-1">
      {(["FRESH", "STALE", "MISSING"] as const).map((s) =>
        count(s) > 0 ? (
          <Pill key={s} tone={EVIDENCE_STATE_META[s].tone}>
            {count(s)} {EVIDENCE_STATE_META[s].label.toLowerCase()}
          </Pill>
        ) : null,
      )}
    </span>
  );
}

export default function CompliancePage() {
  const { me } = useMe();
  const [data, setData] = useState<Soc2Response | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notEntitled, setNotEntitled] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  useEffect(() => {
    api<Soc2Response>("/compliance/soc2").then(setData, (e: Error) => {
      if (e instanceof ApiError && e.status === 402) setNotEntitled(true);
      else setError(e.message);
    });
  }, []);

  // Evidence key -> title, taken from the controls' evidence requirements.
  const evidenceTitles = useMemo(() => {
    const m = new Map<string, string>();
    data?.controls.forEach((c) => c.evidence.forEach((e) => m.set(e.key, e.title)));
    return m;
  }, [data]);

  if (notEntitled) return <NotEntitled module="SOC 2 readiness" />;
  if (error) return <ErrorBox message={error} />;
  if (!data) return <Spinner />;

  const { summary, controls } = data;
  const exportPackage = async () => {
    setExporting(true);
    setExportError(null);
    try {
      await downloadFile("/compliance/soc2/export", "cloudguard-soc2-export.zip");
    } catch (e) {
      setExportError((e as Error).message);
    } finally {
      setExporting(false);
    }
  };

  const groups = CATEGORY_ORDER.map((g) => ({ ...g, rows: controls.filter((c) => c.category === g.key) }));
  const other = controls.filter((c) => !CATEGORY_ORDER.some((g) => g.key === c.category));
  if (other.length) groups.push({ key: "Other", label: "Other", rows: other });

  return (
    <>
      <PageHeader
        title="SOC 2 technical readiness"
        subtitle={
          <span className="inline-flex flex-wrap items-center gap-2">
            {summary.controls} technical controls mapped to the Trust Services Criteria.
            {me?.organization.is_demo && <DemoBadge />}
          </span>
        }
        actions={
          <>
            <Link href="/compliance/evidence" className="btn-secondary">
              Evidence library
            </Link>
            <button className="btn-primary" onClick={exportPackage} disabled={exporting}>
              {exporting ? "Preparing…" : "Export audit package"}
            </button>
          </>
        }
      />

      <div role="note" className="mb-6 rounded-lg border border-[#f0d48a] bg-[#fff8e6] px-4 py-3 text-sm text-[#5c3b00]">
        <p className="font-semibold">Readiness indicator, not a SOC 2 report</p>
        <p className="mt-1">{summary.disclaimer}</p>
        <p className="mt-1">Automated checks do not establish SOC 2 compliance or replace an independent auditor.</p>
      </div>

      <div className="mb-4">
        <ErrorBox message={exportError} />
      </div>

      <div className="grid gap-4 lg:grid-cols-[1.2fr_2fr]">
        <div className="card p-5">
          <div className="text-sm text-ink-2">Readiness</div>
          <div className="mt-1 text-3xl font-bold tabular">{summary.readiness_pct == null ? "—" : `${summary.readiness_pct}%`}</div>
          <div className="mt-3">
            <Meter value={summary.readiness_pct ?? 0} label="SOC 2 technical readiness" />
          </div>
          <p className="mt-2 text-xs text-ink-2">Compliant controls count fully, partially compliant controls count half.</p>
        </div>
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          {CONTROL_STATUSES.map((s) => (
            <StatTile
              key={s}
              label={CONTROL_STATUS_META[s].label}
              value={summary.status_counts[s] ?? 0}
              hint={<Pill tone={CONTROL_STATUS_META[s].tone}>{CONTROL_STATUS_META[s].label}</Pill>}
            />
          ))}
        </div>
      </div>

      {controls.length === 0 ? (
        <div className="mt-6">
          <EmptyState title="No controls available" />
        </div>
      ) : (
        groups
          .filter((g) => g.rows.length > 0)
          .map((g) => (
            <section key={g.key} className="card mt-6 overflow-x-auto">
              <h2 className="border-b border-hair px-5 py-3 font-semibold">{g.label}</h2>
              <table className="w-full text-sm">
                <thead className="text-left text-ink-2">
                  <tr>
                    <th scope="col" className="px-5 py-2 font-medium">Control</th>
                    <th scope="col" className="px-3 py-2 font-medium">Title</th>
                    <th scope="col" className="px-3 py-2 font-medium">Status</th>
                    <th scope="col" className="px-3 py-2 font-medium">Open findings</th>
                    <th scope="col" className="px-3 py-2 font-medium">Owner</th>
                    <th scope="col" className="px-3 py-2 font-medium">Evidence</th>
                    <th scope="col" className="px-5 py-2 font-medium">
                      <span className="sr-only">Details</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {g.rows.map((c) => (
                    <tr key={c.id} className="border-t border-hair align-top">
                      <td className="px-5 py-2 font-mono text-xs font-semibold">{c.id}</td>
                      <td className="px-3 py-2">{c.title}</td>
                      <td className="px-3 py-2">
                        <span className="flex flex-wrap items-center gap-1">
                          <Pill tone={CONTROL_STATUS_META[c.status].tone}>{CONTROL_STATUS_META[c.status].label}</Pill>
                          {c.status !== c.computed_status && <span className="text-xs text-ink-2">(overridden)</span>}
                        </span>
                      </td>
                      <td className="px-3 py-2 tabular">{c.open_findings}</td>
                      <td className="px-3 py-2">{c.owner_name ?? <span className="text-ink-2">Unassigned</span>}</td>
                      <td className="px-3 py-2">
                        <EvidenceFreshness control={c} />
                      </td>
                      <td className="px-5 py-2 text-right">
                        <Link href={`/compliance/controls/${encodeURIComponent(c.id)}`} className="text-brand hover:underline">
                          Details<span className="sr-only"> for {c.id}</span>
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          ))
      )}

      <div className="mt-6 grid gap-4 md:grid-cols-2">
        <EvidenceList title="Missing evidence" tone="critical" label="Missing" keys={summary.missing_evidence} titles={evidenceTitles} />
        <EvidenceList title="Stale evidence" tone="warning" label="Stale" keys={summary.stale_evidence} titles={evidenceTitles} />
      </div>
    </>
  );
}

function EvidenceList({
  title,
  keys,
  titles,
  tone,
  label,
}: {
  title: string;
  keys: string[];
  titles: Map<string, string>;
  tone: "critical" | "warning";
  label: string;
}) {
  return (
    <section className="card p-5">
      <h2 className="font-semibold">
        {title} <span className="tabular text-ink-2">({keys.length})</span>
      </h2>
      {keys.length === 0 ? (
        <p className="mt-2 text-sm text-ink-2">None.</p>
      ) : (
        <ul className="mt-2 space-y-2 text-sm">
          {keys.map((k) => (
            <li key={k} className="flex items-center justify-between gap-3">
              <span>
                <Link href={`/compliance/evidence?key=${encodeURIComponent(k)}`} className="hover:underline">
                  {titles.get(k) ?? k}
                </Link>
                <span className="ml-2 font-mono text-xs text-ink-2">{k}</span>
              </span>
              <Pill tone={tone}>{label}</Pill>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
