"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { CodeBlock } from "@/components/common/CodeBlock";
import { ErrorBox, Spinner } from "@/components/common/Feedback";
import { ScoreBadge } from "@/components/common/ScoreBadge";
import { SeverityCountsRow } from "@/components/common/SeverityBadge";
import { StatusBadge } from "@/components/common/StatusBadge";
import { FindingCard } from "@/components/findings/FindingCard";
import { FindingsPanel } from "@/components/findings/FindingsPanel";
import { api, del, downloadReport, post } from "@/lib/api";
import { CATEGORY_LABEL, PROFILES, formatBytes, formatDate } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import type { Comparison, CorrectedFile, Finding, Scan, ScanDetail } from "@/types";

type Tab = "findings" | "corrected" | "comparison" | "scope";
const ACTIVE = new Set(["PENDING", "QUEUED", "RUNNING"]);

export default function ScanPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const { me } = useMe();
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [corrected, setCorrected] = useState<CorrectedFile[] | null>(null);
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [tab, setTab] = useState<Tab>("findings");
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);
  const canWrite = me?.role !== "VIEWER";

  const load = useCallback(async () => {
    try {
      const s = await api<ScanDetail>(`/scans/${id}`);
      setScan(s);
      if (s.status === "COMPLETED") setFindings(await api<Finding[]>(`/scans/${id}/findings`));
    } catch (e) {
      setError((e as Error).message);
    }
  }, [id]);

  useEffect(() => {
    void load();
  }, [load]);

  // poll while the worker is processing the scan
  useEffect(() => {
    if (!scan || !ACTIVE.has(scan.status)) return;
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, [scan, load]);

  useEffect(() => {
    if (tab === "corrected" && !corrected) api<CorrectedFile[]>(`/scans/${id}/corrected`).then(setCorrected, (e: Error) => setError(e.message));
    if (tab === "comparison" && !comparison) api<Comparison>(`/scans/${id}/comparison`).then(setComparison, (e: Error) => setError(e.message));
  }, [tab, id, corrected, comparison]);

  async function onTriaged(updated: Finding) {
    setFindings((list) => list.map((f) => (f.id === updated.id ? updated : f)));
    setScan(await api<ScanDetail>(`/scans/${id}`));
  }

  async function onDownload() {
    setDownloading(true);
    try {
      await downloadReport(id);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setDownloading(false);
    }
  }

  if (error && !scan) return <ErrorBox message={error} />;
  if (!scan) return <Spinner />;
  const active = ACTIVE.has(scan.status);

  return (
    <>
      <div className="mb-2 text-sm text-ink-2">
        <Link href={scan.account_id ? `/cloud/accounts/${scan.account_id}` : `/projects/${scan.project_id}`} className="hover:underline">
          {scan.project_name ?? "Account"}
        </Link>{" "}
        / {scan.account_id ? "Assessment" : "Scan"}
      </div>
      <div className="card mb-6 flex flex-wrap items-center gap-6 p-6">
        <ScoreBadge score={scan.security_score} grade={scan.grade} size="lg" />
        <div className="min-w-64 flex-1 space-y-2">
          <div className="flex items-center gap-3">
            <StatusBadge status={scan.status} />
            <span className="text-sm text-ink-2">{formatDate(scan.created_at)}</span>
            <span className="rounded bg-neutral-100 px-1.5 py-0.5 text-xs text-ink-2">{PROFILES[scan.profile]?.name ?? scan.profile}</span>
          </div>
          {scan.source === "CLI" && <SourceLine scan={scan} />}
          {scan.status === "COMPLETED" && <SeverityCountsRow counts={scan.severity_counts} />}
          {active && <p className="text-sm text-ink-2">Scanning your files. This page refreshes automatically.</p>}
          {scan.error_message && <ErrorBox message={scan.error_message} />}
        </div>
        <div className="flex gap-2">
          {scan.status === "COMPLETED" && (
            <button className="btn-primary" onClick={onDownload} disabled={downloading}>
              {downloading ? "Preparing PDF…" : "Download PDF report"}
            </button>
          )}
          {canWrite && active && (
            <button className="btn-secondary" onClick={async () => setScan(await post<ScanDetail>(`/scans/${id}/cancel`).then(() => api<ScanDetail>(`/scans/${id}`)))}>
              Cancel
            </button>
          )}
          {canWrite && !active && (
            <button
              className="btn-secondary"
              onClick={async () => {
                if (!confirm("Delete this scan, its files and findings permanently?")) return;
                await del(`/scans/${id}`);
                router.push(scan.account_id ? `/cloud/accounts/${scan.account_id}` : `/projects/${scan.project_id}`);
              }}
            >
              Delete
            </button>
          )}
        </div>
      </div>
      <ErrorBox message={error} />

      {scan.status === "COMPLETED" && (
        <>
          {Object.keys(scan.category_counts).length > 0 && (
            <div className="mb-6 grid gap-3 md:grid-cols-4">
              {Object.entries(scan.category_counts).map(([cat, n]) => (
                <div key={cat} className="card px-4 py-3">
                  <div className="text-xs text-ink-2">{CATEGORY_LABEL[cat as keyof typeof CATEGORY_LABEL]}</div>
                  <div className="text-xl font-semibold tabular">{n} findings</div>
                </div>
              ))}
            </div>
          )}
          <div className="mb-4 flex gap-1 border-b border-hair" role="tablist">
            {(
              [
                ["findings", `Findings (${findings.length})`],
                ["corrected", "Corrected configurations"],
                ["comparison", "Compare with previous"],
                ["scope", "Scope & engines"],
              ] as [Tab, string][]
            ).map(([key, label]) => (
              <button
                key={key}
                role="tab"
                aria-selected={tab === key}
                onClick={() => setTab(key)}
                className={`-mb-px border-b-2 px-4 py-2 text-sm ${tab === key ? "border-brand font-medium text-ink" : "border-transparent text-ink-2 hover:text-ink"}`}
              >
                {label}
              </button>
            ))}
          </div>

          {tab === "findings" && <FindingsPanel findings={findings} canTriage={canWrite} onTriaged={onTriaged} />}

          {tab === "corrected" &&
            (!corrected ? (
              <Spinner />
            ) : (
              <div className="space-y-6">
                {corrected.map((c) => (
                  <div key={c.artifact_id} className="card p-4">
                    <div className="mb-2 flex items-center justify-between">
                      <span className="font-mono text-sm">{c.original_name}</span>
                      <span className="text-xs text-ink-2">{CATEGORY_LABEL[c.kind]}</span>
                    </div>
                    <p className="mb-3 text-sm text-ink-2">{c.note}</p>
                    {c.corrected && <CodeBlock code={c.corrected} />}
                  </div>
                ))}
              </div>
            ))}

          {tab === "comparison" &&
            (!comparison ? (
              <Spinner />
            ) : !comparison.previous_scan_id ? (
              <div className="card p-6 text-sm text-ink-2">This is the first completed scan of this project. Run another scan after fixing issues to compare.</div>
            ) : (
              <div className="space-y-6">
                <div className="card flex flex-wrap gap-8 p-5 text-sm">
                  <div>
                    <div className="text-ink-2">Previous score</div>
                    <div className="text-2xl font-semibold">{comparison.previous_score ?? "—"}</div>
                  </div>
                  <div>
                    <div className="text-ink-2">Change</div>
                    <div className={`text-2xl font-semibold ${(comparison.score_delta ?? 0) >= 0 ? "text-[#006c10]" : "text-[#b42318]"}`}>
                      {(comparison.score_delta ?? 0) > 0 ? "▲ +" : (comparison.score_delta ?? 0) < 0 ? "▼ " : ""}
                      {comparison.score_delta ?? 0}
                    </div>
                  </div>
                  <div>
                    <div className="text-ink-2">New / resolved / unchanged</div>
                    <div className="text-2xl font-semibold tabular">
                      {comparison.new.length} / {comparison.resolved.length} / {comparison.unchanged_count}
                    </div>
                  </div>
                  <Link href={`/scans/${comparison.previous_scan_id}`} className="self-center text-brand hover:underline">
                    Open previous scan
                  </Link>
                </div>
                <section>
                  <h3 className="mb-2 font-semibold">New findings</h3>
                  {comparison.new.length === 0 ? <p className="text-sm text-ink-2">None.</p> : (
                    <div className="space-y-2">{comparison.new.map((f) => <FindingCard key={f.id} finding={f} canTriage={false} />)}</div>
                  )}
                </section>
                <section>
                  <h3 className="mb-2 font-semibold">Resolved since previous scan</h3>
                  {comparison.resolved.length === 0 ? <p className="text-sm text-ink-2">None.</p> : (
                    <div className="space-y-2">{comparison.resolved.map((f) => <FindingCard key={f.id} finding={f} canTriage={false} />)}</div>
                  )}
                </section>
              </div>
            ))}

          {tab === "scope" && (
            <div className="grid gap-6 md:grid-cols-2">
              <div className="card p-4">
                <h3 className="mb-2 font-semibold">Files</h3>
                {scan.source === "CLI" && (
                  <p className="mb-2 text-xs text-ink-2">Scanned in your environment by the CloudGuard CLI. File contents were not uploaded.</p>
                )}
                <ul className="divide-y divide-hair text-sm">
                  {scan.artifacts.map((a) => (
                    <li key={a.id} className="flex justify-between gap-2 py-2">
                      <span className="font-mono">{a.original_name}</span>
                      <span className="shrink-0 text-ink-2">
                        {CATEGORY_LABEL[a.kind]}
                        {a.file_size > 0 && ` · ${formatBytes(a.file_size)}`}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
              <div className="card p-4">
                <h3 className="mb-2 font-semibold">Scanning engines</h3>
                <ul className="divide-y divide-hair text-sm">
                  {scan.scanner_runs.map((r) => (
                    <li key={r.id} className="py-2">
                      <div className="flex justify-between">
                        <span className="font-medium">
                          {r.scanner_name} {r.scanner_version && <span className="text-ink-2">{r.scanner_version}</span>}
                        </span>
                        <span className="text-ink-2">
                          {r.status.toLowerCase()}
                          {r.status === "COMPLETED" ? ` · ${r.findings_count} findings` : ""}
                        </span>
                      </div>
                      {r.error_message && <p className="mt-0.5 text-xs text-ink-2">{r.error_message}</p>}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </>
      )}
    </>
  );
}

function SourceLine({ scan }: { scan: Scan }) {
  const ref = [scan.repository, scan.branch].filter(Boolean).join(" @ ");
  return (
    <p className="text-sm text-ink-2">
      <span className="mr-2 rounded bg-neutral-100 px-1.5 py-0.5 text-xs font-medium text-ink">CLI</span>
      {ref}
      {scan.commit_sha && <span className="ml-2 font-mono text-xs">{scan.commit_sha.slice(0, 8)}</span>}
      {scan.ci_url && (
        <a href={scan.ci_url} target="_blank" rel="noopener noreferrer" className="ml-2 text-brand hover:underline">
          Pipeline
        </a>
      )}
    </p>
  );
}
