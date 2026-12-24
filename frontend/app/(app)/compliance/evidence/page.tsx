"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { DemoBadge, NotEntitled, Pill } from "@/components/common/Stat";
import { ApiError, api, del, downloadFile, post } from "@/lib/api";
import { formatBytes, formatDate } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import {
  EVIDENCE_EXTENSIONS,
  EVIDENCE_KEY_PATTERN,
  EVIDENCE_MAX_BYTES,
  type EvidenceCatalogEntry,
  type EvidenceItem,
} from "@/types/modules";

const CUSTOM = "__custom__";

export default function EvidenceLibraryPage() {
  const { me } = useMe();
  const canWrite = me != null && me.role !== "VIEWER";
  const isAdmin = me?.role === "OWNER" || me?.role === "ADMIN";
  const [catalog, setCatalog] = useState<EvidenceCatalogEntry[] | null>(null);
  const [items, setItems] = useState<EvidenceItem[] | null>(null);
  const [keyFilter, setKeyFilter] = useState<string | null>(null);
  const [latestOnly, setLatestOnly] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notEntitled, setNotEntitled] = useState(false);

  // Initial key filter from ?key= (linked from the readiness page).
  useEffect(() => {
    setKeyFilter(new URLSearchParams(window.location.search).get("key") ?? "");
  }, []);

  const fail = useCallback((e: Error) => {
    if (e instanceof ApiError && e.status === 402) setNotEntitled(true);
    else setError(e.message);
  }, []);

  useEffect(() => {
    api<EvidenceCatalogEntry[]>("/evidence/catalog").then(setCatalog, fail);
  }, [fail]);

  const load = useCallback(() => {
    if (keyFilter == null) return;
    const qs = new URLSearchParams();
    if (keyFilter) qs.set("key", keyFilter);
    if (latestOnly) qs.set("latest_only", "true");
    const s = qs.toString();
    api<EvidenceItem[]>(`/evidence${s ? `?${s}` : ""}`).then(setItems, fail);
  }, [keyFilter, latestOnly, fail]);

  useEffect(() => {
    load();
  }, [load]);

  const titles = useMemo(() => new Map((catalog ?? []).map((c) => [c.key, c.title])), [catalog]);

  if (notEntitled) return <NotEntitled module="SOC 2 readiness" />;
  if (error) return <ErrorBox message={error} />;
  if (!catalog) return <Spinner />;

  const remove = async (item: EvidenceItem) => {
    if (!window.confirm(`Delete version ${item.version} of "${item.title}"? This cannot be undone.`)) return;
    setActionError(null);
    try {
      await del(`/evidence/${item.id}`);
      load();
    } catch (e) {
      setActionError((e as Error).message);
    }
  };

  const download = (item: EvidenceItem) => {
    setActionError(null);
    downloadFile(`/evidence/${item.id}/download`, item.file_name ?? `${item.evidence_key}-v${item.version}.json`).catch((e: Error) =>
      setActionError(e.message),
    );
  };

  return (
    <>
      <p className="mb-2 text-sm">
        <Link href="/compliance" className="text-brand hover:underline">
          ← SOC 2 readiness
        </Link>
      </p>
      <PageHeader
        title="Evidence library"
        subtitle={
          <span className="inline-flex flex-wrap items-center gap-2">
            Automated evidence from CloudGuard assessments and documents uploaded by your team. Every upload is versioned.
            {me?.organization.is_demo && <DemoBadge />}
          </span>
        }
      />

      <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
        <div className="space-y-4">
          <div className="card flex flex-wrap items-end gap-4 p-4">
            <div className="min-w-60 flex-1">
              <label className="label" htmlFor="f-key">
                Evidence requirement
              </label>
              <select id="f-key" className="input" value={keyFilter ?? ""} onChange={(e) => setKeyFilter(e.target.value)}>
                <option value="">All evidence</option>
                {catalog.map((c) => (
                  <option key={c.key} value={c.key}>
                    {c.title}
                  </option>
                ))}
                {keyFilter && !titles.has(keyFilter) && <option value={keyFilter}>{keyFilter}</option>}
              </select>
            </div>
            <label className="flex items-center gap-2 pb-2 text-sm">
              <input type="checkbox" checked={latestOnly} onChange={(e) => setLatestOnly(e.target.checked)} />
              Latest version only
            </label>
          </div>

          <ErrorBox message={actionError} />

          {items == null ? (
            <Spinner />
          ) : items.length === 0 ? (
            <EmptyState title="No evidence yet">
              Automated evidence appears after an assessment runs. Upload policies and review records with the form.
            </EmptyState>
          ) : (
            <div className="card overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-left text-ink-2">
                  <tr>
                    <th scope="col" className="px-4 py-2 font-medium">Evidence</th>
                    <th scope="col" className="px-3 py-2 font-medium">Source</th>
                    <th scope="col" className="px-3 py-2 font-medium">Controls</th>
                    <th scope="col" className="px-3 py-2 font-medium">Version</th>
                    <th scope="col" className="px-3 py-2 font-medium">Collected</th>
                    <th scope="col" className="px-4 py-2 font-medium">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((it) => (
                    <tr key={it.id} className="border-t border-hair align-top">
                      <td className="px-4 py-2">
                        <div className="font-medium">{it.title}</div>
                        <div className="font-mono text-xs text-ink-2">{it.evidence_key}</div>
                        {it.file_name && (
                          <div className="text-xs text-ink-2">
                            {it.file_name}
                            {it.file_size != null && ` · ${formatBytes(it.file_size)}`}
                          </div>
                        )}
                        {it.description && <div className="mt-1 text-xs">{it.description}</div>}
                        {it.sha256 && (
                          <div className="mt-1 break-all font-mono text-[10px] text-ink-2" title="SHA-256">
                            SHA-256 {it.sha256}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <Pill tone={it.source === "MANUAL" ? "info" : "neutral"}>{it.source === "MANUAL" ? "Uploaded" : "Automated"}</Pill>
                      </td>
                      <td className="px-3 py-2">
                        <span className="flex flex-wrap gap-1">
                          {it.control_ids.map((c) => (
                            <Link key={c} href={`/compliance/controls/${encodeURIComponent(c)}`} className="font-mono text-xs text-brand hover:underline">
                              {c}
                            </Link>
                          ))}
                        </span>
                      </td>
                      <td className="px-3 py-2 tabular">v{it.version}</td>
                      <td className="px-3 py-2">{formatDate(it.collected_at)}</td>
                      <td className="whitespace-nowrap px-4 py-2 text-right">
                        <button className="text-brand hover:underline" onClick={() => download(it)}>
                          Download<span className="sr-only"> {it.title}</span>
                        </button>
                        {isAdmin && it.source === "MANUAL" && (
                          <button className="ml-3 text-[#b42318] hover:underline" onClick={() => remove(it)}>
                            Delete<span className="sr-only"> {it.title}</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="text-xs text-ink-2">Only owners and admins can delete uploaded evidence. Automated evidence follows your retention policy.</p>
        </div>

        {canWrite && <UploadForm catalog={catalog} onUploaded={load} />}
      </div>
    </>
  );
}

function UploadForm({ catalog, onUploaded }: { catalog: EvidenceCatalogEntry[]; onUploaded: () => void }) {
  const manual = catalog.filter((c) => !c.automated);
  const [choice, setChoice] = useState(manual[0]?.key ?? catalog[0]?.key ?? CUSTOM);
  const [customKey, setCustomKey] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [controls, setControls] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [inputKey, setInputKey] = useState(0);

  const entry = catalog.find((c) => c.key === choice);

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setError(null);
    setDone(null);
    const key = choice === CUSTOM ? customKey.trim() : choice;
    if (!EVIDENCE_KEY_PATTERN.test(key)) return setError("The evidence key may contain lower-case letters, digits, '.', '_' and '-' (3–100 characters).");
    if (!file) return setError("Choose a file to upload.");
    const ext = file.name.includes(".") ? `.${file.name.split(".").pop()!.toLowerCase()}` : "";
    if (!EVIDENCE_EXTENSIONS.includes(ext)) return setError(`Allowed file types: ${EVIDENCE_EXTENSIONS.join(", ")}`);
    if (file.size > EVIDENCE_MAX_BYTES) return setError("Evidence files are limited to 10 MB.");
    const fd = new FormData();
    fd.append("file", file);
    fd.append("evidence_key", key);
    if (title.trim()) fd.append("title", title.trim());
    if (description.trim()) fd.append("description", description.trim());
    if (controls.trim()) fd.append("control_ids", controls.trim());
    setBusy(true);
    try {
      const row = await post<EvidenceItem>("/evidence", fd);
      setDone(`Uploaded ${row.file_name ?? row.title} as version ${row.version}.`);
      setFile(null);
      setTitle("");
      setDescription("");
      setControls("");
      setInputKey((k) => k + 1);
      onUploaded();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="card h-fit space-y-4 p-5" onSubmit={submit}>
      <h2 className="font-semibold">Upload evidence</h2>
      <div>
        <label className="label" htmlFor="u-key">
          Evidence requirement
        </label>
        <select id="u-key" className="input" value={choice} onChange={(e) => setChoice(e.target.value)}>
          {manual.length > 0 && (
            <optgroup label="Manual evidence">
              {manual.map((c) => (
                <option key={c.key} value={c.key}>
                  {c.title}
                </option>
              ))}
            </optgroup>
          )}
          <optgroup label="Normally collected automatically">
            {catalog
              .filter((c) => c.automated)
              .map((c) => (
                <option key={c.key} value={c.key}>
                  {c.title}
                </option>
              ))}
          </optgroup>
          <option value={CUSTOM}>Other (custom key)</option>
        </select>
        {entry && (
          <p className="mt-1 text-xs text-ink-2">
            {entry.guidance && `${entry.guidance} `}Refresh every {entry.freshness_days} days. Controls: {entry.controls.join(", ") || "—"}.
          </p>
        )}
      </div>
      {choice === CUSTOM && (
        <div>
          <label className="label" htmlFor="u-custom">
            Custom evidence key
          </label>
          <input
            id="u-custom"
            className="input font-mono"
            placeholder="manual.vendor_review"
            value={customKey}
            onChange={(e) => setCustomKey(e.target.value)}
            aria-describedby="u-custom-help"
          />
          <p id="u-custom-help" className="mt-1 text-xs text-ink-2">
            Lower-case letters, digits, &apos;.&apos;, &apos;_&apos; and &apos;-&apos;.
          </p>
        </div>
      )}
      <div>
        <label className="label" htmlFor="u-file">
          File
        </label>
        <input
          key={inputKey}
          id="u-file"
          type="file"
          className="input"
          accept={EVIDENCE_EXTENSIONS.join(",")}
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          aria-describedby="u-file-help"
        />
        <p id="u-file-help" className="mt-1 text-xs text-ink-2">
          Accepted: {EVIDENCE_EXTENSIONS.join(", ")}. Maximum 10 MB. Files are stored as-is and never opened or executed by CloudGuard.
          {file && ` Selected: ${file.name} (${formatBytes(file.size)}).`}
        </p>
      </div>
      <div>
        <label className="label" htmlFor="u-title">
          Title (optional)
        </label>
        <input id="u-title" className="input" maxLength={300} value={title} onChange={(e) => setTitle(e.target.value)} />
      </div>
      <div>
        <label className="label" htmlFor="u-desc">
          Description (optional)
        </label>
        <textarea id="u-desc" className="input" rows={3} maxLength={5000} value={description} onChange={(e) => setDescription(e.target.value)} />
      </div>
      <div>
        <label className="label" htmlFor="u-controls">
          Control IDs (optional)
        </label>
        <input
          id="u-controls"
          className="input font-mono"
          placeholder={entry?.controls.join(",") || "CC6.3,CC7.4"}
          maxLength={500}
          value={controls}
          onChange={(e) => setControls(e.target.value)}
          aria-describedby="u-controls-help"
        />
        <p id="u-controls-help" className="mt-1 text-xs text-ink-2">
          Comma-separated. Leave empty to link the controls that require this evidence.
        </p>
      </div>
      <ErrorBox message={error} />
      {done && (
        <p role="status" className="text-sm text-[#006c10]">
          {done}
        </p>
      )}
      <button className="btn-primary" type="submit" disabled={busy}>
        {busy ? "Uploading…" : "Upload"}
      </button>
    </form>
  );
}
