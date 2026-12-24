"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { DemoBadge, NotEntitled, Pill } from "@/components/common/Stat";
import { ApiError, api, downloadFile, patch, post } from "@/lib/api";
import { MODULE_LABEL, formatBytes, formatDate } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import {
  CONTROL_STATUSES,
  CONTROL_STATUS_META,
  EVIDENCE_EXTENSIONS,
  EVIDENCE_MAX_BYTES,
  EVIDENCE_STATE_META,
  type ControlDetail,
  type ControlStatus,
  type ControlUpdate,
  type EvidenceItem,
  type Member,
} from "@/types/modules";

export default function ControlDetailPage() {
  const { id } = useParams<{ id: string }>();
  const controlId = decodeURIComponent(id);
  const { me } = useMe();
  const canWrite = me != null && me.role !== "VIEWER";
  const [control, setControl] = useState<ControlDetail | null>(null);
  const [members, setMembers] = useState<Member[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notEntitled, setNotEntitled] = useState(false);

  const load = useCallback(() => {
    api<ControlDetail>(`/compliance/soc2/controls/${encodeURIComponent(controlId)}`).then(setControl, (e: Error) => {
      if (e instanceof ApiError && e.status === 402) setNotEntitled(true);
      else setError(e.message);
    });
  }, [controlId]);

  useEffect(() => {
    load();
    api<Member[]>("/members").then(setMembers, () => setMembers([]));
  }, [load]);

  if (notEntitled) return <NotEntitled module="SOC 2 readiness" />;
  if (error) return <ErrorBox message={error} />;
  if (!control) return <Spinner />;

  const meta = CONTROL_STATUS_META[control.status];
  const overridden = control.status !== control.computed_status || Boolean(control.override_reason);

  return (
    <>
      <p className="mb-2 text-sm">
        <Link href="/compliance" className="text-brand hover:underline">
          ← SOC 2 readiness
        </Link>
      </p>
      <PageHeader
        title={`${control.id} · ${control.title}`}
        subtitle={
          <span className="inline-flex flex-wrap items-center gap-2">
            {control.category}
            <Pill tone={meta.tone}>{meta.label}</Pill>
            {overridden && <span className="text-xs">Computed status: {CONTROL_STATUS_META[control.computed_status].label}</span>}
            {me?.organization.is_demo && <DemoBadge />}
          </span>
        }
      />

      <div role="note" className="mb-6 rounded-lg border border-[#f0d48a] bg-[#fff8e6] px-4 py-3 text-sm text-[#5c3b00]">
        {control.disclaimer} Automated checks do not establish SOC 2 compliance or replace an independent auditor.
      </div>

      <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
        <div className="space-y-6">
          <section className="card p-5">
            <h2 className="font-semibold">Description</h2>
            <p className="mt-2 text-sm">{control.description}</p>
            {control.guidance && <p className="mt-2 text-sm text-ink-2">{control.guidance}</p>}
            {!control.assessed && (
              <p className="mt-2 text-sm text-ink-2">No relevant assessment has run and no evidence has been collected for this control yet.</p>
            )}
            {control.override_reason && (
              <div className="mt-3 rounded-lg bg-neutral-50 p-3 text-sm">
                <span className="font-medium">Override reason: </span>
                {control.override_reason}
              </div>
            )}
          </section>

          <section className="card overflow-x-auto">
            <h2 className="border-b border-hair px-5 py-3 font-semibold">
              Mapped automated checks <span className="tabular text-ink-2">({control.open_findings} open findings)</span>
            </h2>
            {control.findings.length === 0 ? (
              <p className="px-5 py-4 text-sm text-ink-2">
                {control.assessed ? "No open findings are mapped to this control." : "Not assessed yet."}
              </p>
            ) : (
              <table className="w-full text-sm">
                <thead className="text-left text-ink-2">
                  <tr>
                    <th scope="col" className="px-5 py-2 font-medium">Severity</th>
                    <th scope="col" className="px-3 py-2 font-medium">Finding</th>
                    <th scope="col" className="px-3 py-2 font-medium">Module</th>
                    <th scope="col" className="px-5 py-2 font-medium">Resource</th>
                  </tr>
                </thead>
                <tbody>
                  {control.findings.map((f) => (
                    <tr key={f.id} className="border-t border-hair align-top">
                      <td className="px-5 py-2">
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className="px-3 py-2">
                        <Link href={`/scans/${f.scan_id}`} className="hover:underline">
                          {f.title}
                        </Link>
                        <div className="font-mono text-xs text-ink-2">{f.rule_id}</div>
                      </td>
                      <td className="px-3 py-2">{MODULE_LABEL[f.module] ?? f.module}</td>
                      <td className="break-all px-5 py-2 font-mono text-xs">{f.resource ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <section className="card overflow-x-auto">
            <h2 className="border-b border-hair px-5 py-3 font-semibold">Evidence requirements</h2>
            {control.evidence.length === 0 ? (
              <p className="px-5 py-4 text-sm text-ink-2">No evidence is required for this control.</p>
            ) : (
              <table className="w-full text-sm">
                <thead className="text-left text-ink-2">
                  <tr>
                    <th scope="col" className="px-5 py-2 font-medium">Evidence</th>
                    <th scope="col" className="px-3 py-2 font-medium">Type</th>
                    <th scope="col" className="px-3 py-2 font-medium">State</th>
                    <th scope="col" className="px-3 py-2 font-medium">Collected</th>
                    <th scope="col" className="px-3 py-2 font-medium">Version</th>
                    <th scope="col" className="px-5 py-2 font-medium">
                      <span className="sr-only">Download</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {control.evidence.map((e) => (
                    <tr key={e.key} className="border-t border-hair align-top">
                      <td className="px-5 py-2">
                        <div className="font-medium">{e.title}</div>
                        <div className="font-mono text-xs text-ink-2">{e.key}</div>
                        {e.guidance && <div className="mt-1 text-xs text-ink-2">{e.guidance}</div>}
                      </td>
                      <td className="px-3 py-2">{e.automated ? "Automated" : "Manual upload"}</td>
                      <td className="px-3 py-2">
                        <Pill tone={EVIDENCE_STATE_META[e.state].tone}>{EVIDENCE_STATE_META[e.state].label}</Pill>
                        <div className="mt-1 text-xs text-ink-2">Refresh every {e.freshness_days} days</div>
                      </td>
                      <td className="px-3 py-2">
                        {formatDate(e.collected_at)}
                        {e.age_days != null && <div className="text-xs text-ink-2 tabular">{e.age_days} days old</div>}
                      </td>
                      <td className="px-3 py-2 tabular">{e.version != null ? `v${e.version}` : "—"}</td>
                      <td className="px-5 py-2 text-right">
                        {e.latest_id && <DownloadButton id={e.latest_id} name={`${e.key}-v${e.version ?? ""}`} />}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </div>

        <div className="space-y-6">
          <ControlEditor control={control} members={members} canWrite={canWrite} onSaved={setControl} />
          {canWrite && <UploadEvidence control={control} onUploaded={load} />}
        </div>
      </div>
    </>
  );
}

function DownloadButton({ id, name }: { id: string; name: string }) {
  const [err, setErr] = useState<string | null>(null);
  return (
    <>
      <button
        className="text-brand hover:underline"
        onClick={() => downloadFile(`/evidence/${id}/download`, name).catch((e: Error) => setErr(e.message))}
      >
        Download<span className="sr-only"> {name}</span>
      </button>
      {err && (
        <span role="alert" className="block text-xs text-[#b42318]">
          {err}
        </span>
      )}
    </>
  );
}

function ControlEditor({
  control,
  members,
  canWrite,
  onSaved,
}: {
  control: ControlDetail;
  members: Member[];
  canWrite: boolean;
  onSaved: (c: ControlDetail) => void;
}) {
  const initialOverride = control.status !== control.computed_status || control.override_reason ? control.status : "";
  const [ownerId, setOwnerId] = useState(control.owner_id ?? "");
  const [notes, setNotes] = useState(control.notes ?? "");
  const [override, setOverride] = useState<ControlStatus | "">(initialOverride);
  const [reason, setReason] = useState(control.override_reason ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  if (!canWrite) {
    return (
      <section className="card p-5 text-sm">
        <h2 className="font-semibold">Ownership</h2>
        <p className="mt-2">
          <span className="text-ink-2">Owner: </span>
          {control.owner_name ?? "Unassigned"}
        </p>
        {control.notes && <p className="mt-2 whitespace-pre-wrap">{control.notes}</p>}
        <p className="mt-3 text-xs text-ink-2">Viewers cannot change control ownership or status.</p>
      </section>
    );
  }

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setError(null);
    setSaved(false);
    if (override && !reason.trim()) {
      setError("Explain why the status is overridden.");
      return;
    }
    const body: ControlUpdate = {
      owner_id: ownerId || null,
      notes: notes.trim() || null,
      status_override: override || null,
      override_reason: override ? reason.trim() : null,
    };
    setSaving(true);
    try {
      onSaved(await patch<ControlDetail>(`/compliance/soc2/controls/${encodeURIComponent(control.id)}`, body));
      setSaved(true);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <form className="card space-y-4 p-5" onSubmit={submit}>
      <h2 className="font-semibold">Ownership and status</h2>
      <div>
        <label className="label" htmlFor="owner">
          Control owner
        </label>
        <select id="owner" className="input" value={ownerId} onChange={(e) => setOwnerId(e.target.value)}>
          <option value="">Unassigned</option>
          {members.map((m) => (
            <option key={m.user_id} value={m.user_id}>
              {m.full_name ? `${m.full_name} (${m.email})` : m.email}
            </option>
          ))}
        </select>
      </div>
      <div>
        <label className="label" htmlFor="override">
          Status override
        </label>
        <select id="override" className="input" value={override} onChange={(e) => setOverride(e.target.value as ControlStatus | "")}>
          <option value="">No override (computed: {CONTROL_STATUS_META[control.computed_status].label})</option>
          {CONTROL_STATUSES.map((s) => (
            <option key={s} value={s}>
              {CONTROL_STATUS_META[s].label}
            </option>
          ))}
        </select>
      </div>
      {override && (
        <div>
          <label className="label" htmlFor="reason">
            Reason for override <span className="text-[#b42318]">(required)</span>
          </label>
          <textarea id="reason" className="input" rows={3} required maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
        </div>
      )}
      <div>
        <label className="label" htmlFor="notes">
          Notes
        </label>
        <textarea id="notes" className="input" rows={4} maxLength={5000} value={notes} onChange={(e) => setNotes(e.target.value)} />
      </div>
      <ErrorBox message={error} />
      {saved && (
        <p role="status" className="text-sm text-[#006c10]">
          Saved.
        </p>
      )}
      <button className="btn-primary" type="submit" disabled={saving}>
        {saving ? "Saving…" : "Save"}
      </button>
    </form>
  );
}

function UploadEvidence({ control, onUploaded }: { control: ControlDetail; onUploaded: () => void }) {
  const keys = control.evidence;
  const [key, setKey] = useState(keys.find((e) => !e.automated)?.key ?? keys[0]?.key ?? "");
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [inputKey, setInputKey] = useState(0);

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setError(null);
    setDone(null);
    if (!file) return setError("Choose a file to upload.");
    const ext = file.name.includes(".") ? `.${file.name.split(".").pop()!.toLowerCase()}` : "";
    if (!EVIDENCE_EXTENSIONS.includes(ext)) return setError(`Allowed file types: ${EVIDENCE_EXTENSIONS.join(", ")}`);
    if (file.size > EVIDENCE_MAX_BYTES) return setError("Evidence files are limited to 10 MB.");
    const fd = new FormData();
    fd.append("file", file);
    fd.append("evidence_key", key);
    if (title.trim()) fd.append("title", title.trim());
    if (description.trim()) fd.append("description", description.trim());
    fd.append("control_ids", control.id);
    setBusy(true);
    try {
      const row = await post<EvidenceItem>("/evidence", fd);
      setDone(`Uploaded ${row.file_name ?? row.title} as version ${row.version}.`);
      setFile(null);
      setTitle("");
      setDescription("");
      setInputKey((k) => k + 1);
      onUploaded();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  if (keys.length === 0) return null;

  return (
    <form className="card space-y-4 p-5" onSubmit={submit}>
      <h2 className="font-semibold">Upload evidence</h2>
      <div>
        <label className="label" htmlFor="ev-key">
          Evidence requirement
        </label>
        <select id="ev-key" className="input" value={key} onChange={(e) => setKey(e.target.value)}>
          {keys.map((e) => (
            <option key={e.key} value={e.key}>
              {e.title}
              {e.automated ? " (normally automated)" : ""}
            </option>
          ))}
        </select>
      </div>
      <div>
        <label className="label" htmlFor="ev-file">
          File
        </label>
        <input
          key={inputKey}
          id="ev-file"
          type="file"
          className="input"
          accept={EVIDENCE_EXTENSIONS.join(",")}
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          aria-describedby="ev-file-help"
        />
        <p id="ev-file-help" className="mt-1 text-xs text-ink-2">
          Accepted: {EVIDENCE_EXTENSIONS.join(", ")}. Maximum 10 MB. Files are stored as-is and never opened or executed by CloudGuard.
          {file && ` Selected: ${file.name} (${formatBytes(file.size)}).`}
        </p>
      </div>
      <div>
        <label className="label" htmlFor="ev-title">
          Title (optional)
        </label>
        <input id="ev-title" className="input" maxLength={300} value={title} onChange={(e) => setTitle(e.target.value)} />
      </div>
      <div>
        <label className="label" htmlFor="ev-desc">
          Description (optional)
        </label>
        <textarea id="ev-desc" className="input" rows={3} maxLength={5000} value={description} onChange={(e) => setDescription(e.target.value)} />
      </div>
      <p className="text-xs text-ink-2">The file will be linked to control {control.id}.</p>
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
