"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { UploadDropzone } from "@/components/scans/UploadDropzone";
import { api, post } from "@/lib/api";
import { useMe } from "@/lib/useMe";
import { PROFILES } from "@/lib/format";
import type { Profile, Project, ScanDetail } from "@/types";

const TYPES = [
  { value: "AUTO", label: "Detect automatically (recommended)" },
  { value: "DOCKERFILE", label: "Docker" },
  { value: "KUBERNETES", label: "Kubernetes" },
  { value: "TERRAFORM", label: "Terraform" },
  { value: "GITLAB_CI", label: "GitLab CI/CD" },
  { value: "GITHUB_ACTIONS", label: "GitHub Actions" },
];

function NewScanForm() {
  const router = useRouter();
  const params = useSearchParams();
  const { me, refresh } = useMe();
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [projectId, setProjectId] = useState("");
  const [scanType, setScanType] = useState("AUTO");
  const [profile, setProfile] = useState<Profile>("full");
  const [files, setFiles] = useState<File[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<Project[]>("/projects").then((p) => {
      setProjects(p);
      const wanted = params.get("project");
      setProjectId(p.find((x) => x.id === wanted)?.id ?? p[0]?.id ?? "");
    }, (e: Error) => setError(e.message));
  }, [params]);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!files.length) return setError("Add at least one file.");
    const body = new FormData();
    body.set("project_id", projectId);
    body.set("scan_type", scanType);
    body.set("profile", profile);
    files.forEach((f) => body.append("files", f, f.name));
    setBusy(true);
    setError(null);
    try {
      const scan = await post<ScanDetail>("/scans", body);
      void refresh();
      router.push(`/scans/${scan.id}`);
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  if (!projects) return <Spinner />;
  const usage = me?.usage;
  const exhausted = usage && usage.scans_limit != null && usage.scans_used >= usage.scans_limit;

  return (
    <form onSubmit={onSubmit} className="space-y-5">
      <ErrorBox message={error} />
      {exhausted && (
        <ErrorBox message={`You have used all ${usage.scans_limit} scans included in the ${usage.plan_name} plan this month.`} />
      )}
      <fieldset>
        <legend className="label">Assessment profile</legend>
        <div className="grid gap-2 md:grid-cols-4">
          {(Object.keys(PROFILES) as Profile[]).map((key) => (
            <label
              key={key}
              className={`card cursor-pointer p-3 text-sm ${profile === key ? "border-brand ring-1 ring-brand" : "hover:border-brand/40"}`}
            >
              <input type="radio" name="profile" value={key} checked={profile === key} onChange={() => setProfile(key)} className="sr-only" />
              <span className="block font-medium">{PROFILES[key].name}</span>
              <span className="mt-1 block text-xs text-ink-2">{PROFILES[key].summary}</span>
            </label>
          ))}
        </div>
      </fieldset>
      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <label className="label" htmlFor="project">Project</label>
          <select id="project" className="input" value={projectId} onChange={(e) => setProjectId(e.target.value)} required>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
        </div>
        <div>
          <label className="label" htmlFor="type">File type</label>
          <select id="type" className="input" value={scanType} onChange={(e) => setScanType(e.target.value)}>
            {TYPES.map((t) => (
              <option key={t.value} value={t.value}>{t.label}</option>
            ))}
          </select>
        </div>
      </div>
      <UploadDropzone files={files} onChange={setFiles} />
      <div className="flex items-center justify-between gap-4">
        <p className="text-xs text-ink-2">
          Files are only parsed and scanned, never executed. Secrets detected in files are masked in results and reports.
        </p>
        <button type="submit" className="btn-primary px-6" disabled={busy || !files.length || !projectId || !!exhausted}>
          {busy ? "Uploading…" : "Analyze"}
        </button>
      </div>
    </form>
  );
}

export default function NewScanPage() {
  return (
    <>
      <PageHeader title="New security assessment" subtitle="Upload infrastructure configuration files and click Analyze." />
      <Suspense fallback={<Spinner />}>
        <NewScanForm />
      </Suspense>
    </>
  );
}
