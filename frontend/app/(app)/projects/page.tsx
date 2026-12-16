"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { ScoreBadge } from "@/components/common/ScoreBadge";
import { api, post } from "@/lib/api";
import { formatDate } from "@/lib/format";
import type { Project } from "@/types";

export default function ProjectsPage() {
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const load = () => api<Project[]>("/projects").then(setProjects, (e: Error) => setError(e.message));
  useEffect(() => {
    void load();
  }, []);

  async function onCreate(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formEl = e.currentTarget;
    const form = new FormData(formEl);
    setError(null);
    try {
      await post<Project>("/projects", {
        name: form.get("name"),
        description: form.get("description") || null,
        client_name: form.get("client_name") || null,
      });
      formEl.reset();
      setCreating(false);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <>
      <PageHeader
        title="Projects"
        subtitle="Group scans by application, client or environment to track improvement over time."
        actions={<button className="btn-primary" onClick={() => setCreating((v) => !v)}>New project</button>}
      />
      <div className="mb-4 space-y-3">
        <ErrorBox message={error} />
        {creating && (
          <form onSubmit={onCreate} className="card flex flex-wrap items-end gap-3 p-4">
            <div className="min-w-56 flex-1">
              <label className="label" htmlFor="name">Name</label>
              <input id="name" name="name" required maxLength={200} className="input" placeholder="payments-service" />
            </div>
            <div className="min-w-48 flex-1">
              <label className="label" htmlFor="client_name">Client</label>
              <input id="client_name" name="client_name" maxLength={200} className="input" placeholder="Shown on white-label reports" />
            </div>
            <div className="min-w-72 flex-[2]">
              <label className="label" htmlFor="description">Description</label>
              <input id="description" name="description" maxLength={2000} className="input" placeholder="Optional" />
            </div>
            <button className="btn-primary" type="submit">Create</button>
          </form>
        )}
      </div>
      {!projects ? (
        <Spinner />
      ) : (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {projects.map((p) => (
            <Link key={p.id} href={`/projects/${p.id}`} className="card block p-5 transition hover:border-brand/40">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h2 className="font-semibold">{p.name}</h2>
                  {p.client_name && <p className="text-xs text-ink-2">Client: {p.client_name}</p>}
                  <p className="mt-1 line-clamp-2 text-sm text-ink-2">{p.description || "No description"}</p>
                </div>
                <ScoreBadge score={p.latest_score} />
              </div>
              <p className="mt-4 text-xs text-ink-2">
                {p.scan_count} scan{p.scan_count === 1 ? "" : "s"} · last {formatDate(p.latest_scan_at)}
              </p>
            </Link>
          ))}
        </div>
      )}
    </>
  );
}
