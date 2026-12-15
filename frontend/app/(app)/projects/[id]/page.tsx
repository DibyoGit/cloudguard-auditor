"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { ScoreTrendChart } from "@/components/dashboard/ScoreTrendChart";
import { ScanTable } from "@/components/scans/ScanTable";
import { api } from "@/lib/api";
import type { Project, Scan } from "@/types";

export default function ProjectPage() {
  const { id } = useParams<{ id: string }>();
  const [project, setProject] = useState<Project | null>(null);
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api<Project>(`/projects/${id}`), api<Scan[]>(`/projects/${id}/scans`)]).then(
      ([p, s]) => {
        setProject(p);
        setScans(s);
      },
      (e: Error) => setError(e.message),
    );
  }, [id]);

  if (error) return <ErrorBox message={error} />;
  if (!project || !scans) return <Spinner />;

  const trend = scans
    .filter((s) => s.status === "COMPLETED" && s.security_score != null)
    .reverse()
    .map((s) => ({ id: s.id, date: s.created_at, score: s.security_score as number, label: project.name }));

  return (
    <>
      <PageHeader
        title={project.name}
        subtitle={project.description}
        actions={<Link href={`/scans/new?project=${project.id}`} className="btn-primary">Scan this project</Link>}
      />
      {scans.length === 0 ? (
        <EmptyState title="No scans yet">Upload configuration files to create the first assessment.</EmptyState>
      ) : (
        <>
          <section className="card mb-6 p-5">
            <h2 className="font-semibold">Score history</h2>
            <ScoreTrendChart data={trend} />
          </section>
          <ScanTable scans={scans} showProject={false} />
        </>
      )}
    </>
  );
}
