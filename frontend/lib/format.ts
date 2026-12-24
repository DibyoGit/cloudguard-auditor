import type { Category, Module, Profile, Severity } from "@/types";

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

// Severity is a status scale: reserved status colours, always shown with a text label.
export const SEVERITY_STYLE: Record<Severity, { dot: string; badge: string; label: string }> = {
  CRITICAL: { dot: "#dc3c3d", badge: "bg-[#dc3c3d] text-white", label: "Critical" },
  HIGH: { dot: "#f18a59", badge: "bg-[#f18a59] text-[#0b0b0b]", label: "High" },
  MEDIUM: { dot: "#fbb315", badge: "bg-[#fbb315] text-[#0b0b0b]", label: "Medium" },
  LOW: { dot: "#257de0", badge: "bg-[#e8f1fc] text-[#1757ac]", label: "Low" },
  INFO: { dot: "#9c9c9c", badge: "bg-neutral-100 text-neutral-600", label: "Info" },
};

export const CATEGORY_LABEL: Record<Category, string> = {
  DOCKERFILE: "Docker",
  KUBERNETES: "Kubernetes",
  TERRAFORM: "Terraform",
  GITLAB_CI: "GitLab CI/CD",
  GITHUB_ACTIONS: "GitHub Actions",
  DEPENDENCIES: "Dependencies",
  CONTAINER_IMAGE: "Container image",
  UNKNOWN: "Other",
};

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function scoreColor(score: number | null | undefined): string {
  if (score == null) return "text-neutral-400";
  if (score >= 75) return "text-[#006c10]";
  if (score >= 50) return "text-[#a15c00]";
  return "text-[#b42318]";
}

// Mirrors backend/app/scanners/profiles.py
export const PROFILES: Record<Profile, { name: string; summary: string }> = {
  full: { name: "Full DevSecOps", summary: "Everything: infrastructure, pipelines, dependencies and images." },
  cloud: { name: "Cloud & Infrastructure", summary: "Terraform, Kubernetes, Dockerfiles and container images." },
  app: { name: "Application & API", summary: "Dependency CVEs, images, and how the app is packaged and run." },
  cicd: { name: "CI/CD & Supply Chain", summary: "GitHub Actions, GitLab CI, third-party actions and build inputs." },
};

export const MODULE_LABEL: Record<Module, string> = {
  cspm: "Cloud security",
  devsecops: "DevSecOps",
  compliance: "SOC 2 readiness",
  finops: "FinOps",
  cloudops: "CloudOps",
};

export function formatMoney(n: number | null | undefined, digits = 0): string {
  if (n == null) return "—";
  return n.toLocaleString(undefined, { style: "currency", currency: "USD", maximumFractionDigits: digits, minimumFractionDigits: digits });
}

export function formatDay(iso: string | null | undefined): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString(undefined, { dateStyle: "medium" });
}

// Human label for snake/upper case enum values: "PARTIALLY_COMPLIANT" -> "Partially compliant"
export function humanize(v: string | null | undefined): string {
  if (!v) return "—";
  const s = v.replace(/_/g, " ").toLowerCase();
  return s.charAt(0).toUpperCase() + s.slice(1);
}
