// Platform module responses (see backend/app/api/v1/overview.py and friends).
import type { Module, PlanUsage, Scan, Severity, SeverityCounts } from "@/types";

export interface TopRisk {
  id: string;
  rule_id: string;
  severity: Severity;
  title: string;
  resource: string | null;
  module: Module;
  risk_score: number | null;
  scan_id: string;
  account_id: string | null;
}

export interface HistoryPoint {
  date: string;
  score: number | null;
  modules: Partial<Record<Module, number | null>>;
}

export interface FinopsSummary {
  monthly_totals: { month: string; amount: number }[];
  forecast_month_end: number | null;
  potential_monthly_savings: number;
  currency: string;
}

export interface ComplianceSummary {
  framework: string;
  controls: number;
  status_counts: Record<string, number>;
  readiness_pct: number | null;
  missing_evidence: string[];
  stale_evidence: string[];
  disclaimer: string;
}

export interface Overview {
  organization: { id: string; name: string; package: string };
  modules: Module[];
  posture_score: number | null;
  module_scores: Partial<Record<Module, number | null>>;
  open_findings: SeverityCounts;
  open_findings_by_module: Partial<Record<Module, SeverityCounts>>;
  top_risks: TopRisk[];
  cloud: { accounts: number; score: number | null; public_resources: number; open_findings: SeverityCounts } | null;
  devsecops: { projects: number; repositories: number; score: number | null; open_findings: SeverityCounts } | null;
  compliance: ComplianceSummary | null;
  finops: FinopsSummary | null;
  cloudops: { clusters: number; score: number | null; open_findings: SeverityCounts; health: Record<string, unknown>[] } | null;
  remediation: { open: number; overdue: number; by_severity: Record<string, number>; new_30d: number; resolved_30d: number };
  history: HistoryPoint[];
  recent_assessments: Scan[];
  data_sources: string[];
  demo_data: boolean;
  usage: PlanUsage;
}
