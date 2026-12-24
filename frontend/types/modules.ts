// Response shapes for the compliance, evidence, FinOps and remediation modules.
// Mirrors backend/app/api/v1/compliance.py, overview.py, remediations.py and organization.py.
import type { Module, Role, Severity } from "@/types";
import type { ComplianceSummary } from "@/types/platform";

export type ControlStatus = "COMPLIANT" | "PARTIALLY_COMPLIANT" | "NON_COMPLIANT" | "NOT_ASSESSED";
// The backend uses FRESH for "current" evidence.
export type EvidenceState = "FRESH" | "STALE" | "MISSING";

export interface ControlEvidenceState {
  key: string;
  title: string;
  automated: boolean;
  freshness_days: number;
  state: EvidenceState;
  latest_id: string | null;
  collected_at: string | null;
  version: number | null;
  age_days: number | null;
  guidance: string;
}

export interface ControlFinding {
  id: string;
  rule_id: string;
  severity: Severity;
  title: string;
  module: Module;
  resource: string | null;
  scan_id: string;
}

export interface ControlRow {
  id: string;
  category: string;
  title: string;
  description: string;
  status: ControlStatus;
  computed_status: ControlStatus;
  assessed: boolean;
  open_findings: number;
  evidence: ControlEvidenceState[];
  owner_id: string | null;
  owner_name: string | null;
  override_reason: string | null;
  notes: string | null;
  guidance: string;
}

export interface ControlDetail extends ControlRow {
  findings: ControlFinding[];
  disclaimer: string;
}

export interface Soc2Response {
  summary: ComplianceSummary;
  controls: ControlRow[];
}

export interface ControlUpdate {
  owner_id?: string | null;
  owner_name?: string | null;
  status_override?: ControlStatus | null;
  override_reason?: string | null;
  notes?: string | null;
}

export interface EvidenceItem {
  id: string;
  evidence_key: string;
  title: string;
  description: string | null;
  source: "AUTOMATED" | "MANUAL" | string;
  control_ids: string[];
  account_id: string | null;
  scan_id: string | null;
  version: number;
  file_name: string | null;
  content_type: string | null;
  sha256: string | null;
  file_size: number | null;
  collected_at: string;
  collected_by_id: string | null;
}

export interface EvidenceCatalogEntry {
  key: string;
  title: string;
  automated: boolean;
  freshness_days: number;
  guidance: string;
  controls: string[];
}

export interface Member {
  id: string;
  user_id: string;
  email: string;
  full_name: string | null;
  role: Role;
  mfa_enabled: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface AccountLite {
  id: string;
  name: string;
  provider: string;
  is_demo?: boolean;
}

// --- FinOps -----------------------------------------------------------------------------------
export interface BudgetStatus {
  id: string;
  name: string;
  account_id: string | null;
  monthly_limit: number;
  alert_threshold_pct: number;
  month_to_date: number;
  forecast: number;
  forecast_pct: number | null;
}

export interface BudgetIn {
  name: string;
  account_id: string | null;
  monthly_limit: number;
  alert_threshold_pct: number;
}

export interface Budget extends BudgetIn {
  id: string;
}

export interface FinopsRecommendation {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  resource: string | null;
  estimated_monthly_savings: number | null;
  status: RemediationStatus;
  owner_name: string | null;
  latest_finding_id: string | null;
}

export interface FinopsOverview {
  monthly_totals: { month: string; amount: number }[];
  forecast_month_end: number | null;
  potential_monthly_savings: number;
  currency: string;
  month_to_date: number;
  last_complete_month: string | null;
  by_service: { service: string; amount: number }[];
  service_trend: { service: string; months: Record<string, number> }[];
  by_account: { account_id: string; name: string; amount: number }[];
  daily: { date: string; amount: number }[];
  budgets: BudgetStatus[];
  recommendations: FinopsRecommendation[];
  notes: string[];
  demo_data: boolean;
}

// --- Remediation ------------------------------------------------------------------------------
export type RemediationStatus = "OPEN" | "IN_PROGRESS" | "RESOLVED" | "RISK_ACCEPTED" | "FALSE_POSITIVE";

export interface RemediationItem {
  id: string;
  scope_key: string;
  scope_name: string | null;
  module: Module;
  rule_id: string;
  title: string;
  severity: Severity;
  resource: string | null;
  risk_score: number | null;
  estimated_monthly_savings: number | null;
  status: RemediationStatus;
  owner_id: string | null;
  owner_name: string | null;
  due_date: string | null;
  notes: string | null;
  latest_finding_id: string | null;
  latest_scan_id: string | null;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  overdue: boolean;
}

export interface RemediationUpdate {
  status?: RemediationStatus;
  owner_id?: string | null;
  due_date?: string | null;
  notes?: string | null;
}

export interface RemediationSummary {
  open: number;
  by_severity: Record<string, number>;
  by_module: Record<string, number>;
  by_status: Record<RemediationStatus, number>;
  overdue: number;
  unassigned_critical_high: number;
  open_savings: number;
}

// --- Display metadata shared by the module pages (no JSX here) -------------------------------
export type ToneName = "good" | "warning" | "critical" | "neutral" | "info";

export const CONTROL_STATUS_META: Record<ControlStatus, { label: string; tone: ToneName }> = {
  COMPLIANT: { label: "Compliant", tone: "good" },
  PARTIALLY_COMPLIANT: { label: "Partially compliant", tone: "warning" },
  NON_COMPLIANT: { label: "Non-compliant", tone: "critical" },
  NOT_ASSESSED: { label: "Not assessed", tone: "neutral" },
};

export const CONTROL_STATUSES: ControlStatus[] = ["COMPLIANT", "PARTIALLY_COMPLIANT", "NON_COMPLIANT", "NOT_ASSESSED"];

export const EVIDENCE_STATE_META: Record<EvidenceState, { label: string; tone: ToneName }> = {
  FRESH: { label: "Current", tone: "good" },
  STALE: { label: "Stale", tone: "warning" },
  MISSING: { label: "Missing", tone: "critical" },
};

export const REMEDIATION_STATUS_META: Record<RemediationStatus, { label: string; tone: ToneName }> = {
  OPEN: { label: "Open", tone: "critical" },
  IN_PROGRESS: { label: "In progress", tone: "info" },
  RESOLVED: { label: "Resolved", tone: "good" },
  RISK_ACCEPTED: { label: "Risk accepted", tone: "warning" },
  FALSE_POSITIVE: { label: "False positive", tone: "neutral" },
};

// Statuses a person can set; RESOLVED is set automatically by a re-assessment.
export const MANUAL_REMEDIATION_STATUSES: RemediationStatus[] = ["OPEN", "IN_PROGRESS", "RISK_ACCEPTED", "FALSE_POSITIVE"];

// Mirrors ALLOWED in backend/app/api/v1/compliance.py and settings.max_evidence_bytes.
export const EVIDENCE_EXTENSIONS = [".pdf", ".png", ".jpg", ".jpeg", ".docx", ".xlsx", ".txt", ".md", ".csv", ".json"];
export const EVIDENCE_MAX_BYTES = 10 * 1024 * 1024;
export const EVIDENCE_KEY_PATTERN = /^[a-z0-9_.-]{3,100}$/;
