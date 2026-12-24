// Account, organization, schedule, report and platform-admin responses.
// See backend/app/api/v1/{auth,organization,reports,admin}.py.
import type { Module, PlanUsage, Role } from "@/types";

// --- auth -----------------------------------------------------------------------------
export interface LoginResponse {
  access_token: string;
  expires_in: number;
  mfa_required: boolean;
  mfa_token: string | null;
}

export interface MfaSetup {
  secret: string;
  otpauth_uri: string;
}

export interface MfaEnabled {
  recovery_codes: string[];
}

export interface InvitationInfo {
  email: string;
  organization_name: string;
  role: Role;
  existing_account: boolean;
}

// --- organization ---------------------------------------------------------------------
export type OrgStatus = "TRIAL" | "ACTIVE" | "SUSPENDED";
export type Frequency = "DAILY" | "WEEKLY" | "MONTHLY";
export type ScheduleKind = "ASSESSMENT" | "EXECUTIVE_REPORT";

export interface PackageInfo {
  id: string;
  code: string;
  name: string;
  description: string | null;
  monthly_price_usd: number | null;
  modules: Module[];
  limits: Record<string, number | null>;
  features: Record<string, boolean | string[] | number | string>;
  is_public: boolean;
  sort_order?: number;
}

export interface OrganizationSettings {
  id: string;
  name: string;
  status: OrgStatus;
  plan: string;
  contact_email: string | null;
  require_mfa: boolean;
  retention_days: number;
  retention_override: number | null;
  is_demo: boolean;
  package: PackageInfo;
  usage: PlanUsage;
  created_at: string;
}

export interface Member {
  id: string; // membership id
  user_id: string;
  email: string;
  full_name: string | null;
  role: Role;
  mfa_enabled: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface Invitation {
  id: string;
  email: string | null;
  role: Role | null;
  expires_at: string;
  created_at: string;
}

export interface AuditEvent {
  id: string;
  organization_id?: string | null;
  actor_type: string;
  actor_label: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  ip_address: string | null;
  details: Record<string, unknown> | null;
  created_at: string;
}

// --- accounts (subset used for schedule choices) --------------------------------------
export interface AccountChoice {
  id: string;
  name: string;
  provider: string;
  integration_mode: "ASSUME_ROLE" | "COLLECTOR" | "DEMO";
  environment: string | null;
  status: string;
}

// --- schedules & executive reports ----------------------------------------------------
export interface Schedule {
  id: string;
  kind: ScheduleKind;
  account_id: string | null;
  frequency: Frequency;
  enabled: boolean;
  recipients: string[];
  next_run_at: string;
  last_run_at: string | null;
  last_status: string | null;
}

export interface ExecutiveSummary {
  posture: number | null;
  posture_prev: number | null;
  module_scores: Partial<Record<Module, number | null>>;
  open_critical: number;
  open_high: number;
  new: number;
  resolved: number;
  open_actions: number;
  compliance_readiness: number | null;
  potential_savings: number;
  demo: boolean;
}

export interface ExecutiveReport {
  id: string;
  period_start: string;
  period_end: string;
  summary: Partial<ExecutiveSummary>;
  created_at: string;
}

// --- platform admin -------------------------------------------------------------------
export interface AdminStats {
  tenants: number;
  tenants_by_plan: Record<string, number>;
  active_tenants: number;
  users: number;
  assessments_7d: number;
  failed_assessments_7d: number;
  list_price_mrr_usd: number;
  mrr_note: string;
}

export interface AdminTenant {
  id: string;
  name: string;
  plan: string;
  package: string;
  status: OrgStatus;
  is_demo: boolean;
  require_mfa: boolean;
  contact_email: string | null;
  created_at: string;
  members: number;
  accounts: number;
  projects: number;
  assessments_this_month: number;
  last_activity_at: string | null;
}

export interface AdminUser {
  id: string;
  email: string;
  full_name: string | null;
  is_active: boolean;
  is_platform_admin: boolean;
  mfa_enabled: boolean;
  last_login_at: string | null;
  locked: boolean;
  organizations: { id: string; name: string; role: Role }[];
}

export interface AdminAssessment {
  id: string;
  organization: string | null;
  organization_id: string;
  module: Module | null;
  source: string;
  status: string;
  score: number | null;
  findings: number;
  created_at: string;
  error: string | null;
}

export interface OutboxMessage {
  id: string;
  organization_id: string | null;
  recipient: string;
  subject: string;
  kind: string;
  status: string;
  error: string | null;
  created_at: string;
  body: string;
}
