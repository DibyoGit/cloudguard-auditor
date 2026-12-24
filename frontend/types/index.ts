export type Profile = "full" | "cloud" | "app" | "cicd";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type Category =
  | "DOCKERFILE"
  | "KUBERNETES"
  | "TERRAFORM"
  | "GITLAB_CI"
  | "GITHUB_ACTIONS"
  | "DEPENDENCIES"
  | "CONTAINER_IMAGE"
  | "UNKNOWN";
export type ScanStatus = "PENDING" | "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED" | "CANCELLED";
export type FindingStatus = "OPEN" | "ACCEPTED_RISK" | "FALSE_POSITIVE" | "RESOLVED";

export type SeverityCounts = Record<Severity, number>;

export interface PlanUsage {
  plan: string;
  plan_name: string;
  scans_used: number;
  scans_limit: number | null;
  pdf_reports: boolean;
  white_label: boolean;
}

export type Module = "cspm" | "devsecops" | "compliance" | "finops" | "cloudops";
export type Role = "OWNER" | "ADMIN" | "MEMBER" | "VIEWER";

export interface Membership {
  organization_id: string;
  organization_name: string;
  role: Role;
  plan: string;
}

export interface Package {
  code: string;
  name: string;
  limits: Record<string, number | null>;
  features: Record<string, unknown>;
}

export interface Me {
  id: string;
  email: string;
  full_name: string | null;
  role: Role;
  organization: { id: string; name: string; plan: string; status: string; require_mfa: boolean; is_demo: boolean };
  usage: PlanUsage;
  is_platform_admin: boolean;
  mfa_enabled: boolean;
  mfa_required: boolean;
  modules: Module[];
  package: Package;
  memberships: Membership[];
}

export interface Project {
  id: string;
  name: string;
  description: string | null;
  client_name: string | null;
  created_at: string;
  scan_count: number;
  latest_score: number | null;
  latest_scan_at: string | null;
}

export interface Scan {
  id: string;
  project_id: string | null;
  account_id?: string | null;
  module?: Module;
  project_name: string | null;
  scan_type: string;
  status: ScanStatus;
  security_score: number | null;
  grade: string;
  total_findings: number;
  severity_counts: SeverityCounts;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  error_message: string | null;
  source: "UPLOAD" | "CLI" | "AWS_API" | "GCP_API" | "COLLECTOR" | "DEMO";
  profile: Profile;
  repository: string | null;
  branch: string | null;
  commit_sha: string | null;
  ci_url: string | null;
}

export interface Artifact {
  id: string;
  original_name: string;
  kind: Category;
  sha256: string;
  file_size: number;
}

export interface ScannerRun {
  id: string;
  scanner_name: string;
  scanner_version: string | null;
  status: "PENDING" | "RUNNING" | "COMPLETED" | "FAILED" | "SKIPPED";
  findings_count: number;
  error_message: string | null;
}

export interface ScanDetail extends Scan {
  artifacts: Artifact[];
  scanner_runs: ScannerRun[];
  category_counts: Partial<Record<Category, number>>;
  has_report: boolean;
}

export interface Finding {
  id: string;
  rule_id: string;
  scanner: string;
  category: Category;
  severity: Severity;
  title: string;
  description: string | null;
  resource: string | null;
  file_path: string | null;
  line_number: number | null;
  remediation: string | null;
  evidence: string | null;
  fix_snippet: string | null;
  compliance: string | null;
  reference_url: string | null;
  status: FindingStatus;
  fingerprint: string;
  scan_id?: string;
  module?: Module;
  account_id?: string | null;
  resource_type?: string | null;
  region?: string | null;
  risk_score?: number | null;
  estimated_monthly_savings?: number | null;
}

export interface Comparison {
  previous_scan_id: string | null;
  previous_score: number | null;
  current_score: number | null;
  score_delta: number | null;
  new: Finding[];
  resolved: Finding[];
  unchanged_count: number;
}

export interface CorrectedFile {
  artifact_id: string;
  original_name: string;
  kind: Category;
  corrected: string | null;
  note: string;
}

export interface Dashboard {
  project_count: number;
  scan_count: number;
  average_score: number | null;
  open_findings: SeverityCounts;
  recent_scans: Scan[];
  trend: { scan_id: string; created_at: string; score: number | null; project_name: string | null }[];
  top_rules: { rule_id: string; severity: Severity; title: string; count: number }[];
  usage: PlanUsage;
}

export interface ApiKey {
  id: string;
  name: string;
  prefix: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface ApiKeyCreated extends ApiKey {
  key: string;
}

export interface Branding {
  brand_name: string | null;
  brand_color: string | null;
  has_logo: boolean;
  available: boolean;
}
