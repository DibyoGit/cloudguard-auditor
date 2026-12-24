// Cloud accounts, CloudOps and DevSecOps overview responses.
// Mirrors backend/app/api/v1/accounts.py and backend/app/api/v1/overview.py.
import type { Module, SeverityCounts } from "@/types";
import type { HistoryPoint, TopRisk } from "@/types/platform";

export type Provider = "AWS" | "GCP" | "AZURE" | "KUBERNETES";
export type IntegrationMode = "ASSUME_ROLE" | "COLLECTOR" | "DEMO";
export type AccountStatus = "PENDING" | "CONNECTED" | "ERROR" | "DISABLED";
export type CoverageState = "assessed" | "partial" | "not_assessed";

export interface LatestModuleRun {
  scan_id: string;
  status: string;
  score: number | null;
  created_at: string;
  critical: number;
  high: number;
  total: number;
  source: string;
}

export interface CloudAccount {
  id: string;
  provider: Provider;
  integration_mode: IntegrationMode;
  name: string;
  environment: string | null;
  external_account_id: string | null;
  role_arn: string | null;
  service_account: string | null;
  external_id: string | null;
  regions: string[];
  modules: Module[];
  status: AccountStatus;
  status_message: string | null;
  last_verified_at: string | null;
  last_assessed_at: string | null;
  created_at: string;
  is_demo: boolean;
  latest: Partial<Record<Module, LatestModuleRun>>;
}

export interface AccountCreateBody {
  provider: Provider;
  name: string;
  environment: string | null;
  integration_mode: IntegrationMode;
  role_arn: string | null;
  service_account?: string | null;
  external_account_id: string | null;
  regions: string[];
  modules: Module[];
}

export interface AwsOnboarding {
  external_id: string;
  platform_account_id: string | null;
  platform_account_configured: boolean;
  trust_policy: Record<string, unknown>;
  inline_policy: Record<string, unknown>;
  managed_policies: string[];
  cloudformation: string;
  terraform: string;
  collector_command: string;
  notes: string[];
}

export interface K8sOnboarding {
  collector_command: string;
  requirements: string[];
  terraform_drift_command: string;
}

export interface GcpOnboarding {
  provider: "GCP";
  verification_token: string;
  service_account: string;
  platform_identity: string | null;
  platform_identity_configured: boolean;
  permissions: string[];
  gcloud: string;
  terraform: string;
  collector_command: string;
  notes: string[];
}

export type Onboarding = AwsOnboarding | GcpOnboarding | K8sOnboarding;

export const isAwsOnboarding = (o: Onboarding): o is AwsOnboarding => "trust_policy" in o;
export const isGcpOnboarding = (o: Onboarding): o is GcpOnboarding => "provider" in o && o.provider === "GCP";

export interface CloudResource {
  id: string;
  resource_type: string;
  resource_id: string;
  name: string | null;
  region: string | null;
  is_public: boolean;
  attributes: Record<string, unknown>;
  first_seen_at: string;
  last_seen_at: string;
  deleted_at: string | null;
}

export interface CloudOverviewAccount {
  id: string;
  name: string;
  provider: Provider;
  status: AccountStatus;
  mode: IntegrationMode;
  environment: string | null;
  last_assessed_at: string | null;
  score: number | null;
}

export interface CloudOverview {
  score: number | null;
  accounts: CloudOverviewAccount[];
  open_findings: SeverityCounts;
  by_category: Record<string, number>;
  top_risks: TopRisk[];
  coverage: Record<string, CoverageState>;
  history: HistoryPoint[];
  demo_data: boolean;
}

// `cluster` is the snapshot's cluster block as sent by `cloudguard collect k8s`
// (backend/app/cli/collectors.py): name, version, platform.
export interface ClusterInfo {
  name?: string | null;
  version?: string | null;
  platform?: string | null;
  [key: string]: unknown;
}

export interface CloudOpsCluster {
  id: string;
  name: string;
  status: AccountStatus;
  mode: IntegrationMode;
  score: number | null;
  last_assessed_at: string | null;
  cluster: ClusterInfo | null;
  scan_id: string | null;
}

export interface ClusterHealth {
  nodes_not_ready: number;
  failing_containers: number;
  restarting_containers: number;
  unavailable_workloads: number;
  missing_limits: number;
  storage_issues: number;
}

export interface TerraformDrift {
  account_id: string;
  scan_id: string;
  workspace?: string | null;
  drifted?: number;
  pending_changes?: number;
}

export interface CloudOpsOverview {
  score: number | null;
  clusters: CloudOpsCluster[];
  health: Record<string, ClusterHealth>;
  open_findings: SeverityCounts;
  terraform_drift: TerraformDrift[];
  top_risks: TopRisk[];
  history: HistoryPoint[];
  scope_note: string;
  demo_data: boolean;
}

export interface DevSecOpsRepository {
  id: string;
  full_name: string;
  provider: string;
  owner_name: string | null;
  last_scan_id: string | null;
  last_scan_at: string | null;
}

export interface DevSecOpsOverview {
  score: number | null;
  projects: { id: string; name: string; score: number | null }[];
  repositories: DevSecOpsRepository[];
  open_findings: SeverityCounts;
  by_category: Record<string, number>;
  by_scanner: Record<string, number>;
  top_risks: TopRisk[];
  severity_trend: ({ week: string } & Partial<Record<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW", number>>)[];
  history: HistoryPoint[];
}

// Display helpers shared by the cloud pages. Status is always shown as text; the tone only reinforces it.
export const ACCOUNT_STATUS: Record<AccountStatus, { label: string; tone: "good" | "warning" | "critical" | "neutral" }> = {
  CONNECTED: { label: "Connected", tone: "good" },
  PENDING: { label: "Pending verification", tone: "warning" },
  ERROR: { label: "Error", tone: "critical" },
  DISABLED: { label: "Disabled", tone: "neutral" },
};

export const MODE_LABEL: Record<IntegrationMode, string> = {
  ASSUME_ROLE: "Read-only role",
  COLLECTOR: "Collector upload",
  DEMO: "Demo",
};

export const COVERAGE_LABEL: Record<CoverageState, { label: string; tone: "good" | "warning" | "neutral" }> = {
  assessed: { label: "Assessed", tone: "good" },
  partial: { label: "Partial", tone: "warning" },
  not_assessed: { label: "Not assessed", tone: "neutral" },
};
