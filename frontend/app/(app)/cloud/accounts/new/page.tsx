"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { CodeBlock } from "@/components/common/CodeBlock";
import { ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { Pill } from "@/components/common/Stat";
import { ApiError, api, patch, post } from "@/lib/api";
import { MODULE_LABEL } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import type { Module, Scan } from "@/types";
import {
  ACCOUNT_STATUS,
  isAwsOnboarding,
  isGcpOnboarding,
  type AccountCreateBody,
  type CloudAccount,
  type IntegrationMode,
  type Onboarding,
  type Provider,
} from "@/types/cloud";

const REGION_RE = /^[a-z]{2}(-gov)?-[a-z]+-\d$/;
const ROLE_ARN_RE = /^arn:aws(-[a-z]+)?:iam::\d{12}:role\/[\w+=,.@\-/]{1,512}$/;
const ACCOUNT_MODULE_OPTIONS: Module[] = ["cspm", "finops"];
// Mirrors backend/app/cloud/gcp/session.py (PROJECT_ID_RE, SA_EMAIL_RE).
const GCP_PROJECT_RE = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const GCP_SA_RE = /^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$/;

function Steps({ step }: { step: number }) {
  const labels = ["Account details", "Grant read-only access", "Verify and assess"];
  return (
    <ol className="mb-6 flex flex-wrap gap-2 text-sm" aria-label="Onboarding steps">
      {labels.map((l, i) => (
        <li
          key={l}
          aria-current={step === i + 1 ? "step" : undefined}
          className={`rounded-full border px-3 py-1 ${step === i + 1 ? "border-brand bg-[#e8f1fc] font-medium text-brand" : "border-hair text-ink-2"}`}
        >
          {i + 1}. {l}
          {step > i + 1 && <span className="ml-1">(done)</span>}
        </li>
      ))}
    </ol>
  );
}

function CollectorInstructions({ account, onboarding }: { account: CloudAccount; onboarding: Onboarding | null }) {
  const name = account.name.replace(/"/g, '\\"');
  const env = `export CLOUDGUARD_URL="${typeof window === "undefined" ? "https://<your-cloudguard-host>" : window.location.origin}"
export CLOUDGUARD_API_KEY="<API key from Settings → API keys>"`;
  const regions = account.regions.map((r) => ` --region ${r}`).join("");
  return (
    <div className="space-y-4">
      <p className="text-sm text-ink-2">
        The collector runs in your own environment with your own read-only credentials, builds a configuration snapshot (metadata only) and
        uploads it to CloudGuard. CloudGuard never receives credentials for this account. Use <code>--output snapshot.json</code> instead of{" "}
        <code>--upload</code> if you want to review the snapshot first.
      </p>
      <CodeBlock label="1. Environment" code={env} />
      {account.provider === "AWS" ? (
        <CodeBlock label="2. Collect and upload (AWS)" code={`cloudguard collect aws --account "${name}"${regions} --upload`} />
      ) : account.provider === "GCP" ? (
        <>
          <CodeBlock
            label="2. Collect and upload (Google Cloud)"
            code={`gcloud auth application-default login   # or workload identity federation in CI\ncloudguard collect gcp --project ${account.external_account_id ?? "<project-id>"} --account "${name}" --upload`}
          />
          {onboarding && isGcpOnboarding(onboarding) && (
            <details>
              <summary className="cursor-pointer text-sm font-medium">Read-only permissions the identity running the collector needs</summary>
              <ul className="mt-2 columns-2 font-mono text-xs text-ink-2">
                {onboarding.permissions.map((perm) => (
                  <li key={perm}>{perm}</li>
                ))}
              </ul>
            </details>
          )}
        </>
      ) : (
        <>
          <CodeBlock label="2. Collect and upload (Kubernetes)" code={`cloudguard collect k8s --account "${name}" --upload`} />
          {onboarding && "requirements" in onboarding && (
            <div className="text-sm">
              <h3 className="font-medium">Requirements</h3>
              <ul className="mt-1 list-disc space-y-1 pl-5 text-ink-2">
                {onboarding.requirements.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
      <CodeBlock
        label="Optional: Terraform drift"
        code={`terraform plan -refresh-only -out=plan.out\ncloudguard collect terraform --plan plan.out --account "${name}" --upload`}
      />
      <p className="text-xs text-ink-2">
        Create the API key under{" "}
        <Link href="/settings" className="text-brand hover:underline">
          Settings → API keys
        </Link>
        . Schedule the command (cron, CI job, Kubernetes CronJob) to keep the assessment current.
      </p>
    </div>
  );
}

function Wizard() {
  const router = useRouter();
  const params = useSearchParams();
  const { me } = useMe();
  const requestedProvider = params.get("provider")?.toUpperCase();
  const initialProvider: Provider = requestedProvider === "KUBERNETES" ? "KUBERNETES" : requestedProvider === "GCP" ? "GCP" : "AWS";

  const [step, setStep] = useState(1);
  const [provider, setProvider] = useState<Provider>(initialProvider);
  const [mode, setMode] = useState<IntegrationMode>(initialProvider === "KUBERNETES" ? "COLLECTOR" : "ASSUME_ROLE");
  const [name, setName] = useState("");
  const [environment, setEnvironment] = useState("");
  const [roleArn, setRoleArn] = useState("");
  const [awsAccountId, setAwsAccountId] = useState("");
  const [projectId, setProjectId] = useState("");
  const [serviceAccount, setServiceAccount] = useState("");
  const [regions, setRegions] = useState<string[]>([]);
  const [regionInput, setRegionInput] = useState("");
  const [modules, setModules] = useState<Module[]>([]);
  const [account, setAccount] = useState<CloudAccount | null>(null);
  const [onboarding, setOnboarding] = useState<Onboarding | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [queued, setQueued] = useState<Scan[] | null>(null);

  const entitled = (me?.modules ?? []).filter((m) => ACCOUNT_MODULE_OPTIONS.includes(m));
  const canAdmin = me != null && (me.role === "OWNER" || me.role === "ADMIN");

  useEffect(() => {
    if (me) setModules((prev) => (prev.length ? prev : (me.modules ?? []).filter((m) => ACCOUNT_MODULE_OPTIONS.includes(m))));
  }, [me]);

  function chooseProvider(p: Provider) {
    setProvider(p);
    if (p === "KUBERNETES") setMode("COLLECTOR");
  }

  function addRegion() {
    const parts = regionInput
      .split(/[\s,]+/)
      .map((r) => r.trim().toLowerCase())
      .filter(Boolean);
    const bad = parts.filter((r) => !REGION_RE.test(r));
    if (bad.length) {
      setError(`Not a valid AWS region: ${bad.join(", ")}`);
      return;
    }
    setError(null);
    setRegions((prev) => Array.from(new Set([...prev, ...parts])).slice(0, 20));
    setRegionInput("");
  }

  async function onCreate(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (mode === "ASSUME_ROLE" && roleArn && !ROLE_ARN_RE.test(roleArn.trim())) {
      setError("Role ARN must look like arn:aws:iam::123456789012:role/CloudGuardReadOnly");
      return;
    }
    if (provider === "AWS" && modules.length === 0) {
      setError("Select at least one module.");
      return;
    }
    if (provider === "GCP" && !GCP_PROJECT_RE.test(projectId.trim())) {
      setError("Enter the GCP project ID (6-30 lower-case letters, digits or hyphens), not the project name or number.");
      return;
    }
    if (provider === "GCP" && serviceAccount.trim() && !GCP_SA_RE.test(serviceAccount.trim().toLowerCase())) {
      setError("Service account must look like cloudguard-reader@my-project.iam.gserviceaccount.com");
      return;
    }
    const body: AccountCreateBody = {
      provider,
      name: name.trim(),
      environment: environment.trim() || null,
      integration_mode: mode,
      role_arn: provider === "AWS" && mode === "ASSUME_ROLE" ? roleArn.trim() || null : null,
      service_account: provider === "GCP" && mode === "ASSUME_ROLE" ? serviceAccount.trim().toLowerCase() || null : null,
      external_account_id:
        provider === "GCP" ? projectId.trim() : provider === "AWS" && mode === "COLLECTOR" ? awsAccountId.trim() || null : null,
      regions: provider === "AWS" ? regions : [],
      // Kubernetes: reliability (CloudOps) and security posture checks. GCP: Cloud security only (no GCP FinOps yet).
      modules: provider === "KUBERNETES" ? ["cloudops", "cspm"] : provider === "GCP" ? ["cspm"] : modules,
    };
    setBusy(true);
    try {
      const acc = await post<CloudAccount>("/accounts", body);
      setAccount(acc);
      setOnboarding(await api<Onboarding>(`/accounts/${acc.id}/onboarding`));
      setStep(2);
    } catch (err) {
      if (err instanceof ApiError && err.status === 402)
        setError(`${err.message} Ask your CloudGuard administrator to raise the account limit of your package.`);
      else if (err instanceof ApiError && err.status === 501) setError(`${err.message}`);
      else setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function onVerify() {
    if (!account) return;
    setError(null);
    setBusy(true);
    try {
      let acc = account;
      const sa = serviceAccount.trim().toLowerCase();
      if (acc.provider === "GCP" && sa && sa !== acc.service_account) {
        if (!GCP_SA_RE.test(sa)) throw new Error("Service account must look like cloudguard-reader@my-project.iam.gserviceaccount.com");
        acc = await patch<CloudAccount>(`/accounts/${acc.id}`, { service_account: sa });
      }
      const arn = roleArn.trim();
      if (acc.provider === "AWS" && arn && arn !== acc.role_arn) {
        if (!ROLE_ARN_RE.test(arn)) throw new Error("Role ARN must look like arn:aws:iam::123456789012:role/CloudGuardReadOnly");
        acc = await patch<CloudAccount>(`/accounts/${acc.id}`, { role_arn: arn });
      }
      acc = await post<CloudAccount>(`/accounts/${acc.id}/verify`);
      setAccount(acc);
    } catch (err) {
      setError((err as Error).message);
      try {
        setAccount(await api<CloudAccount>(`/accounts/${account.id}`));
      } catch {
        /* keep previous state */
      }
    } finally {
      setBusy(false);
    }
  }

  async function onAssess() {
    if (!account) return;
    setError(null);
    setBusy(true);
    try {
      setQueued(await post<Scan[]>(`/accounts/${account.id}/assessments`));
    } catch (err) {
      setError(err instanceof ApiError && err.status === 402 ? `${err.message}` : (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (me && !canAdmin) {
    return (
      <div className="card p-6 text-sm">
        Only organization owners and admins can connect accounts.{" "}
        <Link href="/cloud" className="text-brand hover:underline">
          Back to cloud security
        </Link>
      </div>
    );
  }

  const isCollector = mode === "COLLECTOR";
  const k8sNotEntitled = provider === "KUBERNETES" && me != null && !me.modules.includes("cloudops");

  return (
    <>
      <Steps step={step} />
      <div className="mb-4">
        <ErrorBox message={error} />
      </div>

      {step === 1 && (
        <form onSubmit={onCreate} className="card space-y-5 p-6">
          <fieldset>
            <legend className="label">Provider</legend>
            <div className="flex flex-wrap gap-2">
              {(
                [
                  ["AWS", "Amazon Web Services"],
                  ["GCP", "Google Cloud project"],
                  ["KUBERNETES", "Kubernetes cluster (EKS, GKE …)"],
                ] as const
              ).map(([p, label]) => (
                <label key={p} className={`flex cursor-pointer items-center gap-2 rounded-lg border px-3 py-2 text-sm ${provider === p ? "border-brand" : "border-black/15"}`}>
                  <input type="radio" name="provider" value={p} checked={provider === p} onChange={() => chooseProvider(p)} />
                  {label}
                </label>
              ))}
              {(["Microsoft Azure"] as const).map((label) => (
                <label key={label} className="flex cursor-not-allowed items-center gap-2 rounded-lg border border-dashed border-black/15 px-3 py-2 text-sm text-ink-2">
                  <input type="radio" name="provider" disabled />
                  {label} <Pill>Roadmap</Pill>
                </label>
              ))}
            </div>
            {k8sNotEntitled && <p className="mt-2 text-sm text-[#a15c00]">CloudOps is not included in your package, so cluster snapshots cannot be assessed.</p>}
          </fieldset>

          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <label className="label" htmlFor="name">
                {provider === "KUBERNETES" ? "Cluster name" : "Account name"}
              </label>
              <input
                id="name"
                className="input"
                required
                maxLength={200}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={provider === "KUBERNETES" ? "prod-eks" : "production"}
              />
              <p className="mt-1 text-xs text-ink-2">The collector refers to the account by this name.</p>
            </div>
            <div>
              <label className="label" htmlFor="environment">Environment (optional)</label>
              <input
                id="environment"
                className="input"
                maxLength={30}
                value={environment}
                onChange={(e) => setEnvironment(e.target.value)}
                placeholder="production, staging, dev"
                list="env-options"
              />
              <datalist id="env-options">
                <option value="production" />
                <option value="staging" />
                <option value="development" />
              </datalist>
            </div>
          </div>

          {(provider === "AWS" || provider === "GCP") && (
            <fieldset>
              <legend className="label">Integration</legend>
              <div className="space-y-2 text-sm">
                <label className="flex items-start gap-2">
                  <input type="radio" name="mode" className="mt-1" checked={mode === "ASSUME_ROLE"} onChange={() => setMode("ASSUME_ROLE")} />
                  <span>
                    <span className="font-medium">{provider === "GCP" ? "Read-only service account impersonation" : "Read-only cross-account role"}</span>
                    <span className="block text-ink-2">
                      {provider === "GCP"
                        ? "CloudGuard impersonates a service account you create, with a read-only custom role and 15-minute tokens. No service account keys are created or stored."
                        : "CloudGuard assumes a role you create, using an External ID. No permanent credentials are stored."}
                    </span>
                  </span>
                </label>
                <label className="flex items-start gap-2">
                  <input type="radio" name="mode" className="mt-1" checked={mode === "COLLECTOR"} onChange={() => setMode("COLLECTOR")} />
                  <span>
                    <span className="font-medium">Collector upload</span>
                    <span className="block text-ink-2">You run the CloudGuard CLI in your environment and upload a snapshot. CloudGuard has no access to the account.</span>
                  </span>
                </label>
              </div>
            </fieldset>
          )}

          {provider === "GCP" && (
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label className="label" htmlFor="gcp_project">Project ID</label>
                <input
                  id="gcp_project"
                  className="input font-mono"
                  required
                  maxLength={30}
                  value={projectId}
                  onChange={(e) => setProjectId(e.target.value)}
                  placeholder="acme-prod-123"
                />
                <p className="mt-1 text-xs text-ink-2">Snapshots for any other project are rejected for this account.</p>
              </div>
              {mode === "ASSUME_ROLE" && (
                <div>
                  <label className="label" htmlFor="gcp_sa">Service account (optional now)</label>
                  <input
                    id="gcp_sa"
                    className="input font-mono"
                    maxLength={320}
                    value={serviceAccount}
                    onChange={(e) => setServiceAccount(e.target.value)}
                    placeholder="cloudguard-reader@acme-prod-123.iam.gserviceaccount.com"
                  />
                  <p className="mt-1 text-xs text-ink-2">You can enter it after creating it in the next step.</p>
                </div>
              )}
              <p className="text-xs text-ink-2 md:col-span-2">
                Module: {MODULE_LABEL.cspm}. FinOps for Google Cloud is not available yet.
              </p>
            </div>
          )}

          {provider === "AWS" && mode === "ASSUME_ROLE" && (
            <div>
              <label className="label" htmlFor="role_arn">Role ARN (optional now)</label>
              <input
                id="role_arn"
                className="input font-mono"
                value={roleArn}
                onChange={(e) => setRoleArn(e.target.value)}
                placeholder="arn:aws:iam::123456789012:role/CloudGuardReadOnly"
              />
              <p className="mt-1 text-xs text-ink-2">You can enter it after creating the role in the next step.</p>
            </div>
          )}

          {provider === "AWS" && mode === "COLLECTOR" && (
            <div>
              <label className="label" htmlFor="aws_account_id">AWS account ID (optional)</label>
              <input
                id="aws_account_id"
                className="input font-mono"
                inputMode="numeric"
                pattern="\d{12}"
                maxLength={12}
                value={awsAccountId}
                onChange={(e) => setAwsAccountId(e.target.value)}
                placeholder="123456789012"
              />
            </div>
          )}

          {provider === "AWS" && (
            <div>
              <label className="label" htmlFor="region">Regions</label>
              <div className="flex gap-2">
                <input
                  id="region"
                  className="input"
                  value={regionInput}
                  onChange={(e) => setRegionInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      addRegion();
                    }
                  }}
                  placeholder="eu-west-1, us-east-1"
                />
                <button type="button" className="btn-secondary" onClick={addRegion} disabled={!regionInput.trim()}>
                  Add region
                </button>
              </div>
              {regions.length > 0 ? (
                <ul className="mt-2 flex flex-wrap gap-2" aria-label="Selected regions">
                  {regions.map((r) => (
                    <li key={r} className="inline-flex items-center gap-1 rounded bg-neutral-100 px-2 py-0.5 text-xs">
                      <span className="font-mono">{r}</span>
                      <button type="button" className="text-ink-2 hover:text-ink" onClick={() => setRegions(regions.filter((x) => x !== r))} aria-label={`Remove ${r}`}>
                        ×
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-xs text-ink-2">Leave empty to use the platform&apos;s default regions.</p>
              )}
            </div>
          )}

          {provider === "AWS" && (
            <fieldset>
              <legend className="label">Modules</legend>
              {entitled.length === 0 ? (
                <p className="text-sm text-[#a15c00]">Your package includes neither Cloud security nor FinOps.</p>
              ) : (
                <div className="flex flex-wrap gap-4 text-sm">
                  {entitled.map((m) => (
                    <label key={m} className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={modules.includes(m)}
                        onChange={(e) => setModules(e.target.checked ? [...modules, m] : modules.filter((x) => x !== m))}
                      />
                      {MODULE_LABEL[m]}
                    </label>
                  ))}
                </div>
              )}
            </fieldset>
          )}

          <div className="flex gap-2">
            <button type="submit" className="btn-primary" disabled={busy || !name.trim()}>
              {busy ? "Creating…" : "Create and continue"}
            </button>
            <Link href={provider === "KUBERNETES" ? "/cloudops" : "/cloud"} className="btn-secondary">
              Cancel
            </Link>
          </div>
        </form>
      )}

      {step === 2 && account && (
        <section className="card space-y-5 p-6">
          {isCollector ? (
            <>
              <h2 className="font-semibold">Run the collector</h2>
              <CollectorInstructions account={account} onboarding={onboarding} />
            </>
          ) : onboarding && isGcpOnboarding(onboarding) ? (
            <>
              <div>
                <h2 className="font-semibold">Create the read-only service account in {account.external_account_id}</h2>
                <p className="mt-1 text-sm text-ink-2">
                  The custom role contains only <code>get</code>, <code>list</code> and <code>getIamPolicy</code> permissions on configuration
                  metadata — no object, secret, database or log-entry contents. CloudGuard stores only the service account e-mail and the
                  verification token; no keys.
                </p>
              </div>
              {!onboarding.platform_identity_configured && (
                <div role="alert" className="rounded-lg border border-[#f5d48a] bg-[#fff4d6] px-3 py-2 text-sm text-[#7a4a00]">
                  The CloudGuard platform service account is not configured on this installation, so the commands contain a placeholder for
                  the Token Creator grant. Ask your CloudGuard administrator, or use the collector instead.
                </div>
              )}
              <div>
                <div className="label">Verification token (put it in the service account description)</div>
                <code className="rounded border border-hair bg-[#f7f8fa] px-2 py-1 font-mono text-sm">{onboarding.verification_token}</code>
              </div>
              <CodeBlock label="gcloud" code={onboarding.gcloud} />
              <CodeBlock label="Terraform" code={onboarding.terraform} />
              <details>
                <summary className="cursor-pointer text-sm font-medium">Permissions in the custom role ({onboarding.permissions.length})</summary>
                <ul className="mt-2 columns-2 font-mono text-xs text-ink-2">
                  {onboarding.permissions.map((perm) => (
                    <li key={perm}>{perm}</li>
                  ))}
                </ul>
              </details>
              <ul className="list-disc space-y-1 pl-5 text-sm text-ink-2">
                {onboarding.notes.map((n) => (
                  <li key={n}>{n}</li>
                ))}
              </ul>
            </>
          ) : onboarding && isAwsOnboarding(onboarding) ? (
            <>
              <div>
                <h2 className="font-semibold">Create the read-only role in {account.name}</h2>
                <p className="mt-1 text-sm text-ink-2">
                  The role uses the AWS managed <code>SecurityAudit</code> policy (metadata only), a small inline read-only policy for cost and
                  metric APIs, and an explicit deny on data reads (S3 objects, secrets, parameters, database items). It cannot change anything in
                  your account. CloudGuard stores only the role ARN and External ID — no permanent credentials.
                </p>
              </div>
              {!onboarding.platform_account_configured && (
                <div role="alert" className="rounded-lg border border-[#f5d48a] bg-[#fff4d6] px-3 py-2 text-sm text-[#7a4a00]">
                  The CloudGuard platform AWS account ID is not configured on this installation, so the templates contain a placeholder. Ask
                  your CloudGuard administrator before deploying the role.
                </div>
              )}
              <div>
                <div className="label">External ID</div>
                <div className="flex items-center gap-2">
                  <code className="rounded border border-hair bg-[#f7f8fa] px-2 py-1 font-mono text-sm">{onboarding.external_id}</code>
                </div>
              </div>
              <CodeBlock label="CloudFormation" code={onboarding.cloudformation} />
              <CodeBlock label="Terraform" code={onboarding.terraform} />
              <details>
                <summary className="cursor-pointer text-sm font-medium">Trust policy and inline policy (JSON)</summary>
                <div className="mt-3 space-y-3">
                  <CodeBlock label="Trust policy" code={JSON.stringify(onboarding.trust_policy, null, 2)} />
                  <CodeBlock label="Inline policy" code={JSON.stringify(onboarding.inline_policy, null, 2)} />
                  <p className="text-xs text-ink-2">Managed policies: {onboarding.managed_policies.join(", ")}</p>
                </div>
              </details>
              <ul className="list-disc space-y-1 pl-5 text-sm text-ink-2">
                {onboarding.notes.map((n) => (
                  <li key={n}>{n}</li>
                ))}
              </ul>
            </>
          ) : (
            <Spinner />
          )}
          <div className="flex gap-2">
            {isCollector ? (
              <Link href={account.provider === "KUBERNETES" ? "/cloudops" : `/cloud/accounts/${account.id}`} className="btn-primary">
                Done
              </Link>
            ) : (
              <button type="button" className="btn-primary" onClick={() => setStep(3)}>
                {account.provider === "GCP" ? "I have created the service account" : "I have created the role"}
              </button>
            )}
            <Link href={`/cloud/accounts/${account.id}`} className="btn-secondary">
              Go to account
            </Link>
          </div>
        </section>
      )}

      {step === 3 && account && (
        <section className="card space-y-5 p-6">
          <h2 className="font-semibold">Verify the connection</h2>
          {account.provider === "GCP" ? (
            <>
              <p className="text-sm text-ink-2">
                CloudGuard impersonates the service account, checks that its description contains the verification token and that it can
                read the project. Nothing in your project is changed.
              </p>
              <div>
                <label className="label" htmlFor="verify_sa">Service account</label>
                <input
                  id="verify_sa"
                  className="input font-mono"
                  value={serviceAccount || account.service_account || ""}
                  onChange={(e) => setServiceAccount(e.target.value)}
                  placeholder={`cloudguard-reader@${account.external_account_id ?? "my-project"}.iam.gserviceaccount.com`}
                  required
                />
              </div>
            </>
          ) : (
            <>
              <p className="text-sm text-ink-2">
                CloudGuard assumes the role with the External ID and confirms the account it lands in. Nothing in your account is read or
                changed during verification.
              </p>
              <div>
                <label className="label" htmlFor="verify_role_arn">Role ARN</label>
                <input
                  id="verify_role_arn"
                  className="input font-mono"
                  value={roleArn}
                  onChange={(e) => setRoleArn(e.target.value)}
                  placeholder="arn:aws:iam::123456789012:role/CloudGuardReadOnly"
                  required
                />
                <p className="mt-1 text-xs text-ink-2">Shown as the RoleArn output of the CloudFormation stack or Terraform.</p>
              </div>
            </>
          )}
          <div className="flex items-center gap-2 text-sm">
            Status: <Pill tone={ACCOUNT_STATUS[account.status].tone}>{ACCOUNT_STATUS[account.status].label}</Pill>
            {account.external_account_id && (
              <span className="text-ink-2">
                {account.provider === "GCP" ? "GCP project" : "AWS account"} {account.external_account_id}
              </span>
            )}
          </div>
          {account.status_message && <p className="text-sm text-[#b42318]">{account.status_message}</p>}
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn-secondary" onClick={() => void onVerify()} disabled={busy || (account.provider === "GCP" ? !(serviceAccount.trim() || account.service_account) : !roleArn.trim())}>
              {busy ? "Working…" : "Verify connection"}
            </button>
            <button type="button" className="btn-primary" onClick={() => void onAssess()} disabled={busy || account.status !== "CONNECTED" || queued != null}>
              Run first assessment
            </button>
            <button type="button" className="btn-secondary" onClick={() => setStep(2)}>
              Back to templates
            </button>
          </div>
          {queued && (
            <div role="status" className="rounded-lg border border-[#b7d3f5] bg-[#e8f1fc] px-3 py-2 text-sm text-[#1757ac]">
              Assessment queued ({queued.map((s) => MODULE_LABEL[s.module ?? "cspm"]).join(", ")}).{" "}
              <button type="button" className="font-medium underline" onClick={() => router.push(`/cloud/accounts/${account.id}`)}>
                Open the account
              </button>{" "}
              to follow progress.
            </div>
          )}
        </section>
      )}
    </>
  );
}

export default function NewAccountPage() {
  return (
    <>
      <PageHeader
        title="Connect an account"
        subtitle="Read-only access only. CloudGuard assesses configuration; it never changes your resources."
      />
      <Suspense fallback={<Spinner />}>
        <Wizard />
      </Suspense>
    </>
  );
}
