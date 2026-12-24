# Google Cloud (GCP) setup

CloudGuard assesses a GCP project's configuration with read-only API calls. It never changes resources, never reads data
(bucket objects, secrets, database rows, log entries) and never needs a service account key.

There are two ways to connect a project. Both produce the same snapshot and the same findings.

| | Collector (recommended for most teams) | Hosted (service account impersonation) |
|---|---|---|
| Who calls Google APIs | `cloudguard collect gcp` running in your environment (laptop, CI job, Cloud Run job) | The CloudGuard backend |
| Credentials | Your own Application Default Credentials / workload identity | A short-lived token for a service account you create (15 minutes, read-only scope) |
| What CloudGuard stores | Nothing but the uploaded snapshot | The service account e-mail and the verification token |
| Network | Outbound HTTPS from your environment to CloudGuard | CloudGuard → `*.googleapis.com` |

The collector is the default for customer environments ("customer-controlled collector"). Hosted mode needs a CloudGuard
installation that runs with a Google identity (`GCP_PLATFORM_SERVICE_ACCOUNT`).

## 1. Create the account in CloudGuard

*Cloud security → Connect an account → Google Cloud project*. Enter the **project ID** (for example `acme-prod-123`, not the
display name or the project number). Snapshots for any other project are rejected for this account (HTTP 409).

The next page shows a **verification token** (`cg-…`), `gcloud` commands, an equivalent Terraform module and the exact
permission list. The same bundle is available from `GET /api/v1/accounts/{id}/onboarding`.

## 2. Read-only custom role

Both modes use a custom role `cloudguardReadOnly` with exactly these permissions:

| Permission | Used for |
|---|---|
| `resourcemanager.projects.get` | project metadata, verification |
| `resourcemanager.projects.getIamPolicy` | project IAM bindings and audit log configuration |
| `iam.serviceAccounts.get`, `iam.serviceAccounts.list` | service accounts, verification token check |
| `iam.serviceAccountKeys.list` | user-managed key age (only the last 4 characters of a key id are kept) |
| `orgpolicy.policy.get` | effective organisation policies on the project |
| `storage.buckets.list`, `storage.buckets.get`, `storage.buckets.getIamPolicy` | bucket configuration and IAM (never objects) |
| `compute.projects.get` | project-wide metadata security keys, default service account |
| `compute.firewalls.list`, `compute.networks.list`, `compute.subnetworks.list` | VPC firewall rules, default network, flow logs |
| `compute.instances.list` | VM configuration |
| `cloudsql.instances.list` | Cloud SQL configuration |
| `container.clusters.list` | GKE cluster and node pool configuration |
| `logging.sinks.list` | log export sinks |
| `securitycenter.findings.list` | active Security Command Center findings (optional) |

There are no `*.create`, `*.update`, `*.delete`, `*.setIamPolicy` or data-plane permissions (`storage.objects.*`,
`secretmanager.versions.access`, `bigquery.tables.getData`, …). OAuth tokens are requested with the
`https://www.googleapis.com/auth/cloud-platform.read-only` scope, so even a mis-granted role cannot be used to write.

For many projects, create the role at organisation level and bind it on a folder instead of per project.

## 3a. Collector mode

```bash
# local: your user credentials
gcloud auth application-default login
# or CI: workload identity federation / an attached service account that holds cloudguardReadOnly on the project

export CLOUDGUARD_URL=https://cloudguard.example.com
export CLOUDGUARD_API_KEY=<API key from Settings → API keys>
cloudguard collect gcp --project acme-prod-123 --account "data-prod" --upload
# review first instead of uploading:
cloudguard collect gcp --project acme-prod-123 --output snapshot.json
```

Requirements:

- `pip install -e backend` (the collector needs `google-auth` and `requests`, listed in `backend/requirements.txt`).
- The identity running the command needs the permissions above on the project (the custom role, or `roles/viewer` +
  `roles/iam.securityReviewer` + `roles/orgpolicy.policyViewer` + `roles/securitycenter.findingsViewer`).
- `--no-scc` skips Security Command Center.

For GitHub Actions, use [workload identity federation](https://cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines)
(`google-github-actions/auth`) so no key is stored in the repository.

## 3b. Hosted mode (service account impersonation)

Run the generated commands (or Terraform). They:

1. create the custom role;
2. create the service account `cloudguard-reader@<project>.iam.gserviceaccount.com` **with the verification token in its
   description**;
3. bind the role to that service account on the project;
4. grant the CloudGuard platform identity `roles/iam.serviceAccountTokenCreator` **on that one service account only**.

Then enter the service account e-mail and press *Verify*. CloudGuard impersonates it, checks that its description contains
this account's verification token, and checks that it can read the project.

Why the verification token: the platform identity is shared by all CloudGuard tenants. Without the check, tenant B could
register tenant A's service account e-mail and get A's assessment (the "confused deputy" problem). The token is unique per
CloudGuard account, as the External ID is for AWS.

### Platform configuration (CloudGuard operators)

| Setting | Meaning |
|---|---|
| `GCP_PLATFORM_SERVICE_ACCOUNT` | e-mail of the Google identity the backend and worker run as; shown to customers in the Token Creator grant |
| `GCP_IMPERSONATION_LIFETIME_SECONDS` | token lifetime, default 900 |

The worker obtains its own identity through Application Default Credentials: GKE Workload Identity, Cloud Run's service
account, or (outside Google Cloud) workload identity federation. Do not mount a service account key file.

## 4. Enabled APIs

Google requires each API to be enabled in the project whose quota is used (the customer project for impersonated calls):
`cloudresourcemanager`, `iam`, `orgpolicy`, `storage`, `compute`, `sqladmin`, `container`, `logging` and, optionally,
`securitycenter`. A disabled API or a missing permission does **not** fail the assessment: that service is reported as
**not assessed** in the run's coverage, and no "passing" result is inferred for it.

## 5. Supported checks

| Area | Rules |
|---|---|
| IAM | `CG-GCP-IAM-001` basic roles (Owner/Editor) to users/groups · `002` project roles to `allUsers`/`allAuthenticatedUsers` · `003` service accounts holding basic roles · `004` user-managed service account keys (HIGH when older than 90 days) · `005` Service Account User / Token Creator / Key Admin granted to users or groups at project level · `006` consumer (gmail.com) accounts |
| Organisation policy (effective on the project) | `CG-GCP-ORG-001` SA key creation · `002` public access prevention · `003` uniform bucket-level access · `004` OS Login · `005` domain-restricted sharing · `006` Cloud SQL public IP · `007` automatic Editor grant to default SAs · `008` VM external IPs |
| Cloud Storage | `CG-GCP-GCS-001` public bucket · `002` fine-grained ACLs · `003` public access prevention not enforced · `005` neither versioning nor retention |
| VPC firewall | `CG-GCP-NET-001/002` admin/database ports open to the internet · `003` all traffic from the internet · `004` default network exists · `005` subnets without flow logs |
| Cloud Audit Logs | `CG-GCP-LOG-001` Data Access logs not enabled for all services · `002` no long-term log sink · `003` principals exempted from audit logging |
| Compute Engine | `CG-GCP-GCE-001` external IP · `002` default SA with cloud-platform scope · `003` serial console · `004` secure boot off · `005` OS Login off · `006` IP forwarding · `007` project-wide SSH keys |
| Cloud SQL | `CG-GCP-SQL-001` authorised network 0.0.0.0/0 · `002` public IP · `003` unencrypted connections allowed · `004` backups disabled · `005` production instance not highly available |
| GKE | `CG-GCP-GKE-001` legacy ABAC · `002` public control plane without authorised networks · `003` public nodes · `004` Workload Identity off · `005` network policy off · `006` Shielded nodes off · `007` node pool uses default SA · `008` legacy client certificate · `009` logging/monitoring off · `010` auto-upgrade/repair off · `011` no release channel · `012` secrets encryption off |
| Security Command Center | `CG-GCP-SCC-<CATEGORY>` one finding per active, unmuted SCC finding category (when SCC is activated and readable) |
| Drift | `CG-GCP-DRIFT-001` security-relevant configuration changed since the previous assessment (firewalls, buckets, SQL, GKE, VMs) |

Workloads inside GKE clusters (RBAC, privileged pods, pod security admission, network policies) are assessed by the shared
Kubernetes checks: connect the cluster as a Kubernetes account and run `cloudguard collect k8s` (see `docs/cli.md`).
Terraform code for GCP is checked by the built-in `CG-TF-GCP-001…022` rules in every repository scan.

All findings map to SOC 2 control areas in *Compliance → SOC 2*. GCP evidence (IAM inventory, encryption, firewall review,
audit logging, monitoring, backups) satisfies the same provider-neutral evidence requirements as AWS evidence. This is a
technical readiness indicator; it is not a SOC 2 report and does not make an organisation compliant.

## 6. Limitations

- **Tested against recorded API responses, not a live project.** The collector is exercised in the test suite with a fake
  HTTP transport returning Google API JSON; it has not yet been run against a real GCP organisation from this repository.
  Validate in a non-production project first.
- One project per CloudGuard account. Organisation- and folder-level IAM and policies are only visible through their
  effect on the project (effective org policy); bindings inherited from folders/organisation are not listed.
- No GCP FinOps (billing export / recommender) module yet; GCP accounts run Cloud security only.
- MFA (2-Step Verification) is enforced in Cloud Identity / Google Workspace, which this role cannot read. Upload the
  admin-console setting as manual evidence for `cloud.mfa_configuration`.
- Not covered yet: BigQuery dataset ACLs, Cloud KMS key rotation (live; Terraform is covered), Cloud Run / Cloud Functions,
  Pub/Sub, Artifact Registry, VPC Service Controls, Access Context Manager.
- Lists are capped at 2,000 items per resource type per run.
- Security Command Center findings are summarised by category; CloudGuard does not replace SCC triage.
