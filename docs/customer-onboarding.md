# Customer onboarding guide

For the person setting up CloudGuard for their company (CTO, head of platform, DevOps lead). Plan 30–60 minutes.

## 1. Create the organization and secure it

1. Register (or accept the invitation your CloudGuard contact sent). The first user is the **Owner**.
2. **Settings → Security**: enable multi-factor authentication (any TOTP app). Store the recovery codes offline.
3. **Settings → Organization**: turn on *Require MFA for all members*, set the data retention period, add a contact e-mail.
4. Invite colleagues with the least role they need:

| Role | Can |
|---|---|
| Owner | everything, including other owners and deleting data |
| Admin | connect accounts, manage members (not owners), schedules, packages limits shown |
| Member | run assessments, triage findings, upload evidence, manage remediation |
| Viewer | read-only dashboards and reports (auditors, executives) |

## 2. Connect what you want assessed

| Module | How | Guide |
|---|---|---|
| Cloud security + FinOps (AWS) | Read-only cross-account role with External ID (5 minutes with CloudFormation), or run the collector yourself | [aws-cross-account-setup.md](aws-cross-account-setup.md) |
| Cloud security (GCP) | Run `cloudguard collect gcp` with your own read-only credentials, or let CloudGuard impersonate a read-only service account you create (gcloud/Terraform generated). One CloudGuard account per project | [gcp-setup.md](gcp-setup.md) |
| DevSecOps | Add `cloudguard scan . --upload --fail-on high` to CI (GitHub Actions / GitLab CI), or upload files in the UI | [cli.md](cli.md) |
| CloudOps + Kubernetes security (EKS, GKE, …), Terraform drift | Run `cloudguard collect k8s` / `collect terraform` weekly from CI or a bastion | [cli.md](cli.md#collectors-cloudguard-collect) |
| SOC 2 readiness | Nothing to connect: it uses the results above plus evidence you upload | below |

API keys for CI and collectors: **Settings → API keys**. Keys can only *send* results, not read your data; revoke them
any time.

## 3. Review the first results

- **Overview** shows the posture score (0–100), open critical/high issues and each module's state.
- **Remediation** lists every open issue across modules. Assign an owner and a due date to every critical and high item.
  Mark *Risk accepted* or *False positive* with a note when appropriate; these decisions are kept on later assessments.
  Items become **Resolved** automatically when a later assessment no longer finds the issue; nobody can tick them off by hand.
- **FinOps** recommendations are estimates. CloudGuard never stops, deletes or resizes anything; your team decides and acts.

## 4. Prepare for SOC 2

**SOC 2** shows 17 controls from the Trust Services Criteria (Security, Availability, Confidentiality) with status
*Compliant, Partially compliant, Non-compliant* or *Not assessed*, the automated evidence behind it, and what is missing.

1. Assign an owner to each control.
2. Upload the manual evidence listed as missing (policies, access reviews, incident response plan, restore test, vendor
   reviews). Accepted formats: PDF, PNG, JPEG, DOCX, XLSX, CSV, TXT, Markdown, JSON (content is checked, not just the extension); max 10 MB. Every upload is versioned and hashed.
3. Fix the non-compliant technical findings, re-run assessments, and watch the readiness indicator.
4. **Export audit package** produces a ZIP (control status, evidence files and a SHA-256 manifest) for your auditor.

CloudGuard's readiness indicator helps you prepare. It does **not** establish SOC 2 compliance or replace the
independent CPA firm that performs your SOC 2 examination.

## 5. Make it continuous

**Settings → Schedules**: weekly assessment of each connected AWS account and the monthly **executive report** (PDF for
founders/CTO: posture, top risks, progress, cost, SOC 2 readiness), e-mailed to the recipients you choose. Collector-based
accounts are scheduled in your own CI.

## 6. Offboarding

Deleting a cloud account in CloudGuard removes its assessments, findings, resources and cost data. Delete the AWS role
(CloudFormation stack), or the GCP service account and custom role, on your side. Organization deletion (on request, by the platform operator) purges all tenant data;
the platform audit trail keeps its events, detached from the deleted organization.
