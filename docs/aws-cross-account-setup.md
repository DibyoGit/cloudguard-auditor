# AWS cross-account setup

CloudGuard reads AWS configuration through a **read-only IAM role in your account** that the CloudGuard platform
assumes with a per-account **External ID**. No access keys are created or stored, sessions last 15 minutes, and
CloudGuard can never change, stop or delete anything.

If you prefer that nothing outside your environment calls your AWS APIs, use the
[collector option](#option-b-run-the-collector-yourself) instead.

## Option A: cross-account role (recommended)

1. In CloudGuard: **Cloud security → Add account**. Choose *AWS*, *Cross-account role*, give it a name and the regions
   to assess, and pick the modules (Cloud security, FinOps).
2. CloudGuard shows your **External ID** (`cg-…`, unique to this account) and ready-made templates.
3. Create the role with one of them, signed in to the AWS account you want assessed:
   - **CloudFormation**: *Create stack → Upload template*, paste the template, deploy. The output `RoleArn` is what you need.
   - **Terraform**: copy the snippet into your IaC repository and apply it.
4. Paste the role ARN into CloudGuard and click **Verify connection**. CloudGuard calls `sts:AssumeRole` with the
   External ID and `sts:GetCallerIdentity`; the account id must match the role ARN.
5. Click **Run assessment**. The first assessment usually takes 1–3 minutes per region.

### What the role allows

| Part | Content | Why |
|---|---|---|
| Trust policy | Only the CloudGuard platform account, only with `sts:ExternalId = <your id>` | Prevents the confused-deputy problem: another CloudGuard customer cannot make the platform assume your role |
| Managed policy | `arn:aws:iam::aws:policy/SecurityAudit` | AWS-maintained, metadata-only read access (`Get*`, `List*`, `Describe*` for configuration) |
| Inline allow | `ce:GetCostAndUsage`, `ce:GetCostForecast`, `cloudwatch:GetMetricStatistics`, `cloudwatch:DescribeAlarms`, `backup:ListBackupPlans`, `backup:ListProtectedResources`, `securityhub:DescribeHub`, `guardduty:GetDetector`, `guardduty:ListDetectors`, `s3:GetAccountPublicAccessBlock` | Cost (FinOps) and utilisation data not included in SecurityAudit |
| Inline **deny** | `s3:GetObject*`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`, `dynamodb:GetItem/Query/Scan`, `rds-data:*`, `lambda:GetFunction` | Guarantees CloudGuard never reads your data, secrets or code, even if a future AWS policy change widened SecurityAudit |

CloudGuard reads only the last 4 characters of access key ids, never secret keys, and never object contents.

### Optional hardening on your side

- Add `aws:SourceIp` or `aws:PrincipalArn` conditions if your contract specifies the platform's egress IPs / role.
- Use AWS Organizations: deploy the stack as a **StackSet** to every member account; register each account in CloudGuard.
- Monitor the role with CloudTrail (`AssumeRole` events from the CloudGuard account).
- Remove access at any time by deleting the stack; CloudGuard marks the account *error* on the next assessment.

### Troubleshooting

| Message | Cause |
|---|---|
| `AccessDenied` on verify | Role ARN wrong, trust policy edited, or External ID mismatch |
| Some services *not assessed* | The role lacks a permission (e.g. SCP blocks `guardduty:*`). Those checks are reported as *Not assessed*, never as compliant |
| No cost data | Cost Explorer not enabled in the payer account, or the account is a member whose costs are only visible from the payer |

## Option B: run the collector yourself

```bash
# from source (see docs/cli.md): cd backend && pip install -e .   -> provides the `cloudguard` command
export CLOUDGUARD_URL=https://cloudguard.example.com
export CLOUDGUARD_API_KEY=cg_…          # Settings → API keys (ingest-only key)
cloudguard collect aws --account "production" --region eu-west-1 --region us-east-1 --output snapshot.json   # review
cloudguard collect aws --account "production" --region eu-west-1 --upload
```

It uses your normal AWS credential chain (profile, SSO, instance role) and the same read-only calls as Option A.
Register the account in CloudGuard first with integration mode *Collector* and its 12-digit account id; snapshots from a
different account id are rejected. Schedule it weekly in your CI or cron.

## Platform operator notes

- Set `AWS_PLATFORM_ACCOUNT_ID` (shown in templates). The **jobs-worker** needs credentials of that account allowed to
  call `sts:AssumeRole` on `arn:aws:iam::*:role/CloudGuardReadOnly` (IRSA / instance profile; no static keys in env).
- `AWS_ASSUME_ROLE_DURATION_SECONDS` defaults to 900. External IDs are generated server-side (`cg-` + 128-bit random).
