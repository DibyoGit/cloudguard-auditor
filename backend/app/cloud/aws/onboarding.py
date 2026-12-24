"""Customer-facing templates for the read-only cross-account role.

Permissions: the AWS managed SecurityAudit policy (metadata-only read access, no data such
as S3 objects, DynamoDB items or secrets) plus a small inline policy for cost and metric
APIs that SecurityAudit does not include. The trust policy only allows the CloudGuard
platform account and requires the per-account External ID.
"""

from __future__ import annotations

import json

EXTRA_ACTIONS = [
    "ce:GetCostAndUsage",
    "ce:GetCostForecast",
    "cloudwatch:GetMetricStatistics",
    "cloudwatch:DescribeAlarms",
    "backup:ListBackupPlans",
    "backup:ListProtectedResources",
    "securityhub:DescribeHub",
    "guardduty:GetDetector",
    "guardduty:ListDetectors",
    "s3:GetAccountPublicAccessBlock",
]
DENY_DATA_ACTIONS = ["s3:GetObject*", "secretsmanager:GetSecretValue", "ssm:GetParameter*", "kms:Decrypt", "dynamodb:GetItem",
                     "dynamodb:Query", "dynamodb:Scan", "rds-data:*", "lambda:GetFunction"]


def trust_policy(platform_account_id: str, external_id: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{platform_account_id}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
        }],
    }


def inline_policy() -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "CloudGuardCostAndMetrics", "Effect": "Allow", "Action": EXTRA_ACTIONS, "Resource": "*"},
            {"Sid": "NeverReadData", "Effect": "Deny", "Action": DENY_DATA_ACTIONS, "Resource": "*"},
        ],
    }


def cloudformation(platform_account_id: str, external_id: str, role_name: str = "CloudGuardReadOnly") -> str:
    return f"""AWSTemplateFormatVersion: '2010-09-09'
Description: CloudGuard read-only assessment role (no data access, no write access)
Resources:
  CloudGuardRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: {role_name}
      MaxSessionDuration: 3600
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: arn:aws:iam::{platform_account_id}:root
            Action: sts:AssumeRole
            Condition:
              StringEquals:
                sts:ExternalId: {external_id}
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/SecurityAudit
      Policies:
        - PolicyName: CloudGuardCostAndMetrics
          PolicyDocument: {json.dumps(inline_policy())}
Outputs:
  RoleArn:
    Value: !GetAtt CloudGuardRole.Arn
"""


def terraform(platform_account_id: str, external_id: str, role_name: str = "CloudGuardReadOnly") -> str:
    return f"""resource "aws_iam_role" "cloudguard" {{
  name                 = "{role_name}"
  max_session_duration = 3600
  assume_role_policy = jsonencode({json.dumps(trust_policy(platform_account_id, external_id))})
}}

resource "aws_iam_role_policy_attachment" "cloudguard_security_audit" {{
  role       = aws_iam_role.cloudguard.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}}

resource "aws_iam_role_policy" "cloudguard_cost_and_metrics" {{
  name   = "CloudGuardCostAndMetrics"
  role   = aws_iam_role.cloudguard.id
  policy = jsonencode({json.dumps(inline_policy())})
}}

output "cloudguard_role_arn" {{
  value = aws_iam_role.cloudguard.arn
}}
"""


def onboarding_bundle(platform_account_id: str | None, external_id: str) -> dict:
    pid = platform_account_id or "<CLOUDGUARD_PLATFORM_ACCOUNT_ID>"
    return {
        "external_id": external_id,
        "platform_account_id": platform_account_id,
        "platform_account_configured": bool(platform_account_id),
        "trust_policy": trust_policy(pid, external_id),
        "inline_policy": inline_policy(),
        "managed_policies": ["arn:aws:iam::aws:policy/SecurityAudit"],
        "cloudformation": cloudformation(pid, external_id),
        "terraform": terraform(pid, external_id),
        "collector_command": "cloudguard collect aws --region eu-west-1 --region us-east-1 --account \"<account name>\" --upload",
        "notes": [
            "The role grants read-only metadata access. It cannot read S3 objects, secrets or database contents, and cannot change anything.",
            "The External ID is unique to this account in CloudGuard; keep it in the trust policy exactly as shown.",
            "CloudGuard stores only the role ARN and External ID. Temporary credentials expire after 15 minutes and are never stored.",
            "Alternatively, run the CloudGuard collector in your own environment and upload only the snapshot.",
        ],
    }
