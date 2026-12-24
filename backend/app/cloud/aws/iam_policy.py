"""Static analysis of IAM policy documents: admin access and privilege-escalation paths.

Evaluates Allow statements only (Deny and permission boundaries / SCPs are not modelled), so
results are "potential" escalation paths for a human to confirm, which is how they are worded.
"""

from __future__ import annotations

from fnmatch import fnmatchcase

from app.cloud.common import as_list

# AWS managed policies we know the meaning of (documents are not collected for AWS managed policies).
AWS_MANAGED = {
    "arn:aws:iam::aws:policy/AdministratorAccess": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    "arn:aws:iam::aws:policy/IAMFullAccess": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
    "arn:aws:iam::aws:policy/PowerUserAccess": [
        {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["iam:CreateServiceLinkedRole", "iam:ListRoles"], "Resource": "*"},
    ],
}

# Each path: all actions in the set must be allowed (on "*" resources) for the escalation to be possible.
ESCALATION_PATHS: list[tuple[str, tuple[str, ...]]] = [
    ("create a new version of a managed policy", ("iam:CreatePolicyVersion",)),
    ("change the default policy version", ("iam:SetDefaultPolicyVersion",)),
    ("attach any managed policy to a user", ("iam:AttachUserPolicy",)),
    ("attach any managed policy to a group", ("iam:AttachGroupPolicy",)),
    ("attach any managed policy to a role", ("iam:AttachRolePolicy",)),
    ("write an inline policy on a user", ("iam:PutUserPolicy",)),
    ("write an inline policy on a group", ("iam:PutGroupPolicy",)),
    ("write an inline policy on a role", ("iam:PutRolePolicy",)),
    ("add a user to any group", ("iam:AddUserToGroup",)),
    ("create access keys for other users", ("iam:CreateAccessKey",)),
    ("set console passwords for other users", ("iam:CreateLoginProfile",)),
    ("reset console passwords for other users", ("iam:UpdateLoginProfile",)),
    ("rewrite role trust policies", ("iam:UpdateAssumeRolePolicy",)),
    ("pass a privileged role to a new EC2 instance", ("iam:PassRole", "ec2:RunInstances")),
    ("pass a privileged role to a new Lambda function", ("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction")),
    ("pass a privileged role to CloudFormation", ("iam:PassRole", "cloudformation:CreateStack")),
    ("pass a privileged role to a Glue dev endpoint", ("iam:PassRole", "glue:CreateDevEndpoint")),
    ("change code of a Lambda function running with another role", ("lambda:UpdateFunctionCode",)),
]


def _statements(doc) -> list[dict]:
    if not isinstance(doc, dict):
        return []
    return [s for s in as_list(doc.get("Statement")) if isinstance(s, dict)]


def statements_for(policy_arns: list[str], inline: list, policies: dict) -> list[dict]:
    out: list[dict] = []
    for arn in policy_arns:
        if arn in AWS_MANAGED:
            out.extend(AWS_MANAGED[arn])
        else:
            out.extend(_statements(policies.get(arn)))
    for doc in inline:
        out.extend(_statements(doc))
    return out


def _matches(patterns, action: str) -> bool:
    return any(isinstance(p, str) and fnmatchcase(action.lower(), p.lower()) for p in as_list(patterns))


def allows(statements: list[dict], action: str) -> bool:
    """True if some unconditional Allow statement on Resource "*" grants the action."""
    for st in statements:
        if st.get("Effect") != "Allow" or st.get("Condition"):
            continue
        if "*" not in as_list(st.get("Resource")) and "NotResource" not in st:
            continue
        if "Action" in st and _matches(st["Action"], action):
            return True
        if "NotAction" in st and not _matches(st["NotAction"], action):
            return True
    return False


def is_admin(statements: list[dict]) -> bool:
    return any(
        st.get("Effect") == "Allow" and "*" in as_list(st.get("Action")) and "*" in as_list(st.get("Resource")) and not st.get("Condition")
        for st in statements
    )


def escalation_paths(statements: list[dict]) -> list[str]:
    if is_admin(statements):
        return []  # already admin; reported separately
    return [desc for desc, actions in ESCALATION_PATHS if all(allows(statements, a) for a in actions)]


def trust_issues(trust_policy, own_account: str | None = None) -> list[tuple[str, str]]:
    """Returns (severity, message) for risky role trust statements."""
    issues = []
    for st in _statements(trust_policy):
        if st.get("Effect") != "Allow":
            continue
        principal = st.get("Principal")
        aws = principal.get("AWS") if isinstance(principal, dict) else principal
        cond = st.get("Condition") or {}
        if aws == "*" or "*" in as_list(aws):
            issues.append(("CRITICAL" if not cond else "MEDIUM", "trusts any AWS principal (\"*\")" + ("" if not cond else " with conditions")))
            continue
        external = [
            p for p in as_list(aws) if isinstance(p, str) and ":root" in p and not (own_account and f"::{own_account}:" in p)
        ]
        has_external_id = any("sts:ExternalId" in (v or {}) for v in cond.values() if isinstance(v, dict))
        if external and not has_external_id and not cond:
            issues.append(("MEDIUM", "can be assumed from another account without an External ID condition"))
    return issues
