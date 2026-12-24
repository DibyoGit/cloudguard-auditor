"""Cross-account access: the platform assumes the customer's read-only role with an External ID.

No customer credentials are stored. The platform's own AWS identity (instance profile, ECS
task role or environment credentials, resolved by boto3's default chain) only needs
`sts:AssumeRole` on `arn:aws:iam::*:role/CloudGuard*`. Temporary credentials live for
AWS_ASSUME_ROLE_DURATION_SECONDS (default 15 minutes) and only in worker memory.
"""

from __future__ import annotations

import re
import secrets

from app.cloud.common import CloudAccessError
from app.core.config import get_settings

ROLE_ARN_RE = re.compile(r"^arn:aws(-[a-z]+)*:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")
REGION_RE = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")


class AwsAccessError(CloudAccessError):
    """Role could not be assumed (wrong ARN, trust policy, External ID or missing platform credentials)."""


def new_external_id() -> str:
    return "cg-" + secrets.token_hex(16)


def account_id_from_arn(role_arn: str) -> str | None:
    m = ROLE_ARN_RE.match(role_arn or "")
    return m.group(2) if m else None


def assume_role(role_arn: str, external_id: str, session_name: str = "CloudGuardAssessment"):
    """Returns a boto3 Session with temporary credentials for the customer's role."""
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

    if not ROLE_ARN_RE.match(role_arn or ""):
        raise AwsAccessError("InvalidRoleArn", "The role ARN is not valid")
    settings = get_settings()
    try:
        sts = boto3.client("sts", region_name=settings.aws_default_regions[0] if settings.aws_default_regions else "us-east-1")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName=session_name[:64],
            ExternalId=external_id,
            DurationSeconds=settings.aws_assume_role_duration_seconds,
        )["Credentials"]
    except NoCredentialsError:
        raise AwsAccessError("PlatformCredentialsMissing", "The CloudGuard platform has no AWS credentials configured") from None
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        raise AwsAccessError(code, "AWS refused to let CloudGuard assume the role. Check the trust policy and External ID.") from None
    except BotoCoreError as exc:
        raise AwsAccessError(type(exc).__name__, "Could not reach AWS STS") from None
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def verify_role(role_arn: str, external_id: str) -> str:
    """Assumes the role and returns the account id reported by STS."""
    session = assume_role(role_arn, external_id, "CloudGuardVerify")
    return session.client("sts").get_caller_identity()["Account"]
