"""Read-only AWS inventory collection with boto3.

collect_snapshot() calls only Describe/List/Get APIs and returns a plain JSON snapshot
(schema below). The same snapshot format is produced by the customer-side CLI
(`cloudguard collect aws`) and by the demo fixtures, and is evaluated by the pure rule
functions in cspm_rules.py and finops.py. A service that cannot be read (AccessDenied,
opt-in region, not subscribed) is recorded in `errors` and its checks are reported as
"not assessed" rather than "passed".

Nothing secret is collected: no S3 object data, no Secrets Manager/SSM values, no
user data, and only the last 4 characters of access key ids.

Snapshot (schema_version 1):
{
  provider, schema_version, account_id, collected_at, regions, errors: [{service, region, error}],
  iam: {summary, password_policy, users[], groups[], roles[], policies{arn: document}},
  s3: {account_public_access_block, buckets[]},
  regions_data: {region: {ec2_instances[], security_groups[], volumes[], ebs_default_encryption,
                 addresses[], nat_gateways[], public_snapshots[], rds[], cloudtrail[], config_recorders[],
                 guardduty, securityhub, backup, cloudwatch}},
  costs: {currency, monthly[{period, service, amount}], daily[{period, amount}], forecast_month}
}
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any
from urllib.parse import unquote

from app.core.config import get_settings

log = logging.getLogger("cloudguard.aws")

SCHEMA_VERSION = 1


def _iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    return value if isinstance(value, str) else None


def _doc(value: Any) -> dict | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            return json.loads(unquote(value))
        except ValueError:
            return None
    return None


class _Collector:
    def __init__(self, session, regions: list[str], include_costs: bool, max_items: int):
        self.session = session
        self.regions = regions
        self.include_costs = include_costs
        self.max_items = max_items
        self.errors: list[dict] = []

    def client(self, service: str, region: str | None = None):
        from botocore.config import Config

        cfg = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=10, read_timeout=30)
        return self.session.client(service, region_name=region or self.regions[0], config=cfg)

    def guard(self, service: str, region: str | None, fn: Callable[[], Any], default: Any = None) -> Any:
        from botocore.exceptions import BotoCoreError, ClientError

        try:
            return fn()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "ClientError")
            self.errors.append({"service": service, "region": region or "global", "error": code})
            log.info("aws collection %s/%s skipped: %s", service, region, code)
        except BotoCoreError as exc:
            self.errors.append({"service": service, "region": region or "global", "error": type(exc).__name__})
        return default

    def paginate(self, client, op: str, key: str, **kwargs) -> list:
        out: list = []
        for page in client.get_paginator(op).paginate(**kwargs):
            out.extend(page.get(key, []))
            if len(out) >= self.max_items:
                break
        return out[: self.max_items]

    # --- IAM -------------------------------------------------------------------------
    def iam(self) -> dict:
        from botocore.exceptions import ClientError

        iam = self.client("iam")
        result: dict[str, Any] = {"summary": {}, "password_policy": None, "users": [], "groups": [], "roles": [], "policies": {}}
        result["summary"] = self.guard("iam", None, lambda: iam.get_account_summary()["SummaryMap"], {})

        def _pp():
            try:
                return iam.get_account_password_policy()["PasswordPolicy"]
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                    return None
                raise

        result["password_policy"] = self.guard("iam", None, _pp)

        details = self.guard(
            "iam",
            None,
            lambda: _merge_auth_details(
                iam.get_paginator("get_account_authorization_details").paginate(Filter=["User", "Role", "Group", "LocalManagedPolicy"])
            ),
        )
        if details is None:
            return result

        for p in details["Policies"]:
            default = next((v for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), None)
            if default:
                result["policies"][p["Arn"]] = _doc(default.get("Document"))
        for g in details["GroupDetailList"]:
            result["groups"].append(
                {
                    "name": g["GroupName"],
                    "attached_policies": [a["PolicyArn"] for a in g.get("AttachedManagedPolicies", [])],
                    "inline_policies": [_doc(i.get("PolicyDocument")) for i in g.get("GroupPolicyList", [])],
                }
            )
        for r in details["RoleDetailList"][: self.max_items]:
            result["roles"].append(
                {
                    "name": r["RoleName"],
                    "arn": r["Arn"],
                    "path": r.get("Path", "/"),
                    "trust_policy": _doc(r.get("AssumeRolePolicyDocument")),
                    "attached_policies": [a["PolicyArn"] for a in r.get("AttachedManagedPolicies", [])],
                    "inline_policies": [_doc(i.get("PolicyDocument")) for i in r.get("RolePolicyList", [])],
                    "last_used": _iso((r.get("RoleLastUsed") or {}).get("LastUsedDate")),
                }
            )
        for u in details["UserDetailList"][: self.max_items]:
            name = u["UserName"]
            user = {
                "name": name,
                "arn": u["Arn"],
                "created": _iso(u.get("CreateDate")),
                "groups": list(u.get("GroupList", [])),
                "attached_policies": [a["PolicyArn"] for a in u.get("AttachedManagedPolicies", [])],
                "inline_policies": [_doc(i.get("PolicyDocument")) for i in u.get("UserPolicyList", [])],
                "password_enabled": False,
                "password_last_used": None,
                "mfa_active": False,
                "access_keys": [],
            }

            def _login(name=name):
                try:
                    iam.get_login_profile(UserName=name)
                    return True
                except ClientError as exc:
                    if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                        return False
                    raise

            user["password_enabled"] = bool(self.guard("iam", None, _login, False))
            user["mfa_active"] = bool(self.guard("iam", None, lambda name=name: iam.list_mfa_devices(UserName=name)["MFADevices"], []))
            got = self.guard("iam", None, lambda name=name: iam.get_user(UserName=name)["User"], {}) or {}
            user["password_last_used"] = _iso(got.get("PasswordLastUsed"))
            for k in self.guard("iam", None, lambda name=name: iam.list_access_keys(UserName=name)["AccessKeyMetadata"], []) or []:
                last = self.guard(
                    "iam", None, lambda k=k: iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"])["AccessKeyLastUsed"], {}
                ) or {}
                user["access_keys"].append(
                    {
                        "id_suffix": k["AccessKeyId"][-4:],
                        "status": k.get("Status"),
                        "created": _iso(k.get("CreateDate")),
                        "last_used": _iso(last.get("LastUsedDate")),
                    }
                )
            result["users"].append(user)
        return result

    # --- S3 ----------------------------------------------------------------------------
    def s3(self, account_id: str | None) -> dict:
        from botocore.exceptions import ClientError

        s3 = self.client("s3")
        out: dict[str, Any] = {"account_public_access_block": None, "buckets": []}
        if account_id:

            def _account_pab():
                try:
                    return self.client("s3control").get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
                except ClientError as exc:
                    if exc.response.get("Error", {}).get("Code") in ("NoSuchPublicAccessBlockConfiguration",):
                        return None
                    raise

            out["account_public_access_block"] = self.guard("s3", None, _account_pab)

        buckets = self.guard("s3", None, lambda: s3.list_buckets().get("Buckets", []), []) or []
        missing = {
            "NoSuchPublicAccessBlockConfiguration",
            "ServerSideEncryptionConfigurationNotFoundError",
            "NoSuchBucketPolicy",
        }

        def _opt(fn):
            try:
                return fn()
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") in missing:
                    return None
                raise

        for b in buckets[: self.max_items]:
            name = b["Name"]
            region = self.guard("s3", None, lambda name=name: s3.get_bucket_location(Bucket=name).get("LocationConstraint"), None)
            pab = self.guard("s3", None, lambda name=name: _opt(lambda: s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]))
            policy_raw = self.guard("s3", None, lambda name=name: _opt(lambda: s3.get_bucket_policy(Bucket=name)["Policy"]))
            acl = self.guard("s3", None, lambda name=name: s3.get_bucket_acl(Bucket=name).get("Grants", []), []) or []
            enc = self.guard(
                "s3",
                None,
                lambda name=name: _opt(
                    lambda: s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"][0][
                        "ApplyServerSideEncryptionByDefault"
                    ]["SSEAlgorithm"]
                ),
            )
            versioning = self.guard("s3", None, lambda name=name: s3.get_bucket_versioning(Bucket=name).get("Status"), None)
            logging_on = self.guard("s3", None, lambda name=name: "LoggingEnabled" in s3.get_bucket_logging(Bucket=name), None)
            out["buckets"].append(
                {
                    "name": name,
                    "region": region or "us-east-1",
                    "created": _iso(b.get("CreationDate")),
                    "public_access_block": pab,
                    "policy_public": _policy_is_public(_doc(policy_raw)) if policy_raw else False,
                    "acl_public": any(
                        (g.get("Grantee") or {}).get("URI", "").endswith(("/global/AllUsers", "/global/AuthenticatedUsers")) for g in acl
                    ),
                    "encryption": enc,
                    "versioning": versioning or "Disabled",
                    "logging": logging_on,
                }
            )
        return out

    # --- per region ------------------------------------------------------------------------
    def region(self, region: str) -> dict:
        from botocore.exceptions import ClientError

        ec2 = self.client("ec2", region)
        cw = self.client("cloudwatch", region)
        data: dict[str, Any] = {}

        reservations = self.guard("ec2", region, lambda: self.paginate(ec2, "describe_instances", "Reservations"), None)
        instances = []
        for res in reservations or []:
            for i in res.get("Instances", []):
                instances.append(
                    {
                        "id": i["InstanceId"],
                        "state": (i.get("State") or {}).get("Name"),
                        "type": i.get("InstanceType"),
                        "public_ip": i.get("PublicIpAddress"),
                        "imds_v2": (i.get("MetadataOptions") or {}).get("HttpTokens", "optional"),
                        "launch_time": _iso(i.get("LaunchTime")),
                        "tags": {t["Key"]: t.get("Value", "") for t in i.get("Tags", [])},
                        "security_groups": [g["GroupId"] for g in i.get("SecurityGroups", [])],
                        "iam_profile": (i.get("IamInstanceProfile") or {}).get("Arn"),
                        "platform": i.get("PlatformDetails"),
                    }
                )
        data["ec2_instances"] = instances if reservations is not None else None

        sgs = self.guard("ec2", region, lambda: self.paginate(ec2, "describe_security_groups", "SecurityGroups"), None)
        enis = self.guard("ec2", region, lambda: self.paginate(ec2, "describe_network_interfaces", "NetworkInterfaces"), []) or []
        in_use: dict[str, int] = {}
        for eni in enis:
            for g in eni.get("Groups", []):
                in_use[g["GroupId"]] = in_use.get(g["GroupId"], 0) + 1
        data["security_groups"] = (
            [
                {
                    "id": g["GroupId"],
                    "name": g.get("GroupName"),
                    "vpc_id": g.get("VpcId"),
                    "attached": in_use.get(g["GroupId"], 0),
                    "ingress": [
                        {
                            "protocol": p.get("IpProtocol"),
                            "from_port": p.get("FromPort"),
                            "to_port": p.get("ToPort"),
                            "cidrs": [r["CidrIp"] for r in p.get("IpRanges", [])],
                            "ipv6_cidrs": [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])],
                        }
                        for p in g.get("IpPermissions", [])
                    ],
                }
                for g in sgs
            ]
            if sgs is not None
            else None
        )

        vols = self.guard("ec2", region, lambda: self.paginate(ec2, "describe_volumes", "Volumes"), None)
        data["volumes"] = (
            [
                {
                    "id": v["VolumeId"],
                    "state": v.get("State"),
                    "encrypted": bool(v.get("Encrypted")),
                    "size_gb": v.get("Size"),
                    "type": v.get("VolumeType"),
                    "attached_to": [a.get("InstanceId") for a in v.get("Attachments", [])],
                    "created": _iso(v.get("CreateTime")),
                }
                for v in vols
            ]
            if vols is not None
            else None
        )
        data["ebs_default_encryption"] = self.guard(
            "ec2", region, lambda: ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault"), None
        )
        addrs = self.guard("ec2", region, lambda: ec2.describe_addresses().get("Addresses", []), None)
        data["addresses"] = (
            [
                {
                    "allocation_id": a.get("AllocationId"),
                    "public_ip": a.get("PublicIp"),
                    "associated": bool(a.get("AssociationId") or a.get("InstanceId") or a.get("NetworkInterfaceId")),
                }
                for a in addrs
            ]
            if addrs is not None
            else None
        )
        nats = self.guard("ec2", region, lambda: self.paginate(ec2, "describe_nat_gateways", "NatGateways"), None)
        data["nat_gateways"] = (
            [{"id": n["NatGatewayId"], "state": n.get("State"), "vpc_id": n.get("VpcId")} for n in nats if n.get("State") != "deleted"]
            if nats is not None
            else None
        )
        public_snaps = self.guard(
            "ec2", region, lambda: ec2.describe_snapshots(OwnerIds=["self"], RestorableByUserIds=["all"]).get("Snapshots", []), None
        )
        data["public_snapshots"] = [s["SnapshotId"] for s in public_snaps] if public_snaps is not None else None

        rds = self.client("rds", region)
        dbs = self.guard("rds", region, lambda: self.paginate(rds, "describe_db_instances", "DBInstances"), None)
        data["rds"] = (
            [
                {
                    "id": d["DBInstanceIdentifier"],
                    "arn": d.get("DBInstanceArn"),
                    "engine": d.get("Engine"),
                    "class": d.get("DBInstanceClass"),
                    "public": bool(d.get("PubliclyAccessible")),
                    "encrypted": bool(d.get("StorageEncrypted")),
                    "multi_az": bool(d.get("MultiAZ")),
                    "backup_retention": d.get("BackupRetentionPeriod", 0),
                    "deletion_protection": bool(d.get("DeletionProtection")),
                    "storage_gb": d.get("AllocatedStorage"),
                    "status": d.get("DBInstanceStatus"),
                    "tags": {t["Key"]: t.get("Value", "") for t in d.get("TagList", [])},
                }
                for d in dbs
            ]
            if dbs is not None
            else None
        )

        ct = self.client("cloudtrail", region)
        trails = self.guard("cloudtrail", region, lambda: ct.describe_trails(includeShadowTrails=False).get("trailList", []), None)
        if trails is not None:
            data["cloudtrail"] = []
            for t in trails:
                status = self.guard("cloudtrail", region, lambda t=t: ct.get_trail_status(Name=t["TrailARN"]), {}) or {}
                data["cloudtrail"].append(
                    {
                        "name": t.get("Name"),
                        "arn": t.get("TrailARN"),
                        "multi_region": bool(t.get("IsMultiRegionTrail")),
                        "logging": bool(status.get("IsLogging")),
                        "log_validation": bool(t.get("LogFileValidationEnabled")),
                        "kms": bool(t.get("KmsKeyId")),
                        "home_region": t.get("HomeRegion"),
                    }
                )
        else:
            data["cloudtrail"] = None

        cfg = self.client("config", region)
        recorders = self.guard("config", region, lambda: cfg.describe_configuration_recorders().get("ConfigurationRecorders", []), None)
        statuses = self.guard(
            "config", region, lambda: cfg.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", []), []
        ) or []
        recording = {s["name"]: bool(s.get("recording")) for s in statuses}
        data["config_recorders"] = (
            [
                {
                    "name": r["name"],
                    "recording": recording.get(r["name"], False),
                    "all_supported": bool((r.get("recordingGroup") or {}).get("allSupported")),
                }
                for r in recorders
            ]
            if recorders is not None
            else None
        )

        gd = self.client("guardduty", region)

        def _gd():
            ids = gd.list_detectors().get("DetectorIds", [])
            return {"enabled": any(gd.get_detector(DetectorId=d).get("Status") == "ENABLED" for d in ids)}

        data["guardduty"] = self.guard("guardduty", region, _gd)

        sh = self.client("securityhub", region)

        def _sh():
            try:
                sh.describe_hub()
                return {"enabled": True}
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") in ("InvalidAccessException", "ResourceNotFoundException"):
                    return {"enabled": False}
                raise

        data["securityhub"] = self.guard("securityhub", region, _sh)

        bk = self.client("backup", region)
        data["backup"] = self.guard(
            "backup",
            region,
            lambda: {
                "plans": len(bk.list_backup_plans().get("BackupPlansList", [])),
                "protected_resources": len(bk.list_protected_resources().get("Results", [])),
            },
        )

        alarms = self.guard("cloudwatch", region, lambda: self.paginate(cw, "describe_alarms", "MetricAlarms"), None)
        data["cloudwatch"] = (
            {"alarms": len(alarms), "alarm_namespaces": sorted({a.get("Namespace") or "" for a in alarms})} if alarms is not None else None
        )

        # 14-day CPU utilisation for FinOps idle/rightsizing checks (running instances and databases only).
        end = datetime.now(UTC)
        start = end - timedelta(days=14)

        def _cpu(namespace: str, dim: str, value: str) -> tuple[float | None, float | None]:
            pts = cw.get_metric_statistics(
                Namespace=namespace,
                MetricName="CPUUtilization",
                Dimensions=[{"Name": dim, "Value": value}],
                StartTime=start,
                EndTime=end,
                Period=86400,
                Statistics=["Average", "Maximum"],
            ).get("Datapoints", [])
            if not pts:
                return None, None
            return (
                round(sum(p["Average"] for p in pts) / len(pts), 2),
                round(max(p["Maximum"] for p in pts), 2),
            )

        for inst in (data["ec2_instances"] or [])[:200]:
            if inst["state"] == "running":
                avg, mx = self.guard("cloudwatch", region, lambda inst=inst: _cpu("AWS/EC2", "InstanceId", inst["id"]), (None, None))
                inst["cpu_avg_14d"], inst["cpu_max_14d"] = avg, mx
        for db in (data["rds"] or [])[:100]:
            avg, mx = self.guard("cloudwatch", region, lambda db=db: _cpu("AWS/RDS", "DBInstanceIdentifier", db["id"]), (None, None))
            db["cpu_avg_14d"], db["cpu_max_14d"] = avg, mx
        return data

    # --- Cost Explorer ---------------------------------------------------------------------
    def costs(self) -> dict | None:
        ce = self.client("ce", "us-east-1")
        today = datetime.now(UTC).date()
        first = today.replace(day=1)
        start = (first - timedelta(days=170)).replace(day=1)

        def _monthly():
            out = []
            token = None
            while True:
                kwargs = {
                    "TimePeriod": {"Start": start.isoformat(), "End": (today + timedelta(days=1)).isoformat()},
                    "Granularity": "MONTHLY",
                    "Metrics": ["UnblendedCost"],
                    "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}],
                }
                if token:
                    kwargs["NextPageToken"] = token
                resp = ce.get_cost_and_usage(**kwargs)
                for period in resp.get("ResultsByTime", []):
                    for g in period.get("Groups", []):
                        amount = float(g["Metrics"]["UnblendedCost"]["Amount"])
                        if abs(amount) >= 0.005:
                            out.append({"period": period["TimePeriod"]["Start"], "service": g["Keys"][0], "amount": round(amount, 4)})
                token = resp.get("NextPageToken")
                if not token:
                    return out

        def _daily():
            resp = ce.get_cost_and_usage(
                TimePeriod={"Start": (today - timedelta(days=45)).isoformat(), "End": today.isoformat()},
                Granularity="DAILY",
                Metrics=["UnblendedCost"],
            )
            return [
                {"period": p["TimePeriod"]["Start"], "amount": round(float(p["Total"]["UnblendedCost"]["Amount"]), 4)}
                for p in resp.get("ResultsByTime", [])
            ]

        def _forecast():
            next_month = (first + timedelta(days=32)).replace(day=1)
            if today + timedelta(days=1) >= next_month:
                return None
            resp = ce.get_cost_forecast(
                TimePeriod={"Start": (today + timedelta(days=1)).isoformat(), "End": next_month.isoformat()},
                Metric="UNBLENDED_COST",
                Granularity="MONTHLY",
            )
            return round(float(resp["Total"]["Amount"]), 2)

        monthly = self.guard("ce", "us-east-1", _monthly)
        if monthly is None:
            return None
        return {
            "currency": "USD",
            "monthly": monthly,
            "daily": self.guard("ce", "us-east-1", _daily, []) or [],
            "forecast_remaining": self.guard("ce", "us-east-1", _forecast),
        }


def _merge_auth_details(pages) -> dict:
    merged = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    for page in pages:
        for key in merged:
            merged[key].extend(page.get(key, []))
    return merged


def _policy_is_public(doc: dict | None) -> bool:
    """A bucket policy statement that allows Principal "*" without any Condition."""
    if not doc:
        return False
    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if st.get("Effect") != "Allow" or st.get("Condition"):
            continue
        principal = st.get("Principal")
        if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"])):
            return True
    return False


def collect_snapshot(session, regions: list[str] | None = None, include_costs: bool = True) -> dict:
    settings = get_settings()
    regions = [r for r in (regions or settings.aws_default_regions)][:20]
    c = _Collector(session, regions, include_costs, settings.aws_collector_max_items)
    account_id = c.guard("sts", None, lambda: c.client("sts").get_caller_identity()["Account"])
    snapshot = {
        "provider": "AWS",
        "schema_version": SCHEMA_VERSION,
        "account_id": account_id,
        "collected_at": datetime.now(UTC).isoformat(),
        "regions": regions,
        "iam": c.iam(),
        "s3": c.s3(account_id),
        "regions_data": {r: c.region(r) for r in regions},
        "costs": c.costs() if include_costs else None,
    }
    snapshot["errors"] = c.errors
    return snapshot
