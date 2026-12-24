"""CSPM rules for AWS. Pure functions over a collector snapshot (see collector.py).

Rule ids are stable (they key compliance mappings, remediation history and triage).
Mappings reference CIS AWS Foundations Benchmark v3.0 where one exists.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from app.cloud.aws import iam_policy
from app.cloud.common import CloudFinding, Evaluation, Resource, age_days, as_list
from app.models.enums import Severity

SCANNER = "cloudguard-aws"
ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM"}
DATA_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB", 6379: "Redis",
              9200: "Elasticsearch", 5601: "Kibana", 11211: "Memcached", 9042: "Cassandra"}
INTERNET = {"0.0.0.0/0", "::/0"}


def _f(rule_id, severity, title, category, *, resource=None, resource_type=None, region=None, description=None,
       remediation=None, evidence=None, compliance=None, is_public=False, reference_url=None) -> CloudFinding:
    return CloudFinding(
        rule_id=rule_id, scanner=SCANNER, severity=Severity(severity), title=title, category=category, description=description,
        resource=resource, remediation=remediation, evidence=evidence, compliance=compliance or [], resource_type=resource_type,
        region=region, is_public=is_public, reference_url=reference_url,
    )


def config_hash(attributes: dict) -> str:
    return hashlib.sha256(json.dumps(attributes, sort_keys=True, default=str).encode()).hexdigest()


class _Ctx:
    def __init__(self, snapshot: dict):
        self.s = snapshot
        self.account = str(snapshot.get("account_id") or "unknown")
        self.ev = Evaluation()
        self.errors = {(e.get("service"), e.get("region")) for e in as_list(snapshot.get("errors")) if isinstance(e, dict)}
        self.now = datetime.now(UTC)

    def add(self, finding: CloudFinding) -> None:
        self.ev.findings.append(finding)

    def res(self, r: Resource) -> None:
        self.ev.resources.append(r)

    def covered(self, service: str, value: Any) -> bool:
        self.ev.coverage.setdefault(service, "assessed")
        if value is None:
            self.ev.coverage[service] = "not_assessed"
            return False
        return True


# --- IAM ---------------------------------------------------------------------------------
def _iam(c: _Ctx) -> None:
    iam = c.s.get("iam") or {}
    if not c.covered("iam", iam.get("users") if iam else None):
        return
    summary = iam.get("summary") or {}
    root = f"arn:aws:iam::{c.account}:root"
    if summary:
        if not summary.get("AccountMFAEnabled"):
            c.add(_f("CG-AWS-IAM-001", "CRITICAL", "Root account does not have MFA enabled", "AWS_IAM", resource=root,
                     resource_type="AWS::IAM::Root",
                     description="The root user has unrestricted access to the account and billing. Without MFA, a leaked or phished password gives full control.",
                     remediation="Sign in as root, open Security credentials and assign a hardware or virtual MFA device. Store recovery details offline.",
                     compliance=["CIS AWS 1.5", "SOC 2 CC6.1"]))
        if summary.get("AccountAccessKeysPresent"):
            c.add(_f("CG-AWS-IAM-002", "CRITICAL", "Root account has access keys", "AWS_IAM", resource=root, resource_type="AWS::IAM::Root",
                     description="Programmatic root credentials cannot be scoped and are a common cause of full account compromise.",
                     remediation="Delete the root access keys (Security credentials > Access keys). Use IAM roles for automation.",
                     compliance=["CIS AWS 1.4", "SOC 2 CC6.1"]))
    pp = iam.get("password_policy")
    if pp is None or (pp.get("MinimumPasswordLength", 0) < 14) or not pp.get("PasswordReusePrevention"):
        c.add(_f("CG-AWS-IAM-006", "MEDIUM", "IAM password policy is missing or weak", "AWS_IAM", resource=f"arn:aws:iam::{c.account}:account-password-policy",
                 resource_type="AWS::IAM::PasswordPolicy",
                 description="Console users can set short or reused passwords.",
                 evidence="No password policy" if pp is None else f"MinimumPasswordLength={pp.get('MinimumPasswordLength')}, PasswordReusePrevention={pp.get('PasswordReusePrevention')}",
                 remediation="Set a minimum length of 14 and prevent reuse of the last 24 passwords (IAM > Account settings).",
                 compliance=["CIS AWS 1.8", "CIS AWS 1.9", "SOC 2 CC6.1"]))

    policies = iam.get("policies") or {}
    groups = {g.get("name"): g for g in as_list(iam.get("groups")) if isinstance(g, dict)}
    for u in as_list(iam.get("users")):
        if not isinstance(u, dict):
            continue
        name, arn = u.get("name", "?"), u.get("arn") or f"arn:aws:iam::{c.account}:user/{u.get('name')}"
        attached = list(as_list(u.get("attached_policies")))
        inline = list(as_list(u.get("inline_policies")))
        for g in as_list(u.get("groups")):
            grp = groups.get(g) or {}
            attached += as_list(grp.get("attached_policies"))
            inline += as_list(grp.get("inline_policies"))
        statements = iam_policy.statements_for(attached, inline, policies)
        keys = [k for k in as_list(u.get("access_keys")) if isinstance(k, dict)]
        c.res(Resource("AWS::IAM::User", arn, name, None, False, {
            "password_enabled": bool(u.get("password_enabled")), "mfa_active": bool(u.get("mfa_active")),
            "access_keys": len([k for k in keys if k.get("status") == "Active"]), "admin": iam_policy.is_admin(statements),
            "groups": sorted(as_list(u.get("groups"))), "attached_policies": sorted(as_list(u.get("attached_policies"))),
        }))
        if u.get("password_enabled") and not u.get("mfa_active"):
            c.add(_f("CG-AWS-IAM-003", "HIGH", f"Console user '{name}' has no MFA", "AWS_IAM", resource=arn, resource_type="AWS::IAM::User",
                     description="A password alone protects this user's console access.",
                     remediation="Require the user to register an MFA device, and add an IAM policy that denies actions when aws:MultiFactorAuthPresent is false.",
                     compliance=["CIS AWS 1.10", "SOC 2 CC6.1"]))
        for k in keys:
            if k.get("status") != "Active":
                continue
            age = age_days(k.get("created"), c.now)
            if age is not None and age > 90:
                c.add(_f("CG-AWS-IAM-004", "HIGH" if age > 365 else "MEDIUM", f"Access key ...{k.get('id_suffix')} of '{name}' is {age} days old",
                         "AWS_IAM", resource=f"{arn}/key/{k.get('id_suffix')}", resource_type="AWS::IAM::AccessKey",
                         description="Long-lived access keys are frequently leaked through code, CI logs and laptops.",
                         remediation="Rotate the key (create a new one, deploy it, deactivate and delete the old one). Prefer IAM roles or OIDC federation.",
                         compliance=["CIS AWS 1.14", "SOC 2 CC6.1"]))
            unused = age_days(k.get("last_used"), c.now)
            if (unused is None and age is not None and age > 90) or (unused is not None and unused > 90):
                c.add(_f("CG-AWS-IAM-005", "MEDIUM", f"Access key ...{k.get('id_suffix')} of '{name}' unused for over 90 days", "AWS_IAM",
                         resource=f"{arn}/key/{k.get('id_suffix')}/unused", resource_type="AWS::IAM::AccessKey",
                         remediation="Deactivate, then delete unused access keys.", compliance=["CIS AWS 1.12", "SOC 2 CC6.2"]))
        if u.get("password_enabled"):
            unused = age_days(u.get("password_last_used"), c.now)
            if unused is not None and unused > 90:
                c.add(_f("CG-AWS-IAM-005", "MEDIUM", f"Console password of '{name}' unused for {unused} days", "AWS_IAM",
                         resource=f"{arn}/password", resource_type="AWS::IAM::User",
                         remediation="Remove console access for users who no longer need it (access review).", compliance=["CIS AWS 1.12", "SOC 2 CC6.2"]))
        if iam_policy.is_admin(statements):
            c.add(_f("CG-AWS-IAM-007", "HIGH", f"IAM user '{name}' has full administrator access", "AWS_IAM", resource=arn,
                     resource_type="AWS::IAM::User",
                     description="Users with *:* can change any resource, read any data and disable logging. Long-lived user credentials make this worse.",
                     remediation="Use SSO / IAM Identity Center with an administrator permission set and MFA instead of IAM users. Limit standing admin access to break-glass accounts.",
                     compliance=["CIS AWS 1.16", "SOC 2 CC6.3"]))
        paths = iam_policy.escalation_paths(statements)
        if paths:
            c.add(_f("CG-AWS-IAM-008", "HIGH", f"IAM user '{name}' can potentially escalate to administrator", "AWS_IAM", resource=arn,
                     resource_type="AWS::IAM::User", evidence="Allowed: " + "; ".join(paths[:5]),
                     description="These permissions, granted on all resources, allow a user to give themselves more privileges.",
                     remediation="Restrict the listed IAM actions to specific resources, or move them behind a permission boundary.",
                     compliance=["SOC 2 CC6.3"]))
        if u.get("attached_policies") or u.get("inline_policies"):
            c.add(_f("CG-AWS-IAM-010", "LOW", f"IAM user '{name}' has policies attached directly", "AWS_IAM", resource=f"{arn}/direct-policies",
                     resource_type="AWS::IAM::User", remediation="Grant permissions through groups or roles so access reviews stay manageable.",
                     compliance=["CIS AWS 1.15", "SOC 2 CC6.3"]))

    for r in as_list(iam.get("roles")):
        if not isinstance(r, dict) or str(r.get("path", "/")).startswith(("/aws-service-role/", "/service-role/aws")):
            continue
        name, arn = r.get("name", "?"), r.get("arn") or "?"
        statements = iam_policy.statements_for(as_list(r.get("attached_policies")), as_list(r.get("inline_policies")), policies)
        admin = iam_policy.is_admin(statements)
        c.res(Resource("AWS::IAM::Role", arn, name, None, False, {"admin": admin, "attached_policies": sorted(as_list(r.get("attached_policies"))),
                                                                     "trust_policy": r.get("trust_policy")}))
        for severity, message in iam_policy.trust_issues(r.get("trust_policy"), c.account):
            c.add(_f("CG-AWS-IAM-009", severity, f"Role '{name}' {message}", "AWS_IAM", resource=arn, resource_type="AWS::IAM::Role",
                     is_public=severity == "CRITICAL",
                     remediation="Restrict the trust policy Principal to specific accounts or roles and require sts:ExternalId for third parties.",
                     compliance=["SOC 2 CC6.1", "SOC 2 CC6.3"]))
        paths = iam_policy.escalation_paths(statements)
        if paths:
            c.add(_f("CG-AWS-IAM-008", "MEDIUM", f"Role '{name}' can potentially escalate to administrator", "AWS_IAM", resource=arn,
                     resource_type="AWS::IAM::Role", evidence="Allowed: " + "; ".join(paths[:5]),
                     remediation="Scope the listed IAM actions to specific resources.", compliance=["SOC 2 CC6.3"]))

    users = [u for u in as_list(iam.get("users")) if isinstance(u, dict)]
    c.ev.evidence.append({"key": "aws.iam_inventory", "title": "IAM access inventory", "content": {
        "account_id": c.account, "users": len(users), "roles": len(as_list(iam.get("roles"))),
        "console_users": sum(1 for u in users if u.get("password_enabled")),
        "users_with_access_keys": sum(1 for u in users if any(k.get("status") == "Active" for k in as_list(u.get("access_keys")))),
        "user_list": [{"name": u.get("name"), "console": bool(u.get("password_enabled")), "mfa": bool(u.get("mfa_active")),
                       "groups": as_list(u.get("groups")), "active_keys": sum(1 for k in as_list(u.get("access_keys")) if k.get("status") == "Active")}
                      for u in users[:500]],
    }})
    c.ev.evidence.append({"key": "aws.mfa_configuration", "title": "MFA configuration", "content": {
        "root_mfa_enabled": bool(summary.get("AccountMFAEnabled")) if summary else None,
        "root_access_keys_present": bool(summary.get("AccountAccessKeysPresent")) if summary else None,
        "console_users": sum(1 for u in users if u.get("password_enabled")),
        "console_users_with_mfa": sum(1 for u in users if u.get("password_enabled") and u.get("mfa_active")),
        "console_users_without_mfa": [u.get("name") for u in users if u.get("password_enabled") and not u.get("mfa_active")],
        "password_policy": pp,
    }})


# --- S3 ------------------------------------------------------------------------------------
def _pab_complete(pab: dict | None) -> bool:
    return bool(pab) and all(pab.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))


def _s3(c: _Ctx) -> list[dict]:
    s3 = c.s.get("s3") or {}
    buckets = s3.get("buckets") if s3 else None
    if not c.covered("s3", buckets):
        return []
    account_pab = _pab_complete(s3.get("account_public_access_block"))
    rows = []
    for b in as_list(buckets):
        if not isinstance(b, dict):
            continue
        name = b.get("name", "?")
        arn = f"arn:aws:s3:::{name}"
        region = b.get("region")
        blocked = account_pab or _pab_complete(b.get("public_access_block"))
        public = (bool(b.get("policy_public")) or bool(b.get("acl_public"))) and not blocked
        attrs = {"encryption": b.get("encryption"), "versioning": b.get("versioning"), "logging": b.get("logging"),
                 "public_access_blocked": blocked, "policy_public": bool(b.get("policy_public")), "acl_public": bool(b.get("acl_public"))}
        c.res(Resource("AWS::S3::Bucket", arn, name, region, public, attrs))
        rows.append({"name": name, **attrs})
        if public:
            c.add(_f("CG-AWS-S3-001", "CRITICAL", f"S3 bucket '{name}' is publicly accessible", "AWS_S3", resource=arn,
                     resource_type="AWS::S3::Bucket", region=region, is_public=True,
                     evidence="public via " + " and ".join(x for x, on in (("bucket policy", b.get("policy_public")), ("ACL", b.get("acl_public"))) if on),
                     description="Anyone on the internet can read (and possibly list or write) objects in this bucket.",
                     remediation="Enable S3 Block Public Access on the bucket and account. Serve public content through CloudFront with Origin Access Control instead.",
                     compliance=["CIS AWS 2.1.4", "SOC 2 CC6.6", "SOC 2 C1.1"]))
        elif not blocked:
            c.add(_f("CG-AWS-S3-002", "MEDIUM", f"S3 Block Public Access is not fully enabled for '{name}'", "AWS_S3", resource=arn,
                     resource_type="AWS::S3::Bucket", region=region,
                     remediation="Turn on all four Block Public Access settings at the account level (S3 > Block Public Access settings for this account).",
                     compliance=["CIS AWS 2.1.4", "SOC 2 CC6.6"]))
        if not b.get("encryption"):
            c.add(_f("CG-AWS-S3-003", "MEDIUM", f"S3 bucket '{name}' has no default encryption", "AWS_S3", resource=arn,
                     resource_type="AWS::S3::Bucket", region=region,
                     remediation="Set default encryption to SSE-S3 or SSE-KMS.", compliance=["SOC 2 CC6.7", "SOC 2 C1.1"]))
        if b.get("versioning") != "Enabled":
            c.add(_f("CG-AWS-S3-004", "LOW", f"S3 bucket '{name}' does not have versioning", "AWS_S3", resource=arn, resource_type="AWS::S3::Bucket",
                     region=region, remediation="Enable versioning (and a lifecycle rule for old versions) to recover from deletion or ransomware.",
                     compliance=["SOC 2 A1.2"]))
        if b.get("logging") is False:
            c.add(_f("CG-AWS-S3-005", "LOW", f"S3 bucket '{name}' has no server access logging", "AWS_S3", resource=arn, resource_type="AWS::S3::Bucket",
                     region=region, remediation="Enable server access logging or CloudTrail data events for sensitive buckets.",
                     compliance=["SOC 2 CC7.2"]))
    return rows


# --- per region -----------------------------------------------------------------------------
def _internet(rule: dict) -> bool:
    return bool(INTERNET & (set(as_list(rule.get("cidrs"))) | set(as_list(rule.get("ipv6_cidrs")))))


def _ports(rule: dict) -> tuple[int, int] | None:
    if rule.get("protocol") in ("-1", -1, "all"):
        return (0, 65535)
    lo, hi = rule.get("from_port"), rule.get("to_port")
    if lo is None or hi is None:
        return None
    return (int(lo), int(hi))


def _region(c: _Ctx, region: str, d: dict, enc_rows: list, sg_rows: list, backup_rows: list, monitor_rows: list) -> None:
    instances = d.get("ec2_instances")
    if c.covered("ec2", instances):
        for i in as_list(instances):
            if not isinstance(i, dict) or i.get("state") == "terminated":
                continue
            iid = i.get("id", "?")
            arn = f"arn:aws:ec2:{region}:{c.account}:instance/{iid}"
            name = (i.get("tags") or {}).get("Name") or iid
            c.res(Resource("AWS::EC2::Instance", arn, name, region, bool(i.get("public_ip")), {
                "type": i.get("type"), "state": i.get("state"), "imds_v2": i.get("imds_v2"), "public_ip": bool(i.get("public_ip")),
                "security_groups": sorted(as_list(i.get("security_groups"))), "iam_profile": i.get("iam_profile"), "tags": i.get("tags") or {},
            }))
            if i.get("state") == "running" and i.get("imds_v2") != "required":
                c.add(_f("CG-AWS-EC2-004", "MEDIUM", f"Instance '{name}' allows IMDSv1", "AWS_EC2", resource=arn, resource_type="AWS::EC2::Instance",
                         region=region, description="IMDSv1 lets SSRF bugs in applications steal the instance role credentials.",
                         remediation="aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required --http-endpoint enabled",
                         compliance=["CIS AWS 5.6", "SOC 2 CC6.6"]))
            if i.get("state") == "running" and i.get("public_ip"):
                c.add(_f("CG-AWS-EC2-005", "LOW", f"Instance '{name}' has a public IP address", "AWS_EC2", resource=f"{arn}/public-ip",
                         resource_type="AWS::EC2::Instance", region=region, is_public=True,
                         remediation="Place instances in private subnets behind a load balancer; use SSM Session Manager instead of public SSH.",
                         compliance=["SOC 2 CC6.6"]))

    sgs = d.get("security_groups")
    if c.covered("ec2", sgs):
        for g in as_list(sgs):
            if not isinstance(g, dict):
                continue
            gid = g.get("id", "?")
            arn = f"arn:aws:ec2:{region}:{c.account}:security-group/{gid}"
            open_rules = [r for r in as_list(g.get("ingress")) if isinstance(r, dict) and _internet(r)]
            attached = int(g.get("attached") or 0) > 0
            c.res(Resource("AWS::EC2::SecurityGroup", arn, g.get("name"), region, bool(open_rules), {
                "vpc_id": g.get("vpc_id"), "attached": attached,
                "ingress": sorted(json.dumps(r, sort_keys=True) for r in as_list(g.get("ingress")) if isinstance(r, dict)),
            }))
            exposed = []
            for r in open_rules:
                ports = _ports(r)
                if ports is None:
                    continue
                lo, hi = ports
                label = "all ports" if (lo, hi) == (0, 65535) else (f"port {lo}" if lo == hi else f"ports {lo}-{hi}")
                exposed.append(label)
                bump = attached
                if (lo, hi) == (0, 65535) or r.get("protocol") in ("-1", -1):
                    c.add(_f("CG-AWS-EC2-003", "CRITICAL" if bump else "HIGH", f"Security group '{g.get('name')}' allows all traffic from the internet",
                             "AWS_EC2", resource=arn, resource_type="AWS::EC2::SecurityGroup", region=region, is_public=True,
                             evidence=f"ingress {label} from {', '.join(as_list(r.get('cidrs')) + as_list(r.get('ipv6_cidrs')))}",
                             remediation="Remove the 0.0.0.0/0 rule and allow only the ports and sources the workload needs.",
                             compliance=["CIS AWS 5.2", "SOC 2 CC6.6"]))
                    continue
                for port, svc in ADMIN_PORTS.items():
                    if lo <= port <= hi:
                        c.add(_f("CG-AWS-EC2-001", "HIGH" if bump else "MEDIUM", f"Security group '{g.get('name')}' exposes {svc} ({port}) to the internet",
                                 "AWS_EC2", resource=f"{arn}/{port}", resource_type="AWS::EC2::SecurityGroup", region=region, is_public=True,
                                 remediation="Remove the rule. Use SSM Session Manager or a VPN / bastion with an allow-listed source range.",
                                 compliance=["CIS AWS 5.2", "CIS AWS 5.3", "SOC 2 CC6.6"]))
                for port, svc in DATA_PORTS.items():
                    if lo <= port <= hi:
                        c.add(_f("CG-AWS-EC2-002", "CRITICAL" if bump else "HIGH", f"Security group '{g.get('name')}' exposes {svc} ({port}) to the internet",
                                 "AWS_EC2", resource=f"{arn}/{port}", resource_type="AWS::EC2::SecurityGroup", region=region, is_public=True,
                                 description="Databases and caches reachable from the internet are routinely brute-forced and exploited.",
                                 remediation="Allow the port only from application security groups inside the VPC.",
                                 compliance=["SOC 2 CC6.6", "SOC 2 C1.1"]))
            if exposed:
                sg_rows.append({"region": region, "id": gid, "name": g.get("name"), "attached": attached, "internet_ingress": exposed})

    vols = d.get("volumes")
    if c.covered("ebs", vols):
        for v in as_list(vols):
            if not isinstance(v, dict):
                continue
            vid = v.get("id", "?")
            arn = f"arn:aws:ec2:{region}:{c.account}:volume/{vid}"
            c.res(Resource("AWS::EC2::Volume", arn, vid, region, False, {"encrypted": bool(v.get("encrypted")), "state": v.get("state"),
                                                                           "size_gb": v.get("size_gb"), "type": v.get("type")}))
            if not v.get("encrypted"):
                c.add(_f("CG-AWS-EC2-006", "MEDIUM", f"EBS volume {vid} is not encrypted", "AWS_EC2", resource=arn, resource_type="AWS::EC2::Volume",
                         region=region, remediation="Create an encrypted snapshot copy and replace the volume; enable EBS encryption by default.",
                         compliance=["CIS AWS 2.2.1", "SOC 2 CC6.7", "SOC 2 C1.1"]))
        enc_rows.append({"region": region, "ebs_volumes": len(as_list(vols)), "ebs_unencrypted": sum(1 for v in as_list(vols) if not v.get("encrypted")),
                         "ebs_default_encryption": d.get("ebs_default_encryption")})
    if d.get("ebs_default_encryption") is False:
        c.add(_f("CG-AWS-EC2-007", "LOW", f"EBS encryption by default is off in {region}", "AWS_EC2", resource=f"arn:aws:ec2:{region}:{c.account}:ebs-default",
                 resource_type="AWS::EC2::Region", region=region, remediation=f"aws ec2 enable-ebs-encryption-by-default --region {region}",
                 compliance=["CIS AWS 2.2.1", "SOC 2 CC6.7"]))
    for sid in as_list(d.get("public_snapshots")):
        c.add(_f("CG-AWS-EC2-008", "CRITICAL", f"EBS snapshot {sid} is public", "AWS_EC2", resource=f"arn:aws:ec2:{region}:{c.account}:snapshot/{sid}",
                 resource_type="AWS::EC2::Snapshot", region=region, is_public=True,
                 remediation="Remove the 'all' createVolumePermission from the snapshot and enable block public access for snapshots.",
                 compliance=["SOC 2 CC6.6", "SOC 2 C1.1"]))

    dbs = d.get("rds")
    if c.covered("rds", dbs):
        for db in as_list(dbs):
            if not isinstance(db, dict):
                continue
            did = db.get("id", "?")
            arn = db.get("arn") or f"arn:aws:rds:{region}:{c.account}:db:{did}"
            c.res(Resource("AWS::RDS::DBInstance", arn, did, region, bool(db.get("public")), {
                "engine": db.get("engine"), "class": db.get("class"), "public": bool(db.get("public")), "encrypted": bool(db.get("encrypted")),
                "multi_az": bool(db.get("multi_az")), "backup_retention": db.get("backup_retention"), "deletion_protection": bool(db.get("deletion_protection")),
            }))
            enc_rows.append({"region": region, "rds": did, "encrypted": bool(db.get("encrypted"))})
            backup_rows.append({"region": region, "rds": did, "backup_retention_days": db.get("backup_retention"), "multi_az": bool(db.get("multi_az"))})
            if db.get("public"):
                c.add(_f("CG-AWS-RDS-001", "HIGH", f"RDS instance '{did}' is publicly accessible", "AWS_RDS", resource=arn, resource_type="AWS::RDS::DBInstance",
                         region=region, is_public=True, remediation="Set PubliclyAccessible=false and connect through the VPC.",
                         compliance=["CIS AWS 2.3.3", "SOC 2 CC6.6"]))
            if not db.get("encrypted"):
                c.add(_f("CG-AWS-RDS-002", "HIGH", f"RDS instance '{did}' storage is not encrypted", "AWS_RDS", resource=f"{arn}/encryption",
                         resource_type="AWS::RDS::DBInstance", region=region,
                         remediation="Restore an encrypted copy from a snapshot (encryption cannot be enabled in place) and switch over.",
                         compliance=["CIS AWS 2.3.1", "SOC 2 CC6.7", "SOC 2 C1.1"]))
            retention = int(db.get("backup_retention") or 0)
            if retention < 7:
                c.add(_f("CG-AWS-RDS-003", "HIGH" if retention == 0 else "MEDIUM", f"RDS instance '{did}' keeps {retention} days of backups",
                         "AWS_RDS", resource=f"{arn}/backups", resource_type="AWS::RDS::DBInstance", region=region,
                         remediation="Set the backup retention period to at least 7 days (14-35 for production).", compliance=["SOC 2 A1.2"]))
            if not db.get("multi_az"):
                c.add(_f("CG-AWS-RDS-004", "LOW", f"RDS instance '{did}' is single-AZ", "AWS_RDS", resource=f"{arn}/multi-az", resource_type="AWS::RDS::DBInstance",
                         region=region, remediation="Enable Multi-AZ for production databases.", compliance=["SOC 2 A1.2"]))
            if not db.get("deletion_protection"):
                c.add(_f("CG-AWS-RDS-005", "LOW", f"RDS instance '{did}' has no deletion protection", "AWS_RDS", resource=f"{arn}/deletion-protection",
                         resource_type="AWS::RDS::DBInstance", region=region, remediation="Enable deletion protection.", compliance=["SOC 2 A1.2"]))

    if c.covered("config", d.get("config_recorders")):
        recording = any(r.get("recording") for r in as_list(d.get("config_recorders")) if isinstance(r, dict))
        if not recording:
            c.add(_f("CG-AWS-CFG-001", "MEDIUM", f"AWS Config is not recording in {region}", "AWS_MONITORING",
                     resource=f"arn:aws:config:{region}:{c.account}:recorder", resource_type="AWS::Config::ConfigurationRecorder", region=region,
                     description="Without AWS Config there is no history of resource configuration changes for investigations or audits.",
                     remediation="Enable AWS Config with a recorder for all supported resource types and a delivery channel.",
                     compliance=["CIS AWS 3.3", "SOC 2 CC7.1"]))
        monitor_rows.append({"region": region, "service": "config", "enabled": recording})
    if c.covered("guardduty", d.get("guardduty")):
        enabled = bool((d.get("guardduty") or {}).get("enabled"))
        if not enabled:
            c.add(_f("CG-AWS-GD-001", "MEDIUM", f"GuardDuty is not enabled in {region}", "AWS_MONITORING",
                     resource=f"arn:aws:guardduty:{region}:{c.account}:detector", resource_type="AWS::GuardDuty::Detector", region=region,
                     remediation="Enable GuardDuty in every region in use (it is billed by volume and usually inexpensive for small accounts).",
                     compliance=["SOC 2 CC7.2", "SOC 2 CC7.3"]))
        monitor_rows.append({"region": region, "service": "guardduty", "enabled": enabled})
    if c.covered("securityhub", d.get("securityhub")):
        enabled = bool((d.get("securityhub") or {}).get("enabled"))
        if not enabled:
            c.add(_f("CG-AWS-SH-001", "LOW", f"Security Hub is not enabled in {region}", "AWS_MONITORING",
                     resource=f"arn:aws:securityhub:{region}:{c.account}:hub", resource_type="AWS::SecurityHub::Hub", region=region,
                     remediation="Enable Security Hub with the AWS Foundational Security Best Practices standard.", compliance=["SOC 2 CC7.2"]))
        monitor_rows.append({"region": region, "service": "securityhub", "enabled": enabled})
    cwd = d.get("cloudwatch")
    if c.covered("cloudwatch", cwd):
        has_workloads = bool(as_list(d.get("ec2_instances")) or as_list(d.get("rds")))
        if has_workloads and int((cwd or {}).get("alarms") or 0) == 0:
            c.add(_f("CG-AWS-MON-001", "LOW", f"No CloudWatch alarms in {region}", "AWS_MONITORING",
                     resource=f"arn:aws:cloudwatch:{region}:{c.account}:alarms", resource_type="AWS::CloudWatch::Alarm", region=region,
                     remediation="Create alarms for instance status checks, database CPU/storage and load balancer 5xx errors, routed to an on-call channel.",
                     compliance=["SOC 2 CC7.2", "SOC 2 A1.1"]))
        monitor_rows.append({"region": region, "service": "cloudwatch_alarms", "count": int((cwd or {}).get("alarms") or 0)})
    bk = d.get("backup")
    if c.covered("backup", bk):
        backup_rows.append({"region": region, "backup_plans": (bk or {}).get("plans"), "protected_resources": (bk or {}).get("protected_resources")})
        has_data = bool(as_list(d.get("rds")) or as_list(d.get("volumes")))
        if has_data and int((bk or {}).get("plans") or 0) == 0:
            c.add(_f("CG-AWS-BAK-001", "MEDIUM", f"No AWS Backup plan in {region}", "AWS_BACKUP",
                     resource=f"arn:aws:backup:{region}:{c.account}:plans", resource_type="AWS::Backup::BackupPlan", region=region,
                     description="EBS volumes and databases are not covered by a central, policy-based backup plan.",
                     remediation="Create an AWS Backup plan (daily, 35-day retention) and assign resources by tag. Test a restore.",
                     compliance=["SOC 2 A1.2", "SOC 2 A1.3"]))


def _cloudtrail(c: _Ctx) -> None:
    trails: list[dict] = []
    seen = False
    for d in (c.s.get("regions_data") or {}).values():
        if not isinstance(d, dict):
            continue
        if d.get("cloudtrail") is not None:
            seen = True
            trails.extend(t for t in as_list(d.get("cloudtrail")) if isinstance(t, dict))
    c.ev.coverage["cloudtrail"] = "assessed" if seen else "not_assessed"
    if not seen:
        return
    unique = {t.get("arn") or t.get("name"): t for t in trails}.values()
    good = [t for t in unique if t.get("multi_region") and t.get("logging")]
    for t in unique:
        c.res(Resource("AWS::CloudTrail::Trail", t.get("arn") or t.get("name") or "?", t.get("name"), t.get("home_region"), False, {
            "multi_region": t.get("multi_region"), "logging": t.get("logging"), "log_validation": t.get("log_validation"), "kms": t.get("kms")}))
    if not good:
        c.add(_f("CG-AWS-LOG-001", "CRITICAL", "No multi-region CloudTrail trail is logging", "AWS_LOGGING",
                 resource=f"arn:aws:cloudtrail::{c.account}:trails", resource_type="AWS::CloudTrail::Trail",
                 description="API activity in the account is not recorded. Incidents cannot be investigated and audit evidence is missing.",
                 remediation="Create a multi-region trail with log file validation, delivered to a dedicated, access-restricted S3 bucket (ideally in a log-archive account).",
                 compliance=["CIS AWS 3.1", "SOC 2 CC7.2"]))
    for t in good:
        if not t.get("log_validation"):
            c.add(_f("CG-AWS-LOG-002", "LOW", f"CloudTrail '{t.get('name')}' has no log file validation", "AWS_LOGGING",
                     resource=f"{t.get('arn')}/validation", resource_type="AWS::CloudTrail::Trail",
                     remediation="Enable log file integrity validation.", compliance=["CIS AWS 3.2", "SOC 2 CC7.2"]))
        if not t.get("kms"):
            c.add(_f("CG-AWS-LOG-003", "LOW", f"CloudTrail '{t.get('name')}' logs are not encrypted with KMS", "AWS_LOGGING",
                     resource=f"{t.get('arn')}/kms", resource_type="AWS::CloudTrail::Trail",
                     remediation="Encrypt trail logs with a customer-managed KMS key.", compliance=["CIS AWS 3.5", "SOC 2 CC6.7"]))
    c.ev.evidence.append({"key": "aws.cloudtrail_configuration", "title": "CloudTrail configuration", "content": {
        "trails": [{k: t.get(k) for k in ("name", "home_region", "multi_region", "logging", "log_validation", "kms")} for t in unique],
        "multi_region_logging": bool(good)}})


def evaluate(snapshot: dict) -> Evaluation:
    c = _Ctx(snapshot)
    _iam(c)
    bucket_rows = _s3(c)
    enc_rows: list = []
    sg_rows: list = []
    backup_rows: list = []
    monitor_rows: list = []
    for region, d in (snapshot.get("regions_data") or {}).items():
        if isinstance(d, dict):
            _region(c, str(region), d, enc_rows, sg_rows, backup_rows, monitor_rows)
    _cloudtrail(c)
    for e in as_list(snapshot.get("errors")):
        if isinstance(e, dict) and e.get("service"):
            c.ev.coverage[str(e["service"])] = "partial" if c.ev.coverage.get(str(e["service"])) == "assessed" else "not_assessed"
    for r in c.ev.resources:
        r.attributes["_hash"] = config_hash(r.attributes)
    c.ev.evidence += [
        {"key": "aws.encryption_configuration", "title": "Encryption at rest configuration",
         "content": {"s3_buckets": [{"name": b["name"], "encryption": b["encryption"]} for b in bucket_rows], "regions": enc_rows}},
        {"key": "aws.security_group_review", "title": "Security group review (internet-exposed ingress)",
         "content": {"internet_exposed_groups": sg_rows, "total_exposed": len(sg_rows)}},
        {"key": "aws.backup_configuration", "title": "Backup configuration", "content": {"regions": backup_rows}},
        {"key": "aws.monitoring_configuration", "title": "Security monitoring configuration (Config, GuardDuty, Security Hub, alarms)",
         "content": {"regions": monitor_rows}},
    ]
    return c.ev
