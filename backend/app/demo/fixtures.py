"""DEMO DATA. Synthetic snapshots for the fictional "Acme Fintech" used by demo accounts.

Accounts with integration_mode=DEMO are assessed from these fixtures instead of the AWS / GCP APIs.
Every assessment produced from them has source=DEMO and the UI and reports label it as demo
data. The snapshots follow exactly the collector schema, so the real rule engines run on them.

stage 0 = first assessment (many issues), 1 = after a first remediation sprint, 2 = later.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

DEMO_ACCOUNT_ID = "111122223333"
DEMO_GCP_PROJECT = "acme-data-prod"


def _ago(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


def _month(offset: int) -> str:
    d = date.today().replace(day=1)
    for _ in range(offset):
        d = (d - timedelta(days=1)).replace(day=1)
    return d.isoformat()


def aws_snapshot(stage: int = 0, account_id: str = DEMO_ACCOUNT_ID) -> dict:
    fixed = stage >= 1
    later = stage >= 2
    users = [
        {"name": "alice.admin", "arn": f"arn:aws:iam::{account_id}:user/alice.admin", "created": _ago(900), "groups": ["admins"],
         "attached_policies": [], "inline_policies": [], "password_enabled": True, "password_last_used": _ago(1), "mfa_active": True,
         "access_keys": []},
        {"name": "ci-deployer", "arn": f"arn:aws:iam::{account_id}:user/ci-deployer", "created": _ago(700), "groups": [],
         "attached_policies": ["arn:aws:iam::aws:policy/AdministratorAccess"] if not fixed else [f"arn:aws:iam::{account_id}:policy/deploy"],
         "inline_policies": [], "password_enabled": False, "mfa_active": False,
         "access_keys": [] if later else [{"id_suffix": "Q7XZ", "status": "Active", "created": _ago(420), "last_used": _ago(0)}]},
        {"name": "bob.dev", "arn": f"arn:aws:iam::{account_id}:user/bob.dev", "created": _ago(400), "groups": ["developers"],
         "attached_policies": [], "inline_policies": [], "password_enabled": True, "password_last_used": _ago(3), "mfa_active": fixed,
         "access_keys": [{"id_suffix": "M2KD", "status": "Active", "created": _ago(200), "last_used": _ago(150)}] if not fixed else []},
        {"name": "contractor-2024", "arn": f"arn:aws:iam::{account_id}:user/contractor-2024", "created": _ago(600), "groups": ["developers"],
         "attached_policies": [], "inline_policies": [], "password_enabled": True, "password_last_used": _ago(210), "mfa_active": False,
         "access_keys": []},
    ]
    if fixed:
        users = [u for u in users if u["name"] != "contractor-2024"]
    snapshot = {
        "provider": "AWS", "schema_version": 1, "account_id": account_id, "collected_at": _ago(0), "regions": ["eu-west-1"], "errors": [],
        "iam": {
            "summary": {"AccountMFAEnabled": 1 if fixed else 0, "AccountAccessKeysPresent": 0},
            "password_policy": {"MinimumPasswordLength": 14, "PasswordReusePrevention": 24} if fixed else {"MinimumPasswordLength": 8},
            "users": users,
            "groups": [
                {"name": "admins", "attached_policies": ["arn:aws:iam::aws:policy/AdministratorAccess"], "inline_policies": []},
                {"name": "developers", "attached_policies": [f"arn:aws:iam::{account_id}:policy/developer"], "inline_policies": []},
            ],
            "roles": [
                {"name": "app-ec2-role", "arn": f"arn:aws:iam::{account_id}:role/app-ec2-role", "path": "/",
                 "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
                 "attached_policies": [f"arn:aws:iam::{account_id}:policy/app-runtime"], "inline_policies": []},
                {"name": "vendor-support", "arn": f"arn:aws:iam::{account_id}:role/vendor-support", "path": "/",
                 "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole",
                                                 **({"Condition": {"StringEquals": {"sts:ExternalId": "vendor-123"}}} if fixed else {})}]},
                 "attached_policies": ["arn:aws:iam::aws:policy/ReadOnlyAccess"], "inline_policies": []},
                {"name": "CloudGuardReadOnly", "arn": f"arn:aws:iam::{account_id}:role/CloudGuardReadOnly", "path": "/",
                 "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::444455556666:root"}, "Action": "sts:AssumeRole",
                                                 "Condition": {"StringEquals": {"sts:ExternalId": "cg-demo"}}}]},
                 "attached_policies": ["arn:aws:iam::aws:policy/SecurityAudit"], "inline_policies": []},
            ],
            "policies": {
                f"arn:aws:iam::{account_id}:policy/developer": {"Statement": [
                    {"Effect": "Allow", "Action": ["ec2:Describe*", "s3:GetObject", "logs:*"], "Resource": "*"},
                    *([] if fixed else [{"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}]),
                ]},
                f"arn:aws:iam::{account_id}:policy/deploy": {"Statement": [
                    {"Effect": "Allow", "Action": ["ecr:*", "eks:DescribeCluster", "s3:PutObject"], "Resource": "*"}]},
                f"arn:aws:iam::{account_id}:policy/app-runtime": {"Statement": [
                    {"Effect": "Allow", "Action": ["s3:GetObject", "sqs:*"], "Resource": "*"}]},
            },
        },
        "s3": {
            "account_public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
                                            "RestrictPublicBuckets": True} if later else None,
            "buckets": [
                {"name": "acme-prod-statements", "region": "eu-west-1", "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                 "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, "policy_public": False, "acl_public": False,
                 "encryption": "aws:kms", "versioning": "Enabled", "logging": True},
                {"name": "acme-marketing-assets", "region": "eu-west-1", "public_access_block": None, "policy_public": not fixed, "acl_public": False,
                 "encryption": "AES256", "versioning": "Disabled", "logging": False},
                {"name": "acme-legacy-exports", "region": "eu-west-1", "public_access_block": None, "policy_public": False, "acl_public": not fixed,
                 "encryption": None if not fixed else "AES256", "versioning": "Disabled", "logging": False},
            ],
        },
        "regions_data": {"eu-west-1": {
            "ec2_instances": [
                {"id": "i-0a1b2c3d4e5f60001", "state": "running", "type": "m5.xlarge", "public_ip": None, "imds_v2": "required",
                 "launch_time": _ago(300), "tags": {"Name": "api-prod-1", "env": "production"}, "security_groups": ["sg-0app"],
                 "iam_profile": "app-ec2-role", "cpu_avg_14d": 31.2, "cpu_max_14d": 78.0},
                {"id": "i-0a1b2c3d4e5f60002", "state": "running", "type": "m5.2xlarge", "public_ip": None, "imds_v2": "required" if fixed else "optional",
                 "launch_time": _ago(300), "tags": {"Name": "worker-prod", "env": "production"}, "security_groups": ["sg-0app"],
                 "iam_profile": "app-ec2-role", "cpu_avg_14d": 6.1, "cpu_max_14d": 22.0},
                {"id": "i-0a1b2c3d4e5f60003", "state": "running", "type": "t3.large", "public_ip": "52.18.10.21" if not fixed else None,
                 "imds_v2": "optional" if not fixed else "required", "launch_time": _ago(500), "tags": {"Name": "bastion"},
                 "security_groups": ["sg-0bastion"], "iam_profile": None, "cpu_avg_14d": 0.6, "cpu_max_14d": 3.1},
                {"id": "i-0a1b2c3d4e5f60004", "state": "running", "type": "m5.large", "public_ip": None, "imds_v2": "required",
                 "launch_time": _ago(120), "tags": {"Name": "staging-api", "env": "staging"}, "security_groups": ["sg-0app"],
                 "iam_profile": "app-ec2-role", "cpu_avg_14d": 14.0, "cpu_max_14d": 55.0},
            ] if not later else [
                {"id": "i-0a1b2c3d4e5f60001", "state": "running", "type": "m5.xlarge", "public_ip": None, "imds_v2": "required",
                 "launch_time": _ago(300), "tags": {"Name": "api-prod-1", "env": "production"}, "security_groups": ["sg-0app"],
                 "iam_profile": "app-ec2-role", "cpu_avg_14d": 33.0, "cpu_max_14d": 80.0},
                {"id": "i-0a1b2c3d4e5f60002", "state": "running", "type": "m5.xlarge", "public_ip": None, "imds_v2": "required",
                 "launch_time": _ago(20), "tags": {"Name": "worker-prod", "env": "production"}, "security_groups": ["sg-0app"],
                 "iam_profile": "app-ec2-role", "cpu_avg_14d": 18.0, "cpu_max_14d": 51.0},
                {"id": "i-0a1b2c3d4e5f60004", "state": "running", "type": "m5.large", "public_ip": None, "imds_v2": "required",
                 "launch_time": _ago(120), "tags": {"Name": "staging-api", "env": "staging"}, "security_groups": ["sg-0app"],
                 "iam_profile": "app-ec2-role", "cpu_avg_14d": 14.0, "cpu_max_14d": 55.0},
            ],
            "security_groups": [
                {"id": "sg-0app", "name": "app", "vpc_id": "vpc-0main", "attached": 3,
                 "ingress": [{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidrs": ["10.0.0.0/16"], "ipv6_cidrs": []}]},
                {"id": "sg-0bastion", "name": "bastion-ssh", "vpc_id": "vpc-0main", "attached": 0 if later else 1,
                 "ingress": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["0.0.0.0/0"] if not fixed else ["203.0.113.10/32"], "ipv6_cidrs": []}]},
                {"id": "sg-0db", "name": "postgres", "vpc_id": "vpc-0main", "attached": 1,
                 "ingress": [{"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidrs": ["0.0.0.0/0"] if not fixed else ["10.0.0.0/16"], "ipv6_cidrs": []}]},
            ],
            "volumes": [
                {"id": "vol-0root1", "state": "in-use", "encrypted": True, "size_gb": 50, "type": "gp3", "attached_to": ["i-0a1b2c3d4e5f60001"]},
                {"id": "vol-0data2", "state": "in-use", "encrypted": fixed, "size_gb": 200, "type": "gp2", "attached_to": ["i-0a1b2c3d4e5f60002"]},
                *([] if later else [{"id": "vol-0orphan3", "state": "available", "encrypted": False, "size_gb": 500, "type": "gp2", "attached_to": []}]),
                {"id": "vol-0orphan4", "state": "available", "encrypted": True, "size_gb": 100, "type": "gp3", "attached_to": []},
            ],
            "ebs_default_encryption": fixed,
            "addresses": [{"allocation_id": "eipalloc-01", "public_ip": "34.240.1.1", "associated": True},
                          *([] if fixed else [{"allocation_id": "eipalloc-02", "public_ip": "34.240.1.2", "associated": False}])],
            "nat_gateways": [{"id": "nat-0a", "state": "available", "vpc_id": "vpc-0main"},
                             *([] if later else [{"id": "nat-0b", "state": "available", "vpc_id": "vpc-0main"}])],
            "public_snapshots": [] if fixed else ["snap-0legacy01"],
            "rds": [
                {"id": "acme-prod-db", "arn": f"arn:aws:rds:eu-west-1:{account_id}:db:acme-prod-db", "engine": "postgres", "class": "db.r5.2xlarge" if not later else "db.r5.xlarge",
                 "public": not fixed, "encrypted": True, "multi_az": True, "backup_retention": 14 if fixed else 3, "deletion_protection": True,
                 "storage_gb": 500, "status": "available", "tags": {"env": "production"}, "cpu_avg_14d": 7.5 if not later else 21.0, "cpu_max_14d": 30.0},
                {"id": "acme-reporting", "arn": f"arn:aws:rds:eu-west-1:{account_id}:db:acme-reporting", "engine": "mysql", "class": "db.m5.large",
                 "public": False, "encrypted": fixed, "multi_az": False, "backup_retention": 7 if fixed else 0, "deletion_protection": False,
                 "storage_gb": 100, "status": "available", "tags": {"env": "production"}, "cpu_avg_14d": 22.0, "cpu_max_14d": 60.0},
            ],
            "cloudtrail": [{"name": "org-trail", "arn": f"arn:aws:cloudtrail:eu-west-1:{account_id}:trail/org-trail", "multi_region": True,
                            "logging": fixed, "log_validation": fixed, "kms": later, "home_region": "eu-west-1"}],
            "config_recorders": [{"name": "default", "recording": later, "all_supported": True}] if fixed else [],
            "guardduty": {"enabled": fixed},
            "securityhub": {"enabled": later},
            "backup": {"plans": 1 if fixed else 0, "protected_resources": 6 if fixed else 0},
            "cloudwatch": {"alarms": 12 if fixed else 0, "alarm_namespaces": ["AWS/EC2", "AWS/RDS"] if fixed else []},
        }},
        "costs": demo_costs(stage),
    }
    return snapshot


def demo_costs(stage: int) -> dict:
    """Six months of service-level costs. A NAT/data-transfer spike in the last complete month."""
    services = {"Amazon Elastic Compute Cloud - Compute": 1450.0, "Amazon Relational Database Service": 1680.0, "EC2 - Other": 410.0,
                "Amazon Simple Storage Service": 220.0, "Amazon Elastic Kubernetes Service": 146.0, "AmazonCloudWatch": 95.0,
                "AWS Key Management Service": 12.0, "Amazon GuardDuty": 0.0}
    monthly = []
    for offset in range(5, -1, -1):
        period = _month(offset)
        for svc, base in services.items():
            growth = 1 + 0.03 * (5 - offset)
            amount = base * growth
            if svc == "EC2 - Other" and offset == 1:
                amount *= 2.4  # NAT data processing spike
            if svc == "Amazon Simple Storage Service" and offset <= 1:
                amount *= 1.45
            if svc == "Amazon GuardDuty":
                amount = 0 if stage == 0 or offset > 1 else 38.0
            if stage >= 2 and offset == 0 and svc == "Amazon Relational Database Service":
                amount *= 0.7
            if offset == 0:
                amount *= min(1.0, date.today().day / 30)
            if amount > 0:
                monthly.append({"period": period, "service": svc, "amount": round(amount, 2)})
    daily = []
    for i in range(30, 0, -1):
        d = (date.today() - timedelta(days=i)).isoformat()
        amount = 128.0 + (i % 7) * 3.5
        if i == 1 and stage == 0:
            amount = 312.0
        daily.append({"period": d, "amount": round(amount, 2)})
    return {"currency": "USD", "monthly": monthly, "daily": daily, "forecast_remaining": round(4100 * (1 - date.today().day / 30), 2)}


def k8s_snapshot(stage: int = 0) -> dict:
    fixed = stage >= 1

    def ctr(name, image, restarts=0, reason=None, req=True, lim=True, probes=True, privileged=False, root=False, caps=()):
        return {"name": name, "image": image, "restart_count": restarts, "ready": reason is None, "state_reason": reason,
                "last_termination_reason": "OOMKilled" if restarts else None,
                "requests": {"cpu": "100m", "memory": "128Mi"} if req else {}, "limits": {"memory": "256Mi"} if lim else {},
                "liveness": probes, "readiness": probes,
                "privileged": privileged, "allow_privilege_escalation": False if not root else None,
                "run_as_non_root": not root, "run_as_user": None if root else 10001, "read_only_root_fs": not root, "cap_add": list(caps)}

    return {
        "provider": "KUBERNETES", "schema_version": 1, "collected_at": _ago(0),
        "cluster": {"name": "acme-prod-eks", "version": "v1.33.4" if fixed else "v1.29.10", "platform": "eks"},
        "nodes": [
            {"name": "ip-10-0-1-10", "ready": True, "zone": "eu-west-1a", "kubelet_version": "v1.29.10", "conditions": {"MemoryPressure": False},
             "usage": {"cpu_pct": 41, "mem_pct": 62}},
            {"name": "ip-10-0-2-11", "ready": True, "zone": "eu-west-1a" if not fixed else "eu-west-1b", "kubelet_version": "v1.29.10",
             "conditions": {"MemoryPressure": not fixed}, "usage": {"cpu_pct": 78, "mem_pct": 91 if not fixed else 70}},
            {"name": "ip-10-0-3-12", "ready": fixed, "zone": "eu-west-1a" if not fixed else "eu-west-1c", "kubelet_version": "v1.29.10",
             "conditions": {}, "usage": None},
        ],
        "pods": [
            {"namespace": "payments-prod", "name": "payments-api-7d9f-abc", "phase": "Running", "owner_kind": "Deployment", "owner_name": "payments-api",
             "containers": [ctr("api", "acme/payments-api:1.42.0", restarts=0 if fixed else 14, lim=fixed)]},
            {"namespace": "payments-prod", "name": "ledger-worker-55c-xyz", "phase": "Running", "owner_kind": "Deployment", "owner_name": "ledger-worker",
             "containers": [ctr("worker", "acme/ledger:2.1.0", reason=None if fixed else "CrashLoopBackOff", restarts=3 if fixed else 41, probes=fixed)]},
            {"namespace": "web-prod", "name": "frontend-6f-q1", "phase": "Running", "owner_kind": "Deployment", "owner_name": "frontend",
             "containers": [ctr("web", "acme/frontend:5.0.1", req=fixed, probes=False, root=not fixed)]},
            {"namespace": "web-prod", "name": "log-shipper-x7", "phase": "Running", "owner_kind": "DaemonSet", "owner_name": "log-shipper",
             "host_paths": [] if fixed else ["/var/log", "/var/run/docker.sock"],
             "containers": [ctr("shipper", "acme/log-shipper:2.3", privileged=not fixed, root=not fixed, caps=() if fixed else ("SYS_ADMIN",))]},
            {"namespace": "batch", "name": "report-job-x", "phase": "Pending" if not fixed else "Running", "owner_kind": "Job", "owner_name": "report-job",
             "containers": [ctr("job", "acme/reports:0.9")]},
        ],
        "deployments": [
            {"namespace": "payments-prod", "name": "payments-api", "replicas": 3, "available_replicas": 3, "has_pdb": fixed, "has_hpa": True},
            {"namespace": "payments-prod", "name": "ledger-worker", "replicas": 2, "available_replicas": 2 if fixed else 0, "has_pdb": fixed},
            {"namespace": "web-prod", "name": "frontend", "replicas": 2 if fixed else 1, "available_replicas": 2 if fixed else 1, "has_pdb": fixed},
        ],
        "statefulsets": [],
        "pvcs": [{"namespace": "batch", "name": "report-cache", "phase": "Bound" if fixed else "Pending", "storage_class": "gp3"}],
        "pvs": [],
        "helm_releases": [
            {"name": "ingress-nginx", "namespace": "ingress", "chart": "ingress-nginx-4.11.3", "status": "deployed", "revision": 7},
            {"name": "payments", "namespace": "payments-prod", "chart": "payments-1.42.0", "status": "deployed" if fixed else "failed", "revision": 31},
        ],
        "addons": {"metrics_server": True, "prometheus": fixed, "velero": fixed, "cluster_autoscaler": True},
        "namespaces": [{"name": "payments-prod", "psa_enforce": "restricted" if fixed else None},
                       {"name": "web-prod", "psa_enforce": "baseline" if fixed else "privileged"},
                       {"name": "batch", "psa_enforce": "restricted"}, {"name": "kube-system", "psa_enforce": None}],
        "network_policies": [{"namespace": "payments-prod", "name": "default-deny"}] + (
            [{"namespace": "web-prod", "name": "default-deny"}, {"namespace": "batch", "name": "default-deny"}] if fixed else []),
        "rbac": {
            "cluster_roles": [{"name": "cluster-admin", "rules": [{"verbs": ["*"], "resources": ["*"], "api_groups": ["*"]}]},
                              {"name": "ci-deployer", "rules": [{"verbs": ["*"], "resources": ["*"], "api_groups": ["*"]}] if not fixed
                               else [{"verbs": ["get", "list", "patch"], "resources": ["deployments"], "api_groups": ["apps"]}]}],
            "roles": [],
            "cluster_role_bindings": [
                {"name": "system:masters-binding", "role": "cluster-admin", "role_kind": "ClusterRole",
                 "subjects": [{"kind": "Group", "name": "system:masters"}]},
                {"name": "ci-deployer", "role": "ci-deployer", "role_kind": "ClusterRole",
                 "subjects": [{"kind": "ServiceAccount", "name": "gitlab-runner", "namespace": "ci"}]},
            ] + ([] if fixed else [{"name": "dev-admins", "role": "cluster-admin", "role_kind": "ClusterRole",
                                    "subjects": [{"kind": "User", "name": "contractor@acme.example"}]}]),
            "role_bindings": [],
        },
    }


def terraform_drift(stage: int = 0) -> dict:
    return {
        "kind": "terraform", "schema_version": 1, "workspace": "prod",
        "drift": [] if stage >= 1 else [
            {"address": "aws_security_group.bastion", "type": "aws_security_group", "actions": ["update"]},
            {"address": "aws_db_instance.reporting", "type": "aws_db_instance", "actions": ["update"]},
        ],
        "changes": [] if stage >= 1 else [{"address": "aws_s3_bucket.legacy_exports", "type": "aws_s3_bucket", "actions": ["delete"]}],
    }


def gcp_snapshot(stage: int = 0, project: str = DEMO_GCP_PROJECT) -> dict:
    """DEMO DATA: a GCP data-platform project in the exact shape produced by app/cloud/gcp/collector.py."""
    fixed = stage >= 1
    later = stage >= 2
    compute_sa = "123456789012-compute@developer.gserviceaccount.com"
    bindings = [
        {"role": "roles/owner", "members": ["group:platform-admins@acme.example"] + ([] if fixed else ["user:founder@gmail.com"]), "conditional": False},
        {"role": "roles/editor", "members": [f"serviceAccount:{compute_sa}"] if not later else [], "conditional": False},
        {"role": "roles/iam.serviceAccountUser", "members": [] if fixed else ["group:data-engineers@acme.example"], "conditional": False},
        {"role": "roles/bigquery.dataViewer", "members": ["group:analysts@acme.example"], "conditional": False},
        {"role": "roles/storage.objectViewer", "members": [] if fixed else ["allUsers"], "conditional": False},
    ]
    return {
        "provider": "GCP", "schema_version": 1, "collected_at": _ago(0),
        "project": {"id": project, "number": "123456789012", "name": "Acme data platform", "parent": "organizations/555000111", "state": "ACTIVE"},
        "iam": {"bindings": [b for b in bindings if b["members"]],
                "audit_configs": [{"service": "allServices", "log_types": ["ADMIN_READ", "DATA_READ", "DATA_WRITE"], "exempted": []}] if fixed else []},
        "service_accounts": [
            {"email": compute_sa, "display_name": "Compute Engine default service account", "disabled": False, "keys": []},
            {"email": f"etl-runner@{project}.iam.gserviceaccount.com", "display_name": "ETL", "disabled": False,
             "keys": [] if fixed else [{"id_suffix": "9f3a", "created": _ago(410), "expires": "9999-12-31T23:59:59Z", "disabled": False}]},
            {"email": f"cloudguard-reader@{project}.iam.gserviceaccount.com", "display_name": "CloudGuard read-only", "disabled": False, "keys": []},
        ],
        "org_policies": {
            "iam.disableServiceAccountKeyCreation": {"set": fixed, "enforced": fixed, "allow_all": False, "deny_all": False, "allowed_values": [], "conditional": False},
            "iam.allowedPolicyMemberDomains": {"set": fixed, "enforced": None, "allow_all": False, "deny_all": False,
                                               "allowed_values": ["C0abc123"] if fixed else [], "conditional": False},
            "storage.publicAccessPrevention": {"set": later, "enforced": later, "allow_all": False, "deny_all": False, "allowed_values": [], "conditional": False},
            "storage.uniformBucketLevelAccess": {"set": True, "enforced": True, "allow_all": False, "deny_all": False, "allowed_values": [], "conditional": False},
            "compute.requireOsLogin": {"set": fixed, "enforced": fixed, "allow_all": False, "deny_all": False, "allowed_values": [], "conditional": False},
            "compute.vmExternalIpAccess": {"set": later, "enforced": None, "allow_all": False, "deny_all": later, "allowed_values": [], "conditional": False},
            "sql.restrictPublicIp": {"set": fixed, "enforced": fixed, "allow_all": False, "deny_all": False, "allowed_values": [], "conditional": False},
            "iam.automaticIamGrantsForDefaultServiceAccounts": {"set": later, "enforced": later, "allow_all": False, "deny_all": False,
                                                                "allowed_values": [], "conditional": False},
        },
        "buckets": [
            {"name": "acme-public-reports", "location": "EUROPE-WEST2", "storage_class": "STANDARD", "uniform_access": True,
             "public_access_prevention": "enforced" if fixed else "inherited", "cmek": False, "versioning": False, "retention_days": 0,
             "logging": False, "iam_bindings": [] if fixed else [{"role": "roles/storage.objectViewer", "members": ["allUsers"], "conditional": False}]},
            {"name": "acme-raw-events", "location": "EUROPE-WEST2", "storage_class": "STANDARD", "uniform_access": fixed,
             "public_access_prevention": "enforced" if later else "inherited", "cmek": True, "versioning": True, "retention_days": 30,
             "logging": True, "iam_bindings": [{"role": "roles/storage.objectAdmin", "members": [f"serviceAccount:etl-runner@{project}.iam.gserviceaccount.com"],
                                                 "conditional": False}]},
        ],
        "firewalls": [
            {"name": "default-allow-ssh", "network": "default", "direction": "INGRESS", "disabled": fixed, "priority": 65534,
             "source_ranges": ["0.0.0.0/0"], "target_tags": [], "target_service_accounts": [],
             "allowed": [{"protocol": "tcp", "ports": ["22"]}], "logging": False},
            {"name": "allow-postgres-any", "network": "data-vpc", "direction": "INGRESS", "disabled": False, "priority": 1000,
             "source_ranges": ["10.10.0.0/16"] if fixed else ["0.0.0.0/0"], "target_tags": ["postgres"], "target_service_accounts": [],
             "allowed": [{"protocol": "tcp", "ports": ["5432"]}], "logging": True},
            {"name": "allow-iap-ssh", "network": "data-vpc", "direction": "INGRESS", "disabled": False, "priority": 1000,
             "source_ranges": ["35.235.240.0/20"], "target_tags": [], "target_service_accounts": [],
             "allowed": [{"protocol": "tcp", "ports": ["22"]}], "logging": True},
        ],
        "networks": [{"name": "data-vpc", "auto_subnets": False}] + ([] if later else [{"name": "default", "auto_subnets": True}]),
        "subnetworks": [{"name": "data-europe-west2", "region": "europe-west2", "network": "data-vpc", "flow_logs": fixed, "private_google_access": True}],
        "compute_project": {"metadata": {"enable-oslogin": "true"} if fixed else {}, "default_service_account": compute_sa},
        "instances": [
            {"name": "etl-worker-1", "id": "4411", "zone": "europe-west2-a", "status": "RUNNING", "machine_type": "n2-standard-4", "labels": {"env": "prod"},
             "external_ip": not fixed, "service_accounts": [{"email": f"etl-runner@{project}.iam.gserviceaccount.com" if fixed else compute_sa,
                                                              "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}],
             "metadata": {} if fixed else {"serial-port-enable": "true"}, "secure_boot": later, "vtpm": True, "integrity_monitoring": True,
             "can_ip_forward": False, "disks_cmek": False, "confidential": False},
        ],
        "sql_instances": [
            {"name": "acme-prod-pg", "region": "europe-west2", "database_version": "POSTGRES_16", "public_ip": not later,
             "authorized_networks": [] if fixed else ["0.0.0.0/0"], "require_ssl": fixed, "backups": True, "pitr": fixed,
             "availability": "REGIONAL" if fixed else "ZONAL", "deletion_protection": True, "cmek": False},
        ],
        "gke_clusters": [
            {"name": "acme-data-gke", "location": "europe-west2", "version": "1.31.5-gke.1000", "status": "RUNNING", "legacy_abac": False,
             "private_nodes": fixed, "private_endpoint": False, "master_authorized_networks": fixed,
             "master_authorized_cidrs": ["203.0.113.0/24"] if fixed else [], "workload_identity": fixed, "network_policy": later,
             "shielded_nodes": True, "secrets_encryption": later, "logging": True, "monitoring": True, "release_channel": "REGULAR",
             "client_certificate": False, "binary_authorization": False,
             "node_pools": [{"name": "default-pool", "service_account": f"gke-nodes@{project}.iam.gserviceaccount.com" if fixed else "default",
                             "scopes": [], "auto_upgrade": True, "auto_repair": True, "secure_boot": True, "workload_metadata": "GKE_METADATA"}]},
        ],
        "log_sinks": [{"name": "audit-to-bucket", "destination": "logging.googleapis.com", "filter": "logName:cloudaudit", "disabled": False}] if fixed else [],
        "scc_findings": [] if later else [
            {"category": "PUBLIC_BUCKET_ACL", "severity": "HIGH", "resource": "//storage.googleapis.com/acme-public-reports",
             "finding_class": "MISCONFIGURATION", "event_time": _ago(3), "url": None},
        ] if not fixed else [
            {"category": "OS_LOGIN_DISABLED", "severity": "MEDIUM", "resource": f"//compute.googleapis.com/projects/{project}/zones/europe-west2-a/instances/etl-worker-1",
             "finding_class": "MISCONFIGURATION", "event_time": _ago(2), "url": None},
        ],
        "errors": [],
    }
