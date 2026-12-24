"""Pure rule engines (CSPM, FinOps, Kubernetes, Terraform drift) and the real boto3 collector against moto."""

import json

import boto3
import pytest

from app.cloud.aws import cspm_rules, finops, iam_policy
from app.cloud.aws.collector import collect_snapshot
from app.cloud.aws.onboarding import onboarding_bundle
from app.cloud.kubernetes import rules as k8s
from app.cloud.snapshot import SnapshotError, validate
from app.demo import fixtures


def _ids(ev):
    return {f.rule_id for f in ev.findings}


def test_cspm_demo_stages_improve():
    first = cspm_rules.evaluate(fixtures.aws_snapshot(0))
    last = cspm_rules.evaluate(fixtures.aws_snapshot(2))
    expected = {"CG-AWS-IAM-001", "CG-AWS-IAM-003", "CG-AWS-IAM-004", "CG-AWS-IAM-007", "CG-AWS-IAM-008", "CG-AWS-IAM-009",
                "CG-AWS-S3-001", "CG-AWS-EC2-001", "CG-AWS-EC2-002", "CG-AWS-EC2-004", "CG-AWS-EC2-006", "CG-AWS-EC2-008",
                "CG-AWS-RDS-001", "CG-AWS-RDS-003", "CG-AWS-LOG-001", "CG-AWS-CFG-001", "CG-AWS-GD-001", "CG-AWS-BAK-001", "CG-AWS-MON-001"}
    assert expected <= _ids(first)
    assert len(last.findings) < len(first.findings) / 2
    assert "CG-AWS-IAM-001" not in _ids(last) and "CG-AWS-S3-001" not in _ids(last)
    keys = {e["key"] for e in first.evidence}
    assert {"aws.iam_inventory", "aws.mfa_configuration", "aws.cloudtrail_configuration", "aws.security_group_review",
            "aws.encryption_configuration", "aws.backup_configuration", "aws.monitoring_configuration"} <= keys
    assert any(r.resource_type == "AWS::S3::Bucket" and r.is_public for r in first.resources)


def test_iam_escalation_and_trust():
    stmts = [{"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}]
    assert "pass a privileged role to a new EC2 instance" in iam_policy.escalation_paths(stmts)
    assert iam_policy.escalation_paths([{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::1:role/x"}]) == []
    assert iam_policy.is_admin(iam_policy.statements_for(["arn:aws:iam::aws:policy/AdministratorAccess"], [], {}))
    assert iam_policy.allows([{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}], "ec2:RunInstances")
    assert not iam_policy.allows([{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}], "iam:CreateUser")
    open_trust = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
    assert iam_policy.trust_issues(open_trust)[0][0] == "CRITICAL"
    own = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "sts:AssumeRole"}]}
    assert iam_policy.trust_issues(own, "111122223333") == []


def test_unknown_is_not_compliant():
    snap = fixtures.aws_snapshot(2)
    snap["regions_data"]["eu-west-1"]["guardduty"] = None
    snap["errors"] = [{"service": "guardduty", "region": "eu-west-1", "error": "AccessDeniedException"}]
    ev = cspm_rules.evaluate(snap)
    assert ev.coverage["guardduty"] == "not_assessed"
    assert "CG-AWS-GD-001" not in _ids(ev)


def test_finops_rules_and_savings():
    ev, summary = finops.evaluate(fixtures.aws_snapshot(0), budgets=[("prod", 1000.0, 80)])
    ids = _ids(ev)
    assert {"CG-FIN-EC2-001", "CG-FIN-EC2-002", "CG-FIN-EBS-001", "CG-FIN-EIP-001", "CG-FIN-NAT-001", "CG-FIN-RDS-001",
            "CG-FIN-SCHED-001", "CG-FIN-ANOM-001", "CG-FIN-ANOM-002", "CG-FIN-BUD-001"} <= ids
    idle = next(f for f in ev.findings if f.rule_id == "CG-FIN-EC2-001")
    assert idle.estimated_monthly_savings == round(0.0832 * 730, 2)
    assert "never changes resources" in idle.remediation
    assert summary["potential_monthly_savings"] > 0 and summary["monthly_totals"]
    assert finops.smaller("m5.2xlarge") == "m5.xlarge" and finops.smaller("t3.nano") is None


def test_kubernetes_and_drift_rules():
    ev = k8s.evaluate(fixtures.k8s_snapshot(0))
    assert {"CG-K8S-OPS-001", "CG-K8S-OPS-002", "CG-K8S-OPS-003", "CG-K8S-OPS-004", "CG-K8S-OPS-005", "CG-K8S-OPS-007",
            "CG-K8S-OPS-008", "CG-K8S-OPS-011", "CG-K8S-OPS-012", "CG-K8S-OPS-016", "CG-K8S-OPS-017", "CG-K8S-OPS-018"} <= _ids(ev)
    better = k8s.evaluate(fixtures.k8s_snapshot(1))
    assert len(better.findings) < len(ev.findings)
    drift = k8s.evaluate_terraform_drift(fixtures.terraform_drift(0))
    assert sorted(f.rule_id for f in drift.findings) == ["CG-TF-DRIFT-001", "CG-TF-DRIFT-001", "CG-TF-DRIFT-002"]


def test_snapshot_validation_bounds_and_redacts():
    with pytest.raises(SnapshotError):
        validate("aws", {"provider": "GCP"})
    with pytest.raises(SnapshotError):
        validate("shell", {})
    nested: dict = {"provider": "AWS"}
    cur = nested
    for _ in range(30):
        cur["x"] = {}
        cur = cur["x"]
    clean = validate("aws", {**nested, "note": "password=hunter2secret", "blob": "a" * 10000})
    assert "hunter2secret" not in json.dumps(clean) and len(clean["blob"]) == 4000


def test_onboarding_templates_are_least_privilege():
    b = onboarding_bundle("444455556666", "cg-abc")
    assert b["trust_policy"]["Statement"][0]["Condition"]["StringEquals"]["sts:ExternalId"] == "cg-abc"
    assert b["managed_policies"] == ["arn:aws:iam::aws:policy/SecurityAudit"]
    allowed = b["inline_policy"]["Statement"][0]["Action"]
    assert all(a.split(":")[1].startswith(("Get", "List", "Describe")) for a in allowed)
    assert b["inline_policy"]["Statement"][1]["Effect"] == "Deny"
    assert "sts:ExternalId: cg-abc" in b["cloudformation"]


def test_boto3_collector_against_moto(monkeypatch):
    from moto import mock_aws

    monkeypatch.setenv("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(k, "testing")
    with mock_aws():
        s = boto3.Session(region_name="us-east-1")
        iam = s.client("iam")
        iam.create_user(UserName="dev")
        iam.create_login_profile(UserName="dev", Password="Passw0rd!Passw0rd")
        iam.create_access_key(UserName="dev")
        iam.attach_user_policy(UserName="dev", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
        s3 = s.client("s3")
        s3.create_bucket(Bucket="cg-public-test")
        s3.put_bucket_policy(Bucket="cg-public-test", Policy=json.dumps({"Statement": [
            {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::cg-public-test/*"}]}))
        ec2 = s.client("ec2")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        sg = ec2.create_security_group(GroupName="ssh", Description="ssh", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=False)

        snapshot = collect_snapshot(s, ["us-east-1"], include_costs=False)
        assert snapshot["provider"] == "AWS" and snapshot["account_id"]
        assert any(u["name"] == "dev" and u["password_enabled"] for u in snapshot["iam"]["users"])
        key_ids = [k["id_suffix"] for u in snapshot["iam"]["users"] for k in u["access_keys"]]
        assert key_ids and all(len(k) == 4 for k in key_ids)  # only the last 4 characters are collected
        ids = _ids(cspm_rules.evaluate(snapshot))
        assert {"CG-AWS-IAM-003", "CG-AWS-IAM-007", "CG-AWS-S3-001", "CG-AWS-EC2-001", "CG-AWS-EC2-006"} <= ids


def test_kubectl_transform_drops_sensitive_fields():
    from app.cli.collectors import k8s_from_kubectl, terraform_from_plan

    pod = {"metadata": {"namespace": "prod", "name": "api-5c7d9-abcde", "annotations": {"secret": "x"},
                        "ownerReferences": [{"kind": "ReplicaSet", "name": "api-5c7d9"}]},
           "spec": {"containers": [{"name": "api", "image": "acme/api:1", "env": [{"name": "DB_PASSWORD", "value": "hunter2"}],
                                    "args": ["--token=abc"], "resources": {"requests": {"cpu": "100m"}}}]},
           "status": {"phase": "Running", "containerStatuses": [{"name": "api", "restartCount": 7, "ready": False,
                                                                  "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}}
    node = {"metadata": {"name": "n1", "labels": {"topology.kubernetes.io/zone": "eu-west-1a"}},
            "status": {"conditions": [{"type": "Ready", "status": "True"}, {"type": "MemoryPressure", "status": "False"}],
                       "allocatable": {"cpu": "2", "memory": "8Gi"}, "nodeInfo": {"kubeletVersion": "v1.30.2"}}}
    dep = {"metadata": {"namespace": "prod", "name": "api"}, "spec": {"replicas": 2, "template": {"metadata": {"labels": {"app": "api"}}}},
           "status": {"availableReplicas": 1}}
    pdb = {"metadata": {"namespace": "prod"}, "spec": {"selector": {"matchLabels": {"app": "api"}}}}
    snap = k8s_from_kubectl({"pods": {"items": [pod]}, "nodes": {"items": [node]}, "deployments": {"items": [dep]},
                             "poddisruptionbudgets": {"items": [pdb]}},
                            {"serverVersion": {"gitVersion": "v1.30.2-eks-1234"}}, {"n1": ("1000m", "6Gi")}, cluster_name="prod")
    text = json.dumps(snap)
    assert "hunter2" not in text and "--token" not in text and "secret" not in text
    assert snap["pods"][0]["owner_name"] == "api" and snap["pods"][0]["containers"][0]["state_reason"] == "CrashLoopBackOff"
    assert snap["nodes"][0]["usage"] == {"cpu_pct": 50, "mem_pct": 75}
    assert snap["deployments"][0]["has_pdb"] is True and snap["cluster"] == {"name": "prod", "version": "v1.30.2", "platform": "eks"}
    ids = _ids(k8s.evaluate(validate("kubernetes", snap)))
    assert "CG-K8S-OPS-004" in ids or "CG-K8S-OPS-003" in ids

    plan = {"terraform_version": "1.9.0", "resource_drift": [
        {"address": "aws_security_group.a", "type": "aws_security_group", "change": {"actions": ["update"], "after": {"password": "p"}}}],
        "resource_changes": [{"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "change": {"actions": ["no-op"]}}]}
    tf = terraform_from_plan(plan, "prod")
    assert tf["drift"] == [{"address": "aws_security_group.a", "type": "aws_security_group", "actions": ["update"]}] and tf["changes"] == []
