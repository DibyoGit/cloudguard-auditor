"""SOC 2 technical control catalogue (AICPA Trust Services Criteria 2017, revised points of focus 2022).

Covers the criteria where automated technical checks and evidence help: a subset of the
Security common criteria (CC3, CC6, CC7, CC8), Availability (A1) and Confidentiality (C1).
Organisational criteria (CC1 governance, CC2 communication, CC5 policies, CC9 vendors ...)
need policies and processes that CloudGuard does not assess.

IMPORTANT: CloudGuard's control status shows technical readiness only. It is not a SOC 2
report, does not establish compliance and does not replace an independent CPA audit.
"""

from __future__ import annotations

from dataclasses import dataclass, field

DISCLAIMER = (
    "Technical readiness indicator only. CloudGuard maps automated checks and collected evidence to SOC 2 "
    "Trust Services Criteria to help you prepare. It is not a SOC 2 report, does not certify compliance and "
    "does not replace an examination by an independent CPA firm."
)


@dataclass(frozen=True)
class EvidenceRequirement:
    key: str
    title: str
    automated: bool
    freshness_days: int
    guidance: str = ""
    # Provider-specific evidence keys that also satisfy this requirement (the freshest one wins).
    # Evidence uploaded under ``key`` itself always counts.
    sources: tuple[str, ...] = ()

    def satisfied_by(self) -> tuple[str, ...]:
        return (self.key, *self.sources)


@dataclass(frozen=True)
class Control:
    id: str
    category: str  # Security / Availability / Confidentiality
    title: str
    description: str
    rule_patterns: tuple[str, ...] = ()  # fnmatch patterns on rule_id
    categories: tuple[str, ...] = ()  # finding categories mapped wholesale
    modules: tuple[str, ...] = ()  # modules whose assessments test this control
    evidence: tuple[str, ...] = ()
    guidance: str = ""
    extra: dict = field(default_factory=dict)


EVIDENCE: dict[str, EvidenceRequirement] = {e.key: e for e in [
    # Cloud evidence is provider-neutral: an AWS account or a GCP project can supply it.
    EvidenceRequirement("cloud.iam_inventory", "Cloud IAM access inventory", True, 31,
                        sources=("aws.iam_inventory", "gcp.iam_inventory")),
    EvidenceRequirement("cloud.mfa_configuration", "MFA configuration", True, 31,
                        "AWS: collected automatically. GCP: 2-Step Verification is enforced in Cloud Identity / Google Workspace, "
                        "which CloudGuard cannot read; upload the admin console enforcement setting as manual evidence.",
                        sources=("aws.mfa_configuration",)),
    EvidenceRequirement("cloud.audit_logging_configuration", "Cloud audit logging configuration", True, 31,
                        sources=("aws.cloudtrail_configuration", "gcp.audit_logging_configuration")),
    EvidenceRequirement("cloud.network_exposure_review", "Network exposure review (security groups / firewall rules)", True, 31,
                        sources=("aws.security_group_review", "gcp.firewall_review")),
    EvidenceRequirement("cloud.encryption_configuration", "Encryption configuration", True, 31,
                        sources=("aws.encryption_configuration", "gcp.encryption_configuration")),
    EvidenceRequirement("cloud.backup_configuration", "Backup configuration", True, 31,
                        sources=("aws.backup_configuration", "gcp.backup_configuration")),
    EvidenceRequirement("cloud.monitoring_configuration", "Security monitoring configuration", True, 31,
                        sources=("aws.monitoring_configuration", "gcp.monitoring_configuration")),
    EvidenceRequirement("k8s.security_configuration", "Kubernetes security configuration (RBAC, pod security, network policies)",
                        True, 31),
    EvidenceRequirement("devsecops.vulnerability_scan_summary", "Vulnerability scan results", True, 31),
    EvidenceRequirement("devsecops.pipeline_security", "CI/CD pipeline security review", True, 90),
    EvidenceRequirement("k8s.cluster_health_summary", "Kubernetes cluster health summary", True, 31),
    EvidenceRequirement("platform.risk_assessment", "Periodic risk assessment report", True, 95,
                        "Generated when a monthly executive report is produced."),
    EvidenceRequirement("manual.access_review", "Quarterly user access review record", False, 95,
                        "Upload the signed-off access review (who has access to AWS, GitHub/GitLab, production databases; changes made)."),
    EvidenceRequirement("manual.access_provisioning", "Access provisioning and de-provisioning procedure", False, 365,
                        "Joiner / mover / leaver procedure and a sample of completed tickets."),
    EvidenceRequirement("manual.incident_response_plan", "Incident response plan", False, 365,
                        "Approved plan with roles, severity levels, communication and post-incident review."),
    EvidenceRequirement("manual.incident_log", "Security incident log / triage records", False, 95,
                        "Record of security alerts triaged in the period, including 'no incidents' attestations."),
    EvidenceRequirement("manual.change_management_policy", "Change management policy", False, 365,
                        "Code review, approval and deployment policy; branch protection settings."),
    EvidenceRequirement("manual.backup_restore_test", "Backup restore test record", False, 365,
                        "Evidence of a successful restore test (date, system, result, RTO observed)."),
    EvidenceRequirement("manual.data_classification_policy", "Data classification policy", False, 365, ""),
    EvidenceRequirement("manual.data_retention_policy", "Data retention and disposal policy", False, 365, ""),
]}

CONTROLS: list[Control] = [
    Control("CC3.2", "Security", "Risk identification and assessment",
            "The entity identifies and analyses risks to the achievement of its objectives.",
            modules=("cspm", "devsecops"), evidence=("platform.risk_assessment",),
            guidance="Monthly CloudGuard executive reports provide a recurring technical risk assessment."),
    Control("CC6.1", "Security", "Logical access security and encryption",
            "Logical access security software, infrastructure and architectures protect information assets.",
            rule_patterns=("CG-AWS-IAM-001", "CG-AWS-IAM-002", "CG-AWS-IAM-003", "CG-AWS-IAM-004", "CG-AWS-IAM-006", "CG-AWS-IAM-009", "CG-TF-0*", "CG-TF-GCP-*", "CG-K8S-SEC-00*",
                           "CG-GCP-IAM-001", "CG-GCP-IAM-002", "CG-GCP-ORG-00*", "CG-GCP-GCE-004", "CG-GCP-GCE-005", "CG-GCP-GCE-007",
                           "CG-GCP-GKE-001", "CG-GCP-GKE-006", "CG-GCP-GKE-008"),
            modules=("cspm",), evidence=("cloud.iam_inventory", "cloud.mfa_configuration")),
    Control("CC6.2", "Security", "User registration and de-registration",
            "Users are registered, authorised and removed before access is granted or after it is no longer needed.",
            rule_patterns=("CG-AWS-IAM-005", "CG-GCP-IAM-004", "CG-GCP-IAM-006"), modules=("cspm",), evidence=("cloud.iam_inventory", "manual.access_provisioning")),
    Control("CC6.3", "Security", "Role-based, least-privilege access",
            "Access is authorised, modified or removed based on roles and the principle of least privilege.",
            rule_patterns=("CG-AWS-IAM-007", "CG-AWS-IAM-008", "CG-AWS-IAM-010", "CG-K8S-020", "CG-K8S-021", "CG-K8S-022", "CG-K8S-023",
                           "CG-GCP-IAM-003", "CG-GCP-IAM-005", "CG-GCP-GCS-002", "CG-GCP-GCE-002", "CG-GCP-GKE-004", "CG-GCP-GKE-007",
                           "CG-K8S-SEC-009", "CG-K8S-SEC-010", "CG-K8S-SEC-011", "CG-K8S-SEC-012"),
            modules=("cspm",), evidence=("manual.access_review", "cloud.iam_inventory", "k8s.security_configuration")),
    Control("CC6.6", "Security", "Boundary protection against external threats",
            "Logical access measures protect against threats from sources outside system boundaries.",
            rule_patterns=("CG-AWS-EC2-001", "CG-AWS-EC2-002", "CG-AWS-EC2-003", "CG-AWS-EC2-004", "CG-AWS-EC2-005", "CG-AWS-EC2-008",
                           "CG-AWS-S3-001", "CG-AWS-S3-002", "CG-AWS-RDS-001",
                           "CG-GCP-NET-00*", "CG-GCP-GCS-001", "CG-GCP-GCS-003", "CG-GCP-GCE-001", "CG-GCP-GCE-003", "CG-GCP-GCE-006",
                           "CG-GCP-SQL-001", "CG-GCP-SQL-002", "CG-GCP-GKE-002", "CG-GCP-GKE-003", "CG-GCP-GKE-005", "CG-K8S-SEC-007"),
            modules=("cspm",), evidence=("cloud.network_exposure_review",)),
    Control("CC6.7", "Security", "Protection of data in transit and at rest",
            "Transmission, movement and removal of information is restricted and protected.",
            rule_patterns=("CG-AWS-S3-003", "CG-AWS-EC2-006", "CG-AWS-EC2-007", "CG-AWS-RDS-002", "CG-AWS-LOG-003",
                           "CG-GCP-SQL-003", "CG-GCP-GKE-012"),
            modules=("cspm",), evidence=("cloud.encryption_configuration",)),
    Control("CC6.8", "Security", "Prevention of unauthorised or malicious software",
            "Controls prevent or detect the introduction of unauthorised or malicious software.",
            categories=("DEPENDENCIES", "CONTAINER_IMAGE", "DOCKERFILE"), modules=("devsecops",),
            evidence=("devsecops.vulnerability_scan_summary",)),
    Control("CC7.1", "Security", "Detection of configuration changes and vulnerabilities",
            "Detection and monitoring procedures identify configuration changes and new vulnerabilities.",
            rule_patterns=("CG-AWS-CFG-001", "CG-AWS-DRIFT-*", "CG-GCP-DRIFT-*", "CG-TF-DRIFT-*", "CG-K8S-OPS-018", "CG-GCP-SCC-*",
                           "CG-GCP-GKE-010", "CG-GCP-GKE-011"),
            categories=("DEPENDENCIES", "CONTAINER_IMAGE"), modules=("cspm", "devsecops"),
            evidence=("cloud.monitoring_configuration", "devsecops.vulnerability_scan_summary")),
    Control("CC7.2", "Security", "Monitoring of system components for anomalies",
            "System components are monitored for anomalies indicative of malicious acts and errors.",
            rule_patterns=("CG-AWS-LOG-001", "CG-AWS-LOG-002", "CG-AWS-GD-001", "CG-AWS-SH-001", "CG-AWS-MON-001", "CG-AWS-S3-005", "CG-K8S-OPS-015",
                           "CG-GCP-LOG-00*", "CG-GCP-GKE-009"),
            modules=("cspm",), evidence=("cloud.audit_logging_configuration", "cloud.monitoring_configuration")),
    Control("CC7.3", "Security", "Evaluation of security events",
            "Security events are evaluated to determine whether they are incidents.",
            rule_patterns=("CG-AWS-GD-001", "CG-GCP-SCC-*"), modules=("cspm",), evidence=("manual.incident_log",)),
    Control("CC7.4", "Security", "Incident response",
            "A defined incident response programme is used to respond to security incidents.",
            evidence=("manual.incident_response_plan",)),
    Control("CC8.1", "Security", "Change management",
            "Changes to infrastructure and software are authorised, designed, tested, approved and implemented.",
            rule_patterns=("CG-TF-DRIFT-*", "CG-K8S-OPS-012"), categories=("GITHUB_ACTIONS", "GITLAB_CI"),
            modules=("devsecops",), evidence=("devsecops.pipeline_security", "manual.change_management_policy")),
    Control("A1.1", "Availability", "Capacity management",
            "Current processing capacity and use are monitored to meet availability commitments.",
            rule_patterns=("CG-K8S-OPS-00*", "CG-K8S-OPS-013", "CG-AWS-MON-001"), modules=("cloudops",),
            evidence=("k8s.cluster_health_summary",)),
    Control("A1.2", "Availability", "Backup and recovery infrastructure",
            "Environmental protections, backup processes and recovery infrastructure support availability.",
            rule_patterns=("CG-AWS-BAK-001", "CG-AWS-RDS-003", "CG-AWS-RDS-004", "CG-AWS-RDS-005", "CG-AWS-S3-004",
                           "CG-K8S-OPS-009", "CG-K8S-OPS-010", "CG-K8S-OPS-016", "CG-K8S-OPS-017",
                           "CG-GCP-SQL-004", "CG-GCP-SQL-005", "CG-GCP-GCS-005"),
            modules=("cspm", "cloudops"), evidence=("cloud.backup_configuration",)),
    Control("A1.3", "Availability", "Recovery plan testing",
            "Recovery plan procedures supporting system recovery are tested.",
            rule_patterns=("CG-AWS-BAK-001",), modules=("cspm",), evidence=("manual.backup_restore_test",)),
    Control("C1.1", "Confidentiality", "Identification and protection of confidential information",
            "Confidential information is identified and protected.",
            rule_patterns=("CG-AWS-S3-001", "CG-AWS-S3-003", "CG-AWS-RDS-002", "CG-AWS-EC2-002", "CG-AWS-EC2-006", "CG-AWS-EC2-008",
                           "CG-TF-006", "CG-GCP-GCS-001", "CG-GCP-SQL-001", "CG-GCP-SQL-003", "CG-CI-001", "CG-CI-002", "CG-GHA-005", "SEMGREP-*secret*", "*secret*"),
            modules=("cspm", "devsecops"), evidence=("cloud.encryption_configuration", "manual.data_classification_policy")),
    Control("C1.2", "Confidentiality", "Disposal of confidential information",
            "Confidential information is disposed of to meet confidentiality objectives.",
            evidence=("manual.data_retention_policy",)),
]

CONTROL_INDEX = {c.id: c for c in CONTROLS}
