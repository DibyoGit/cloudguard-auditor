"""CSPM rules for Google Cloud. Pure functions over a project snapshot (see collector.py).

Rule ids (CG-GCP-*) are stable: they key compliance mappings, remediation history and triage.
References point to the CIS Google Cloud Platform Foundation Benchmark v3.0 where one exists.
Every rule only reads the snapshot; nothing here talks to Google Cloud.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.cloud.common import CloudFinding, Evaluation, Resource, age_days, as_list, config_hash
from app.models.enums import Severity

SCANNER = "cloudguard-gcp"
PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
PRIMITIVE_ROLES = {"roles/owner", "roles/editor"}
IMPERSONATION_ROLES = {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountKeyAdmin",
                       "roles/iam.workloadIdentityUser"}
ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM"}
DATA_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch",
              11211: "Memcached", 9042: "Cassandra"}
INTERNET = {"0.0.0.0/0", "::/0"}
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
SCC_SEVERITY = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}
KEY_MAX_AGE_DAYS = 90


def _f(rule_id, severity, title, category, *, resource=None, resource_type=None, region=None, description=None,
       remediation=None, evidence=None, compliance=None, is_public=False, reference_url=None, scanner=SCANNER) -> CloudFinding:
    return CloudFinding(
        rule_id=rule_id, scanner=scanner, severity=Severity(severity), title=title, category=category, description=description,
        resource=resource, remediation=remediation, evidence=evidence, compliance=compliance or [], resource_type=resource_type,
        region=region, is_public=is_public, reference_url=reference_url,
    )


class _Ctx:
    def __init__(self, snapshot: dict):
        self.s = snapshot
        self.project = str((snapshot.get("project") or {}).get("id") or "unknown")
        self.ev = Evaluation()
        self.now = datetime.now(UTC)

    def add(self, f: CloudFinding) -> None:
        self.ev.findings.append(f)

    def res(self, r: Resource) -> None:
        r.attributes["_hash"] = config_hash(r.attributes)
        self.ev.resources.append(r)

    def covered(self, service: str, value: Any) -> bool:
        if value is None:
            self.ev.coverage[service] = "not_assessed"
            return False
        self.ev.coverage.setdefault(service, "assessed")
        return True


def _is_user(member: str) -> bool:
    return member.startswith(("user:", "group:", "domain:"))


def _domain(member: str) -> str | None:
    if ":" not in member or "@" not in member:
        return None
    return member.split(":", 1)[1].rsplit("@", 1)[-1].lower()


# --- IAM ---------------------------------------------------------------------------------
def _iam(c: _Ctx) -> None:
    iam = c.s.get("iam")
    if not c.covered("iam", iam):
        return
    proj = f"projects/{c.project}"
    bindings = [b for b in as_list(iam.get("bindings")) if isinstance(b, dict)]
    for b in bindings:
        role, members = str(b.get("role") or ""), [str(m) for m in as_list(b.get("members"))]
        public = sorted(set(members) & PUBLIC_MEMBERS)
        if public:
            c.add(_f("CG-GCP-IAM-002", "CRITICAL", f"Project grants {role} to {', '.join(public)}", "GCP_IAM", resource=proj,
                     resource_type="GCP::ResourceManager::Project", is_public=True, evidence=f"{role}: {', '.join(public)}",
                     description="allUsers / allAuthenticatedUsers means anyone on the internet (or any Google account) holds this role on the project.",
                     remediation=f"Remove {', '.join(public)} from the binding of {role} (IAM & Admin > IAM).",
                     compliance=["CIS GCP 1.1", "SOC 2 CC6.1"]))
        if role in PRIMITIVE_ROLES:
            humans = [m for m in members if _is_user(m)]
            sas = [m for m in members if m.startswith("serviceAccount:")]
            if humans:
                c.add(_f("CG-GCP-IAM-001", "HIGH" if role == "roles/owner" else "MEDIUM",
                         f"Basic role {role} granted to {len(humans)} user(s) or group(s)", "GCP_IAM", resource=proj,
                         resource_type="GCP::ResourceManager::Project", evidence=", ".join(humans[:10]),
                         description="Basic (primitive) roles grant thousands of permissions across all services. They make least privilege and access reviews impossible.",
                         remediation="Replace Owner/Editor with predefined or custom roles scoped to the services each person needs; keep break-glass Owner access in a monitored group.",
                         compliance=["CIS GCP 1.5", "SOC 2 CC6.3"]))
            if sas:
                c.add(_f("CG-GCP-IAM-003", "HIGH", f"Service account(s) hold basic role {role}", "GCP_IAM", resource=proj,
                         resource_type="GCP::ResourceManager::Project", evidence=", ".join(s.split(":", 1)[1] for s in sas[:10]),
                         description="Workloads running as these service accounts can modify the whole project. The default Compute Engine service account receives Editor automatically.",
                         remediation="Grant service accounts only the predefined roles their workload needs, remove Editor from the default compute service account and enforce iam.automaticIamGrantsForDefaultServiceAccounts.",
                         compliance=["CIS GCP 1.5", "SOC 2 CC6.3"]))
        if role in IMPERSONATION_ROLES and not b.get("conditional"):
            humans = [m for m in members if _is_user(m)]
            if humans:
                c.add(_f("CG-GCP-IAM-005", "MEDIUM", f"{role} granted at project level to {len(humans)} user(s) or group(s)", "GCP_IAM",
                         resource=proj, resource_type="GCP::ResourceManager::Project", evidence=", ".join(humans[:10]),
                         description="Project-level Service Account User / Token Creator lets these principals act as every service account in the project, including privileged ones (privilege escalation).",
                         remediation="Grant the role on the specific service account that is needed, not on the project.",
                         compliance=["CIS GCP 1.6", "SOC 2 CC6.3"]))
    pol = c.s.get("org_policies") or {}
    allowed_domains = [str(v).lower() for v in (pol.get("iam.allowedPolicyMemberDomains") or {}).get("allowed_values") or []]
    consumer = sorted({m for b in bindings for m in as_list(b.get("members")) if _domain(str(m)) in ("gmail.com", "googlemail.com")})
    if consumer:
        c.add(_f("CG-GCP-IAM-006", "MEDIUM", f"{len(consumer)} consumer Google account(s) have access to the project", "GCP_IAM",
                 resource=proj, resource_type="GCP::ResourceManager::Project", evidence=", ".join(consumer[:10]),
                 description="Personal Gmail accounts are outside your identity provider: you cannot enforce MFA, device policy or offboarding on them.",
                 remediation="Use corporate identities (Cloud Identity / Workspace) and enforce iam.allowedPolicyMemberDomains.",
                 compliance=["CIS GCP 1.1", "SOC 2 CC6.2"]))

    sas = c.s.get("service_accounts")
    if c.covered("iam_service_accounts", sas):
        for sa in as_list(sas):
            if not isinstance(sa, dict):
                continue
            email = str(sa.get("email") or "")
            c.res(Resource("GCP::IAM::ServiceAccount", f"{c.project}/serviceAccounts/{email}", email, None, False,
                           {"disabled": sa.get("disabled"), "user_managed_keys": len(as_list(sa.get("keys")))}))
            for k in as_list(sa.get("keys")):
                if not isinstance(k, dict) or k.get("disabled"):
                    continue
                age = age_days(k.get("created"), c.now)
                old = age is not None and age > KEY_MAX_AGE_DAYS
                c.add(_f("CG-GCP-IAM-004", "HIGH" if old else "MEDIUM",
                         f"Service account {email} has a user-managed key" + (f" created {age} days ago" if age is not None else ""),
                         "GCP_IAM", resource=f"{email}/keys/...{k.get('id_suffix', '')}", resource_type="GCP::IAM::ServiceAccountKey",
                         description="Downloaded service-account keys are long-lived bearer credentials that are often leaked in repositories, laptops and CI variables.",
                         remediation="Use workload identity (GKE), attached service accounts, or workload identity federation for CI; delete the key and enforce iam.disableServiceAccountKeyCreation.",
                         compliance=["CIS GCP 1.4", "CIS GCP 1.7", "SOC 2 CC6.1"]))
    c.ev.evidence.append({"key": "gcp.iam_inventory", "title": "GCP IAM access inventory", "content": {
        "project": c.project,
        "bindings": [{"role": b.get("role"), "members": len(as_list(b.get("members")))} for b in bindings],
        "basic_role_members": sorted({m for b in bindings if b.get("role") in PRIMITIVE_ROLES for m in as_list(b.get("members"))})[:200],
        "service_accounts": len(as_list(sas)) if sas is not None else None,
        "user_managed_keys": sum(len(as_list(s.get("keys"))) for s in as_list(sas) if isinstance(s, dict)) if sas is not None else None,
        "allowed_member_domains": allowed_domains or None,
    }})


# --- organisation policies ---------------------------------------------------------------
ORG_RULES = [
    ("CG-GCP-ORG-001", "iam.disableServiceAccountKeyCreation", "MEDIUM", "Service account key creation is not blocked",
     "Enforce the iam.disableServiceAccountKeyCreation constraint at organisation or folder level; use workload identity instead of keys.", "CIS GCP 1.4"),
    ("CG-GCP-ORG-002", "storage.publicAccessPrevention", "MEDIUM", "Public access prevention is not enforced for Cloud Storage",
     "Enforce storage.publicAccessPrevention so no bucket can be made public by mistake.", "CIS GCP 5.1"),
    ("CG-GCP-ORG-003", "storage.uniformBucketLevelAccess", "LOW", "Uniform bucket-level access is not enforced",
     "Enforce storage.uniformBucketLevelAccess so object ACLs cannot bypass IAM.", "CIS GCP 5.2"),
    ("CG-GCP-ORG-004", "compute.requireOsLogin", "LOW", "OS Login is not required for VMs",
     "Enforce compute.requireOsLogin so SSH access is controlled through IAM and audited.", "CIS GCP 4.4"),
    ("CG-GCP-ORG-006", "sql.restrictPublicIp", "LOW", "Public IPs on Cloud SQL are not restricted",
     "Enforce sql.restrictPublicIp; connect through private IP or the Cloud SQL Auth Proxy.", "CIS GCP 6.6"),
    ("CG-GCP-ORG-007", "iam.automaticIamGrantsForDefaultServiceAccounts", "LOW", "Default service accounts receive Editor automatically",
     "Enforce iam.automaticIamGrantsForDefaultServiceAccounts so new default service accounts are not granted Editor.", "CIS GCP 4.1"),
]


def _org(c: _Ctx) -> None:
    pol = c.s.get("org_policies")
    if not c.covered("org_policy", pol):
        return
    res = f"projects/{c.project}"
    for rule_id, constraint, sev, title, fix, cis in ORG_RULES:
        p = pol.get(constraint)
        if p is None:
            continue
        if not p.get("enforced"):
            c.add(_f(rule_id, sev, title, "GCP_ORG_POLICY", resource=f"{res}/policies/{constraint}", resource_type="GCP::OrgPolicy::Policy",
                     description=f"The effective organisation policy for {constraint} on this project does not enforce it.",
                     remediation=fix, compliance=[cis, "SOC 2 CC6.1"]))
    dom = pol.get("iam.allowedPolicyMemberDomains")
    if dom is not None and (not dom.get("set") or dom.get("allow_all")):
        c.add(_f("CG-GCP-ORG-005", "MEDIUM", "IAM members are not restricted to your organisation's domains", "GCP_ORG_POLICY",
                 resource=f"{res}/policies/iam.allowedPolicyMemberDomains", resource_type="GCP::OrgPolicy::Policy",
                 description="Without domain-restricted sharing anyone can grant access to external or personal Google accounts.",
                 remediation="Set iam.allowedPolicyMemberDomains to your Cloud Identity / Workspace customer ID(s).",
                 compliance=["CIS GCP 1.1", "SOC 2 CC6.2"]))
    ext = pol.get("compute.vmExternalIpAccess")
    if ext is not None and (not ext.get("set") or ext.get("allow_all")):
        c.add(_f("CG-GCP-ORG-008", "LOW", "Any VM may get an external IP address", "GCP_ORG_POLICY",
                 resource=f"{res}/policies/compute.vmExternalIpAccess", resource_type="GCP::OrgPolicy::Policy",
                 description="Without compute.vmExternalIpAccess, any VM can be exposed to the internet directly.",
                 remediation="Set compute.vmExternalIpAccess to deny all, with an explicit allow-list for bastions or load-balanced VMs.",
                 compliance=["SOC 2 CC6.6"]))


# --- Cloud Storage -------------------------------------------------------------------------
def _storage(c: _Ctx) -> None:
    buckets = c.s.get("buckets")
    if not c.covered("storage", buckets):
        return
    no_cmek = []
    for b in as_list(buckets):
        if not isinstance(b, dict):
            continue
        name = str(b.get("name"))
        res = f"gs://{name}"
        loc = str(b.get("location") or "").lower() or None
        public = sorted({m for bd in as_list(b.get("iam_bindings")) if isinstance(bd, dict)
                         for m in as_list(bd.get("members")) if m in PUBLIC_MEMBERS})
        prevented = b.get("public_access_prevention") == "enforced"
        is_public = bool(public) and not prevented
        c.res(Resource("GCP::Storage::Bucket", res, name, loc, is_public, {
            "uniform_access": b.get("uniform_access"), "public_access_prevention": b.get("public_access_prevention"),
            "public_members": public, "cmek": b.get("cmek"), "versioning": b.get("versioning")}))
        if is_public:
            c.add(_f("CG-GCP-GCS-001", "CRITICAL", f"Bucket {name} is publicly accessible", "GCP_STORAGE", resource=res,
                     resource_type="GCP::Storage::Bucket", region=loc, is_public=True, evidence=f"IAM members: {', '.join(public)}",
                     description="Anyone on the internet can read (or write, depending on the role) objects in this bucket.",
                     remediation="Remove allUsers/allAuthenticatedUsers from the bucket IAM policy and set public access prevention to enforced. Use signed URLs or a CDN for public content.",
                     compliance=["CIS GCP 5.1", "SOC 2 CC6.1", "SOC 2 C1.1"]))
        if b.get("iam_bindings") is None:
            c.ev.coverage["storage_iam"] = "not_assessed"
        if not b.get("uniform_access"):
            c.add(_f("CG-GCP-GCS-002", "MEDIUM", f"Bucket {name} uses fine-grained (ACL) access", "GCP_STORAGE", resource=res,
                     resource_type="GCP::Storage::Bucket", region=loc,
                     description="Object ACLs can grant access that does not appear in IAM, which makes reviews unreliable.",
                     remediation="Enable uniform bucket-level access (Permissions > Access control).",
                     compliance=["CIS GCP 5.2", "SOC 2 CC6.1"]))
        if not prevented and not public:
            c.add(_f("CG-GCP-GCS-003", "LOW", f"Public access prevention is not enforced on bucket {name}", "GCP_STORAGE", resource=res,
                     resource_type="GCP::Storage::Bucket", region=loc,
                     description="The bucket is not public today, but nothing prevents it from being made public by a single IAM change.",
                     remediation="Set publicAccessPrevention to enforced on the bucket or through the storage.publicAccessPrevention constraint.",
                     compliance=["CIS GCP 5.1", "SOC 2 CC6.1"]))
        if not b.get("versioning") and not b.get("retention_days"):
            c.add(_f("CG-GCP-GCS-005", "LOW", f"Bucket {name} has neither versioning nor a retention policy", "GCP_STORAGE", resource=res,
                     resource_type="GCP::Storage::Bucket", region=loc,
                     description="Deleted or overwritten objects cannot be recovered.",
                     remediation="Enable object versioning (with a lifecycle rule for old versions) or soft delete / a retention policy for important data.",
                     compliance=["SOC 2 A1.2"]))
        if not b.get("cmek"):
            no_cmek.append(name)
    c.ev.evidence.append({"key": "gcp.encryption_configuration", "title": "GCP encryption configuration", "content": {
        "project": c.project, "buckets": len(as_list(buckets)), "buckets_with_cmek": len(as_list(buckets)) - len(no_cmek),
        "note": "Google Cloud encrypts all data at rest by default (Google-managed keys); CMEK is listed for information.",
        "sql_ssl_required": [s.get("name") for s in as_list(c.s.get("sql_instances")) if isinstance(s, dict) and s.get("require_ssl")],
        "gke_secrets_encryption": [k.get("name") for k in as_list(c.s.get("gke_clusters")) if isinstance(k, dict) and k.get("secrets_encryption")],
    }})


# --- VPC -----------------------------------------------------------------------------------
def _ports(spec: list) -> set[int] | None:
    """Returns the ports a rule opens; None means all ports."""
    out: set[int] = set()
    for p in spec or []:
        p = str(p)
        if "-" in p:
            lo, hi = p.split("-", 1)
            if lo.isdigit() and hi.isdigit():
                if int(hi) - int(lo) > 1000:
                    return None
                out.update(range(int(lo), int(hi) + 1))
        elif p.isdigit():
            out.add(int(p))
    return out


def _network(c: _Ctx) -> None:
    fws = c.s.get("firewalls")
    if c.covered("vpc_firewall", fws):
        for fw in as_list(fws):
            if not isinstance(fw, dict) or fw.get("disabled") or fw.get("direction", "INGRESS") != "INGRESS":
                continue
            name = str(fw.get("name"))
            res = f"projects/{c.project}/global/firewalls/{name}"
            open_world = bool(set(as_list(fw.get("source_ranges"))) & INTERNET)
            c.res(Resource("GCP::Compute::Firewall", res, name, "global", open_world, {
                "network": fw.get("network"), "source_ranges": sorted(as_list(fw.get("source_ranges"))),
                "allowed": fw.get("allowed"), "targets": sorted(as_list(fw.get("target_tags")) + as_list(fw.get("target_service_accounts")))}))
            if not open_world:
                continue
            for a in as_list(fw.get("allowed")):
                proto = str(a.get("protocol") or "").lower()
                ports = _ports(a.get("ports")) if a.get("ports") else None
                if proto == "all" or (proto in ("tcp", "udp") and ports is None):
                    c.add(_f("CG-GCP-NET-003", "CRITICAL", f"Firewall rule {name} allows all {proto.upper()} traffic from the internet",
                             "GCP_NETWORK", resource=res, resource_type="GCP::Compute::Firewall", is_public=True,
                             evidence=f"sourceRanges={fw.get('source_ranges')} allowed={a}",
                             description="Every service listening on the target instances is reachable from anywhere.",
                             remediation="Restrict sourceRanges to known networks or a load balancer, and open only the required ports.",
                             compliance=["CIS GCP 3.6", "CIS GCP 3.7", "SOC 2 CC6.6"]))
                    break
                if proto not in ("tcp", "udp"):
                    continue
                for port, svc in ADMIN_PORTS.items():
                    if port in ports:
                        c.add(_f("CG-GCP-NET-001", "HIGH", f"Firewall rule {name} exposes {svc} ({port}) to the internet", "GCP_NETWORK",
                                 resource=res, resource_type="GCP::Compute::Firewall", is_public=True, evidence=f"sourceRanges={fw.get('source_ranges')}",
                                 description="Remote administration ports open to 0.0.0.0/0 are scanned and brute-forced continuously.",
                                 remediation="Use Identity-Aware Proxy TCP forwarding (source 35.235.240.0/20) or a VPN instead of opening SSH/RDP to the internet.",
                                 compliance=["CIS GCP 3.6" if port == 22 else "CIS GCP 3.7", "SOC 2 CC6.6"]))
                for port, svc in DATA_PORTS.items():
                    if port in ports:
                        c.add(_f("CG-GCP-NET-002", "HIGH", f"Firewall rule {name} exposes {svc} ({port}) to the internet", "GCP_NETWORK",
                                 resource=res, resource_type="GCP::Compute::Firewall", is_public=True, evidence=f"sourceRanges={fw.get('source_ranges')}",
                                 description="Databases and caches must not be reachable from the internet.",
                                 remediation="Remove the internet source range; reach the service through private networking.",
                                 compliance=["SOC 2 CC6.6"]))
    nets = c.s.get("networks")
    if c.covered("vpc_networks", nets):
        for n in as_list(nets):
            if isinstance(n, dict) and n.get("name") == "default":
                c.add(_f("CG-GCP-NET-004", "LOW", "The default VPC network exists", "GCP_NETWORK",
                         resource=f"projects/{c.project}/global/networks/default", resource_type="GCP::Compute::Network",
                         description="The default network comes with permissive pre-populated firewall rules (SSH, RDP, ICMP from anywhere).",
                         remediation="Create purpose-built VPCs, migrate workloads and delete the default network; enforce compute.skipDefaultNetworkCreation.",
                         compliance=["CIS GCP 3.1", "SOC 2 CC6.6"]))
    subnets = c.s.get("subnetworks")
    if c.covered("vpc_flow_logs", subnets):
        no_logs = [s for s in as_list(subnets) if isinstance(s, dict) and not s.get("flow_logs")]
        if no_logs:
            c.add(_f("CG-GCP-NET-005", "LOW", f"{len(no_logs)} subnet(s) without VPC flow logs", "GCP_NETWORK",
                     resource=f"projects/{c.project}/subnetworks", resource_type="GCP::Compute::Subnetwork",
                     evidence=", ".join(f"{s.get('region')}/{s.get('name')}" for s in no_logs[:15]),
                     description="Without flow logs you cannot investigate suspicious network connections after an incident.",
                     remediation="Enable flow logs on subnets that carry production traffic (sampling 0.5 is a common cost/visibility balance).",
                     compliance=["CIS GCP 3.8", "SOC 2 CC7.2"]))
    c.ev.evidence.append({"key": "gcp.firewall_review", "title": "GCP firewall rule review", "content": {
        "project": c.project,
        "ingress_rules": [{"name": f.get("name"), "source_ranges": f.get("source_ranges"), "allowed": f.get("allowed")}
                          for f in as_list(fws) if isinstance(f, dict) and f.get("direction", "INGRESS") == "INGRESS" and not f.get("disabled")][:200],
    }})


# --- Logging and monitoring -----------------------------------------------------------------
def _logging(c: _Ctx) -> None:
    iam = c.s.get("iam")
    if iam is not None:
        configs = [a for a in as_list(iam.get("audit_configs")) if isinstance(a, dict)]
        allsvc = next((a for a in configs if a.get("service") == "allServices"), None)
        types = set(as_list((allsvc or {}).get("log_types")))
        c.ev.coverage["audit_logs"] = "assessed"
        if not {"DATA_READ", "DATA_WRITE"} <= types:
            c.add(_f("CG-GCP-LOG-001", "MEDIUM", "Data Access audit logs are not enabled for all services", "GCP_LOGGING",
                     resource=f"projects/{c.project}/auditConfigs", resource_type="GCP::Logging::AuditConfig",
                     evidence=f"allServices log types: {sorted(types) or 'none'}",
                     description="Admin Activity logs are always on, but without Data Access logs you cannot tell who read or changed data (e.g. downloaded objects, queried databases).",
                     remediation="Enable DATA_READ and DATA_WRITE (and ADMIN_READ) for allServices in IAM & Admin > Audit Logs, excluding only noisy services deliberately.",
                     compliance=["CIS GCP 2.1", "SOC 2 CC7.2"]))
        exempt = sorted({m for a in configs for m in as_list(a.get("exempted"))})
        if exempt:
            c.add(_f("CG-GCP-LOG-003", "LOW", f"{len(exempt)} principal(s) are exempted from audit logging", "GCP_LOGGING",
                     resource=f"projects/{c.project}/auditConfigs", resource_type="GCP::Logging::AuditConfig", evidence=", ".join(exempt[:10]),
                     description="Activity of exempted principals is not recorded in Data Access logs.",
                     remediation="Remove the exemptions unless they are documented and approved.", compliance=["CIS GCP 2.1", "SOC 2 CC7.2"]))
    else:
        c.ev.coverage["audit_logs"] = "not_assessed"
    sinks = c.s.get("log_sinks")
    if c.covered("log_sinks", sinks):
        enabled = [s for s in as_list(sinks) if isinstance(s, dict) and not s.get("disabled")
                   and not str(s.get("name", "")).startswith("_")]
        if not enabled:
            c.add(_f("CG-GCP-LOG-002", "LOW", "Logs are not exported to a long-term sink", "GCP_LOGGING",
                     resource=f"projects/{c.project}/sinks", resource_type="GCP::Logging::Sink",
                     description="The default _Default bucket keeps logs for 30 days; audit evidence and incident investigations usually need a year.",
                     remediation="Create an aggregated sink (organisation or folder) to a locked log bucket, BigQuery or Cloud Storage with retention.",
                     compliance=["CIS GCP 2.2", "SOC 2 CC7.2"]))
    scc = c.s.get("scc_findings")
    if c.covered("security_command_center", scc):
        for f in as_list(scc):
            if not isinstance(f, dict) or not f.get("category"):
                continue
            sev = SCC_SEVERITY.get(str(f.get("severity") or "").upper(), "MEDIUM")
            cat = str(f.get("category"))
            c.add(_f(f"CG-GCP-SCC-{cat.upper()[:60]}", sev, f"Security Command Center: {cat.replace('_', ' ').lower()}", "GCP_SCC",
                     resource=str(f.get("resource") or f"projects/{c.project}")[:500], resource_type="GCP::SecurityCenter::Finding",
                     reference_url=f.get("url") if str(f.get("url") or "").startswith("https://") else None,
                     description=f"Active {f.get('finding_class') or 'finding'} reported by Security Command Center (imported as-is).",
                     remediation="Follow the remediation in the Security Command Center finding and mark it resolved there.",
                     compliance=["SOC 2 CC7.1"], scanner="gcp-security-command-center"))
    c.ev.evidence.append({"key": "gcp.audit_logging_configuration", "title": "GCP audit logging configuration", "content": {
        "project": c.project, "audit_configs": (iam or {}).get("audit_configs"),
        "sinks": [{"name": s.get("name"), "destination": s.get("destination"), "disabled": s.get("disabled")} for s in as_list(sinks) if isinstance(s, dict)],
    }})
    c.ev.evidence.append({"key": "gcp.monitoring_configuration", "title": "GCP security monitoring configuration", "content": {
        "project": c.project, "security_command_center": "visible" if scc is not None else "not visible (not activated or no permission)",
        "active_scc_findings": len(as_list(scc)) if scc is not None else None,
        "gke_logging": {k.get("name"): k.get("logging") for k in as_list(c.s.get("gke_clusters")) if isinstance(k, dict)},
    }})


# --- Compute Engine --------------------------------------------------------------------------
def _compute(c: _Ctx) -> None:
    vms = c.s.get("instances")
    if not c.covered("compute", vms):
        return
    cp = c.s.get("compute_project") or {}
    pmeta = cp.get("metadata") or {}
    default_sa = str(cp.get("default_service_account") or "")
    project_oslogin = pmeta.get("enable-oslogin") == "true"
    for vm in as_list(vms):
        if not isinstance(vm, dict) or vm.get("status") == "TERMINATED":
            continue
        name, zone = str(vm.get("name")), vm.get("zone")
        res = f"projects/{c.project}/zones/{zone}/instances/{name}"
        meta = vm.get("metadata") or {}
        c.res(Resource("GCP::Compute::Instance", res, name, zone, bool(vm.get("external_ip")), {
            "external_ip": vm.get("external_ip"), "service_accounts": [s.get("email") for s in as_list(vm.get("service_accounts"))],
            "secure_boot": vm.get("secure_boot"), "metadata": meta, "can_ip_forward": vm.get("can_ip_forward")}))
        if vm.get("external_ip"):
            c.add(_f("CG-GCP-GCE-001", "MEDIUM", f"VM {name} has an external IP address", "GCP_COMPUTE", resource=res,
                     resource_type="GCP::Compute::Instance", region=zone, is_public=True,
                     description="Instances with public IPs are directly reachable if a firewall rule allows it; most workloads should sit behind a load balancer or NAT.",
                     remediation="Remove the access config and use Cloud NAT for egress and IAP / a load balancer for ingress.",
                     compliance=["CIS GCP 4.9", "SOC 2 CC6.6"]))
        for sa in as_list(vm.get("service_accounts")):
            email, scopes = str(sa.get("email") or ""), as_list(sa.get("scopes"))
            if (email == default_sa or email.endswith("-compute@developer.gserviceaccount.com")) and CLOUD_PLATFORM_SCOPE in scopes:
                c.add(_f("CG-GCP-GCE-002", "HIGH", f"VM {name} runs as the default service account with full API access", "GCP_COMPUTE",
                         resource=res, resource_type="GCP::Compute::Instance", region=zone, evidence=email,
                         description="The default compute service account usually holds Editor; with the cloud-platform scope any process on the VM can modify the project.",
                         remediation="Attach a dedicated least-privilege service account to the VM.",
                         compliance=["CIS GCP 4.1", "CIS GCP 4.2", "SOC 2 CC6.3"]))
        if meta.get("serial-port-enable") in ("true", "1"):
            c.add(_f("CG-GCP-GCE-003", "MEDIUM", f"Interactive serial console is enabled on VM {name}", "GCP_COMPUTE", resource=res,
                     resource_type="GCP::Compute::Instance", region=zone,
                     description="The serial console accepts connections from any IP and bypasses firewall rules.",
                     remediation="Set metadata serial-port-enable=false (or enforce compute.disableSerialPortAccess).",
                     compliance=["CIS GCP 4.5", "SOC 2 CC6.6"]))
        if not vm.get("secure_boot"):
            c.add(_f("CG-GCP-GCE-004", "LOW", f"Shielded VM secure boot is disabled on {name}", "GCP_COMPUTE", resource=res,
                     resource_type="GCP::Compute::Instance", region=zone,
                     description="Secure boot protects against boot-level and kernel rootkits.",
                     remediation="Enable Secure Boot, vTPM and integrity monitoring (requires a Shielded VM image; stop the VM to change).",
                     compliance=["CIS GCP 4.8", "SOC 2 CC6.8"]))
        vm_oslogin = meta.get("enable-oslogin")
        if not (vm_oslogin == "true" or (project_oslogin and vm_oslogin != "false")):
            c.add(_f("CG-GCP-GCE-005", "MEDIUM", f"OS Login is not enabled for VM {name}", "GCP_COMPUTE", resource=res,
                     resource_type="GCP::Compute::Instance", region=zone,
                     description="Without OS Login, SSH keys in metadata grant access outside IAM and are not revoked when people leave.",
                     remediation="Set enable-oslogin=TRUE in project metadata (and remove instance-level overrides).",
                     compliance=["CIS GCP 4.4", "SOC 2 CC6.2"]))
        if vm.get("can_ip_forward"):
            c.add(_f("CG-GCP-GCE-006", "LOW", f"IP forwarding is enabled on VM {name}", "GCP_COMPUTE", resource=res,
                     resource_type="GCP::Compute::Instance", region=zone,
                     description="IP forwarding lets the VM route traffic for other addresses; only NAT or appliance VMs need it.",
                     remediation="Recreate the VM without canIpForward unless it is a network appliance.", compliance=["CIS GCP 4.6"]))
        if not (vm_oslogin == "true" or project_oslogin) and meta.get("block-project-ssh-keys") != "true" and pmeta.get("block-project-ssh-keys") != "true":
            c.add(_f("CG-GCP-GCE-007", "LOW", f"Project-wide SSH keys are accepted by VM {name}", "GCP_COMPUTE", resource=res,
                     resource_type="GCP::Compute::Instance", region=zone,
                     description="A single project-wide SSH key gives access to every VM in the project.",
                     remediation="Enable OS Login, or set block-project-ssh-keys=true on instances.", compliance=["CIS GCP 4.3"]))


# --- Cloud SQL -------------------------------------------------------------------------------
def _sql(c: _Ctx) -> None:
    dbs = c.s.get("sql_instances")
    if not c.covered("cloudsql", dbs):
        return
    for d in as_list(dbs):
        if not isinstance(d, dict):
            continue
        name, region = str(d.get("name")), d.get("region")
        res = f"projects/{c.project}/instances/{name}"
        world = [n for n in as_list(d.get("authorized_networks")) if n in INTERNET]
        public = bool(d.get("public_ip"))
        c.res(Resource("GCP::SQL::Instance", res, name, region, public and bool(world), {
            "public_ip": public, "authorized_networks": as_list(d.get("authorized_networks")), "require_ssl": d.get("require_ssl"),
            "backups": d.get("backups"), "availability": d.get("availability")}))
        if public and world:
            c.add(_f("CG-GCP-SQL-001", "CRITICAL", f"Cloud SQL instance {name} accepts connections from any IP", "GCP_DATABASE",
                     resource=res, resource_type="GCP::SQL::Instance", region=region, is_public=True, evidence="authorizedNetworks contains 0.0.0.0/0",
                     description="The database is reachable from the whole internet; only the password protects it.",
                     remediation="Remove 0.0.0.0/0 from authorised networks; use private IP or the Cloud SQL Auth Proxy.",
                     compliance=["CIS GCP 6.5", "SOC 2 CC6.6"]))
        elif public:
            c.add(_f("CG-GCP-SQL-002", "MEDIUM", f"Cloud SQL instance {name} has a public IP address", "GCP_DATABASE",
                     resource=res, resource_type="GCP::SQL::Instance", region=region,
                     description="A public IP increases exposure even with restricted authorised networks.",
                     remediation="Use private IP (Private Service Access) and disable the public IP.", compliance=["CIS GCP 6.6", "SOC 2 CC6.6"]))
        if not d.get("require_ssl"):
            c.add(_f("CG-GCP-SQL-003", "MEDIUM", f"Cloud SQL instance {name} accepts unencrypted connections", "GCP_DATABASE",
                     resource=res, resource_type="GCP::SQL::Instance", region=region,
                     description="Credentials and data can travel in clear text between clients and the database.",
                     remediation="Set SSL mode to ENCRYPTED_ONLY (or require trusted client certificates).",
                     compliance=["CIS GCP 6.4", "SOC 2 CC6.7"]))
        if not d.get("backups"):
            c.add(_f("CG-GCP-SQL-004", "HIGH", f"Automated backups are disabled on Cloud SQL instance {name}", "GCP_DATABASE",
                     resource=res, resource_type="GCP::SQL::Instance", region=region,
                     description="Without automated backups, data loss from an incident or operator error cannot be recovered.",
                     remediation="Enable automated backups and point-in-time recovery, and test a restore.",
                     compliance=["CIS GCP 6.7", "SOC 2 A1.2"]))
        if d.get("availability") != "REGIONAL" and "prod" in name.lower():
            c.add(_f("CG-GCP-SQL-005", "LOW", f"Production Cloud SQL instance {name} is not highly available", "GCP_DATABASE",
                     resource=res, resource_type="GCP::SQL::Instance", region=region,
                     description="A zonal instance is unavailable during a zone outage or maintenance failover.",
                     remediation="Switch availability type to REGIONAL (high availability).", compliance=["SOC 2 A1.2"]))
    c.ev.evidence.append({"key": "gcp.backup_configuration", "title": "GCP backup configuration", "content": {
        "project": c.project,
        "cloud_sql": [{"name": d.get("name"), "backups": d.get("backups"), "pitr": d.get("pitr"), "availability": d.get("availability")}
                      for d in as_list(dbs) if isinstance(d, dict)],
        "buckets_versioned": [b.get("name") for b in as_list(c.s.get("buckets")) if isinstance(b, dict) and b.get("versioning")],
    }})


# --- GKE -------------------------------------------------------------------------------------
def _gke(c: _Ctx) -> None:
    clusters = c.s.get("gke_clusters")
    if not c.covered("gke", clusters):
        return
    for k in as_list(clusters):
        if not isinstance(k, dict):
            continue
        name, loc = str(k.get("name")), k.get("location")
        res = f"projects/{c.project}/locations/{loc}/clusters/{name}"
        public_cp = not k.get("private_endpoint") and not k.get("master_authorized_networks")
        c.res(Resource("GCP::Container::Cluster", res, name, loc, public_cp, {
            k2: k.get(k2) for k2 in ("version", "legacy_abac", "private_nodes", "private_endpoint", "master_authorized_networks",
                                     "workload_identity", "network_policy", "shielded_nodes", "release_channel")}))

        def add(rule, sev, title, desc, fix, cis, soc="SOC 2 CC6.1", public=False, name=name, res=res, loc=loc):
            c.add(_f(rule, sev, f"GKE cluster {name}: {title}", "GCP_GKE", resource=res, resource_type="GCP::Container::Cluster",
                     region=loc, is_public=public, description=desc, remediation=fix, compliance=[x for x in (cis, soc) if x]))

        if k.get("legacy_abac"):
            add("CG-GCP-GKE-001", "HIGH", "legacy ABAC authorisation is enabled",
                "Legacy ABAC grants broad permissions that bypass Kubernetes RBAC.", "Disable legacy authorisation (gcloud container clusters update --no-enable-legacy-authorization).",
                "CIS GKE 5.8.3", "SOC 2 CC6.3")
        if public_cp:
            add("CG-GCP-GKE-002", "HIGH", "control plane is reachable from the internet without authorised networks",
                "The Kubernetes API endpoint accepts connections from any IP; only authentication protects it.",
                "Enable master authorised networks with your office/VPN/CI ranges, or a private endpoint.", "CIS GKE 5.6.3", "SOC 2 CC6.6", True)
        if not k.get("private_nodes"):
            add("CG-GCP-GKE-003", "MEDIUM", "nodes have public IP addresses",
                "Nodes with public IPs are exposed to the internet and NodePort services.", "Use a private cluster (private nodes) with Cloud NAT for egress.",
                "CIS GKE 5.6.5", "SOC 2 CC6.6")
        if not k.get("workload_identity"):
            add("CG-GCP-GKE-004", "MEDIUM", "Workload Identity is disabled",
                "Pods fall back to the node's service account (often the default compute account) or to exported keys.",
                "Enable Workload Identity and map Kubernetes service accounts to dedicated Google service accounts.", "CIS GKE 5.2.2", "SOC 2 CC6.3")
        if not k.get("network_policy"):
            add("CG-GCP-GKE-005", "MEDIUM", "network policy enforcement is disabled",
                "Without enforcement, NetworkPolicy objects have no effect and every pod can reach every other pod.",
                "Enable Dataplane V2 (or Calico network policy) and add default-deny policies per namespace.", "CIS GKE 5.6.7", "SOC 2 CC6.6")
        if not k.get("shielded_nodes"):
            add("CG-GCP-GKE-006", "LOW", "Shielded GKE nodes are disabled",
                "Shielded nodes protect against node impersonation and boot-level tampering.", "Enable Shielded GKE Nodes.", "CIS GKE 5.5.5", "SOC 2 CC6.8")
        if not (k.get("logging") and k.get("monitoring")):
            add("CG-GCP-GKE-009", "MEDIUM", "Cloud Logging or Monitoring is disabled",
                "Control plane and workload logs are needed to detect and investigate incidents.",
                "Enable Cloud Logging and Cloud Monitoring for system and workload components.", "CIS GKE 5.7.1", "SOC 2 CC7.2")
        if not k.get("release_channel") or k.get("release_channel") == "UNSPECIFIED":
            add("CG-GCP-GKE-011", "LOW", "no release channel is configured",
                "Without a release channel, security patches for the control plane and nodes may be applied late.",
                "Enrol the cluster in the REGULAR or STABLE release channel.", "CIS GKE 5.5.4", "SOC 2 CC7.1")
        if not k.get("secrets_encryption"):
            add("CG-GCP-GKE-012", "LOW", "application-layer secrets encryption is disabled",
                "Kubernetes Secrets are only protected by Google's default storage encryption, without your own KMS key.",
                "Enable application-layer secrets encryption with a Cloud KMS key.", "CIS GKE 5.3.1", "SOC 2 CC6.1")
        if k.get("client_certificate"):
            add("CG-GCP-GKE-008", "MEDIUM", "a legacy client certificate is issued",
                "Client certificates cannot be revoked and grant cluster access outside IAM.",
                "Recreate the cluster without client certificate issuance; use IAM / Google groups for authentication.", "CIS GKE 5.8.2", "SOC 2 CC6.1")
        for np in as_list(k.get("node_pools")):
            if not isinstance(np, dict):
                continue
            pname = np.get("name")
            if np.get("service_account") in (None, "", "default") or str(np.get("service_account")).endswith("-compute@developer.gserviceaccount.com"):
                add("CG-GCP-GKE-007", "MEDIUM", f"node pool {pname} uses the default compute service account",
                    "The default account usually holds Editor on the project; any pod that can reach node metadata inherits it.",
                    "Create a minimal node service account (logging/monitoring writer, artifact reader) and use it for node pools.",
                    "CIS GKE 5.2.1", "SOC 2 CC6.3")
            if not np.get("auto_upgrade") or not np.get("auto_repair"):
                add("CG-GCP-GKE-010", "LOW", f"node pool {pname} has auto-upgrade or auto-repair disabled",
                    "Nodes may run unpatched kernels and kubelets.", "Enable node auto-upgrade and auto-repair.", "CIS GKE 5.5.2", "SOC 2 CC7.1")


def evaluate(snapshot: dict) -> Evaluation:
    c = _Ctx(snapshot)
    for fn in (_iam, _org, _storage, _network, _logging, _compute, _sql, _gke):
        fn(c)
    for e in as_list(snapshot.get("errors")):  # partial failures inside an otherwise collected service
        if isinstance(e, dict) and e.get("service") in ("storage_iam", "iam_keys"):
            c.ev.coverage[str(e["service"])] = "not_assessed"
    return c.ev
