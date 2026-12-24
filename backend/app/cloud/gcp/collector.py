"""Read-only GCP collector: builds a configuration snapshot of one project.

Used by the hosted worker (impersonated read-only token) and by ``cloudguard collect gcp``
(Application Default Credentials in the customer's environment). Every field copied into the
snapshot is listed explicitly below; instance metadata values (startup scripts, SSH keys),
service-account key material, certificates, object contents and secrets are never read.

A failed API call (permission missing, API disabled, Security Command Center not activated)
is recorded in ``errors`` and the section is left ``None`` so the rules report the service as
*not assessed* instead of compliant.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.cloud.gcp.session import GcpApiError, GcpClient

CRM = "https://cloudresourcemanager.googleapis.com/v3"
IAM = "https://iam.googleapis.com/v1"
ORGPOLICY = "https://orgpolicy.googleapis.com/v2"
STORAGE = "https://storage.googleapis.com/storage/v1"
COMPUTE = "https://compute.googleapis.com/compute/v1"
SQL = "https://sqladmin.googleapis.com/v1"
GKE = "https://container.googleapis.com/v1"
LOGGING = "https://logging.googleapis.com/v2"
SCC = "https://securitycenter.googleapis.com/v1"

# Organisation policy constraints evaluated at project level (effective policy, so inherited values count)
CONSTRAINTS = [
    "iam.disableServiceAccountKeyCreation", "iam.allowedPolicyMemberDomains", "storage.publicAccessPrevention",
    "storage.uniformBucketLevelAccess", "compute.requireOsLogin", "compute.vmExternalIpAccess", "sql.restrictPublicIp",
    "compute.skipDefaultNetworkCreation", "iam.automaticIamGrantsForDefaultServiceAccounts",
]
# instance / project metadata keys that are security settings (values of other keys are never collected)
METADATA_KEYS = {"enable-oslogin", "enable-oslogin-2fa", "block-project-ssh-keys", "serial-port-enable"}
MAX_ITEMS = 2000


class _Collector:
    def __init__(self, client: GcpClient, project: str):
        self.c = client
        self.p = project
        self.errors: list[dict] = []

    def guard(self, service: str, fn, default=None):
        try:
            return fn()
        except GcpApiError as exc:
            self.errors.append({"service": service, "region": None, "error": f"{exc.status} {exc.reason}"[:200]})
            return default


def _meta(items: Any) -> dict:
    out = {}
    for it in items or []:
        if isinstance(it, dict) and it.get("key") in METADATA_KEYS:
            out[it["key"]] = str(it.get("value", ""))[:20].lower()
    return out


def _last(path: Any) -> str | None:
    return str(path).rstrip("/").rsplit("/", 1)[-1] if path else None


def _bindings(policy: dict | None) -> list[dict]:
    return [{"role": b.get("role"), "members": [str(m) for m in (b.get("members") or [])][:500],
             "conditional": bool(b.get("condition"))} for b in (policy or {}).get("bindings") or [] if isinstance(b, dict)]


def _effective(policy: dict) -> dict:
    spec = policy.get("spec") or {}
    rules = spec.get("rules") or []
    out: dict = {"set": bool(rules), "enforced": None, "allow_all": False, "deny_all": False, "allowed_values": [], "conditional": False}
    for r in rules:
        if not isinstance(r, dict):
            continue
        out["conditional"] = out["conditional"] or bool(r.get("condition"))
        if "enforce" in r:
            out["enforced"] = bool(r["enforce"]) if out["enforced"] is None else (out["enforced"] and bool(r["enforce"]))
        out["allow_all"] = out["allow_all"] or bool(r.get("allowAll"))
        out["deny_all"] = out["deny_all"] or bool(r.get("denyAll"))
        out["allowed_values"] += list((r.get("values") or {}).get("allowedValues") or [])[:50]
    return out


def collect_snapshot(client: GcpClient, project: str, include_scc: bool = True) -> dict:
    col = _Collector(client, project)
    p = project

    proj = col.guard("resourcemanager", lambda: client.get(f"{CRM}/projects/{p}"))
    policy = col.guard("iam_policy", lambda: client.post_read(f"{CRM}/projects/{p}:getIamPolicy", {"options": {"requestedPolicyVersion": 3}}))

    def service_accounts():
        out = []
        for sa in client.pages(f"{IAM}/projects/{p}/serviceAccounts", "accounts", limit=MAX_ITEMS):
            email = sa.get("email")
            keys = col.guard("iam_keys", lambda e=email: client.get(f"{IAM}/projects/{p}/serviceAccounts/{e}/keys",
                                                                      {"keyTypes": "USER_MANAGED"}).get("keys") or [], [])
            out.append({"email": email, "display_name": sa.get("displayName"), "disabled": bool(sa.get("disabled")),
                        "keys": [{"id_suffix": (_last(k.get("name")) or "")[-4:], "created": k.get("validAfterTime"),
                                  "expires": k.get("validBeforeTime"), "disabled": bool(k.get("disabled"))} for k in keys]})
        return out

    sas = col.guard("iam_service_accounts", service_accounts)

    org_policies: dict[str, dict] | None = {}
    for constraint in CONSTRAINTS:
        eff = col.guard("org_policy", lambda c=constraint: client.get(f"{ORGPOLICY}/projects/{p}/policies/{c}:getEffectivePolicy"))
        if eff is None:  # same permission for every constraint: one failure means not assessable
            org_policies = None
            break
        org_policies[constraint] = _effective(eff)

    def buckets():
        out = []
        for b in client.pages(f"{STORAGE}/b", "items", {"project": p, "projection": "noAcl"}, limit=MAX_ITEMS):
            name = b.get("name")
            iam_cfg = b.get("iamConfiguration") or {}
            bpol = col.guard("storage_iam", lambda n=name: client.get(f"{STORAGE}/b/{n}/iam"))
            out.append({
                "name": name, "location": b.get("location"), "storage_class": b.get("storageClass"),
                "uniform_access": bool((iam_cfg.get("uniformBucketLevelAccess") or {}).get("enabled")),
                "public_access_prevention": iam_cfg.get("publicAccessPrevention"),
                "cmek": bool((b.get("encryption") or {}).get("defaultKmsKeyName")),
                "versioning": bool((b.get("versioning") or {}).get("enabled")),
                "retention_days": int(int((b.get("retentionPolicy") or {}).get("retentionPeriod") or 0) / 86400),
                "logging": bool(b.get("logging")),
                "iam_bindings": _bindings(bpol) if bpol is not None else None,
            })
        return out

    bkts = col.guard("storage", buckets)

    def firewalls():
        return [{"name": f.get("name"), "network": _last(f.get("network")), "direction": f.get("direction", "INGRESS"),
                 "disabled": bool(f.get("disabled")), "priority": f.get("priority"), "source_ranges": f.get("sourceRanges") or [],
                 "target_tags": f.get("targetTags") or [], "target_service_accounts": f.get("targetServiceAccounts") or [],
                 "allowed": [{"protocol": a.get("IPProtocol"), "ports": a.get("ports") or []} for a in f.get("allowed") or []],
                 "logging": bool((f.get("logConfig") or {}).get("enable"))}
                for f in client.pages(f"{COMPUTE}/projects/{p}/global/firewalls", "items", limit=MAX_ITEMS)]

    fws = col.guard("compute_firewalls", firewalls)
    nets = col.guard("compute_networks", lambda: [{"name": n.get("name"), "auto_subnets": bool(n.get("autoCreateSubnetworks"))}
                                                  for n in client.pages(f"{COMPUTE}/projects/{p}/global/networks", "items", limit=MAX_ITEMS)])
    subnets = col.guard("compute_subnetworks", lambda: [
        {"name": s.get("name"), "region": _last(s.get("region")), "network": _last(s.get("network")),
         "flow_logs": bool((s.get("logConfig") or {}).get("enable")), "private_google_access": bool(s.get("privateIpGoogleAccess"))}
        for s in client.pages(f"{COMPUTE}/projects/{p}/aggregated/subnetworks", "items", limit=MAX_ITEMS)])
    cproj = col.guard("compute_project", lambda: client.get(f"{COMPUTE}/projects/{p}"))

    def instances():
        out = []
        for i in client.pages(f"{COMPUTE}/projects/{p}/aggregated/instances", "items", limit=MAX_ITEMS):
            nics = i.get("networkInterfaces") or []
            shielded = i.get("shieldedInstanceConfig") or {}
            out.append({
                "name": i.get("name"), "id": str(i.get("id") or ""), "zone": _last(i.get("zone")), "status": i.get("status"),
                "machine_type": _last(i.get("machineType")), "labels": {k: v for k, v in (i.get("labels") or {}).items() if k in ("env", "environment")},
                "external_ip": any(nic.get("accessConfigs") for nic in nics),
                "service_accounts": [{"email": sa.get("email"), "scopes": sa.get("scopes") or []} for sa in i.get("serviceAccounts") or []],
                "metadata": _meta((i.get("metadata") or {}).get("items")),
                "secure_boot": bool(shielded.get("enableSecureBoot")), "vtpm": bool(shielded.get("enableVtpm")),
                "integrity_monitoring": bool(shielded.get("enableIntegrityMonitoring")),
                "can_ip_forward": bool(i.get("canIpForward")),
                "disks_cmek": all(bool(d.get("diskEncryptionKey")) for d in i.get("disks") or []) if i.get("disks") else None,
                "confidential": bool((i.get("confidentialInstanceConfig") or {}).get("enableConfidentialCompute")),
            })
        return out

    vms = col.guard("compute_instances", instances)

    def sql():
        out = []
        for d in client.pages(f"{SQL}/projects/{p}/instances", "items", limit=MAX_ITEMS):
            st = d.get("settings") or {}
            ipc = st.get("ipConfiguration") or {}
            bk = st.get("backupConfiguration") or {}
            out.append({
                "name": d.get("name"), "region": d.get("region"), "database_version": d.get("databaseVersion"),
                "public_ip": bool(ipc.get("ipv4Enabled")), "authorized_networks": [n.get("value") for n in ipc.get("authorizedNetworks") or []],
                "require_ssl": bool(ipc.get("requireSsl")) or ipc.get("sslMode") in ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"),
                "backups": bool(bk.get("enabled")), "pitr": bool(bk.get("pointInTimeRecoveryEnabled") or bk.get("binaryLogEnabled")),
                "availability": st.get("availabilityType"), "deletion_protection": bool(st.get("deletionProtectionEnabled")),
                "cmek": bool((d.get("diskEncryptionConfiguration") or {}).get("kmsKeyName")),
            })
        return out

    sqls = col.guard("cloudsql", sql)

    def gke():
        out = []
        for k in (client.get(f"{GKE}/projects/{p}/locations/-/clusters").get("clusters") or [])[:MAX_ITEMS]:
            priv = k.get("privateClusterConfig") or {}
            man = k.get("masterAuthorizedNetworksConfig") or {}
            out.append({
                "name": k.get("name"), "location": k.get("location"), "version": k.get("currentMasterVersion"), "status": k.get("status"),
                "legacy_abac": bool((k.get("legacyAbac") or {}).get("enabled")),
                "private_nodes": bool(priv.get("enablePrivateNodes")), "private_endpoint": bool(priv.get("enablePrivateEndpoint")),
                "master_authorized_networks": bool(man.get("enabled")),
                "master_authorized_cidrs": [b.get("cidrBlock") for b in man.get("cidrBlocks") or []],
                "workload_identity": bool((k.get("workloadIdentityConfig") or {}).get("workloadPool")),
                "network_policy": bool((k.get("networkPolicy") or {}).get("enabled"))
                or (k.get("networkConfig") or {}).get("datapathProvider") == "ADVANCED_DATAPATH",
                "shielded_nodes": bool((k.get("shieldedNodes") or {}).get("enabled")),
                "secrets_encryption": (k.get("databaseEncryption") or {}).get("state") == "ENCRYPTED",
                "logging": k.get("loggingService") not in (None, "none"), "monitoring": k.get("monitoringService") not in (None, "none"),
                "release_channel": (k.get("releaseChannel") or {}).get("channel"),
                "client_certificate": bool((k.get("masterAuth") or {}).get("clientCertificate")),
                "binary_authorization": (k.get("binaryAuthorization") or {}).get("evaluationMode") not in (None, "DISABLED")
                or bool((k.get("binaryAuthorization") or {}).get("enabled")),
                "node_pools": [{"name": np.get("name"), "service_account": (np.get("config") or {}).get("serviceAccount", "default"),
                                "scopes": (np.get("config") or {}).get("oauthScopes") or [],
                                "auto_upgrade": bool((np.get("management") or {}).get("autoUpgrade")),
                                "auto_repair": bool((np.get("management") or {}).get("autoRepair")),
                                "secure_boot": bool(((np.get("config") or {}).get("shieldedInstanceConfig") or {}).get("enableSecureBoot")),
                                "workload_metadata": ((np.get("config") or {}).get("workloadMetadataConfig") or {}).get("mode")}
                               for np in k.get("nodePools") or []],
            })
        return out

    clusters = col.guard("gke", gke)
    sinks = col.guard("logging_sinks", lambda: [{"name": s.get("name"), "destination": (s.get("destination") or "").split("/")[0],
                                                 "filter": (s.get("filter") or "")[:300], "disabled": bool(s.get("disabled"))}
                                                for s in client.pages(f"{LOGGING}/projects/{p}/sinks", "sinks", limit=200)])

    scc = None
    if include_scc:
        scc = col.guard("scc", lambda: [
            {"category": (r.get("finding") or {}).get("category"), "severity": (r.get("finding") or {}).get("severity"),
             "resource": (r.get("finding") or {}).get("resourceName"), "finding_class": (r.get("finding") or {}).get("findingClass"),
             "event_time": (r.get("finding") or {}).get("eventTime"), "url": (r.get("finding") or {}).get("externalUri")}
            for r in client.pages(f"{SCC}/projects/{p}/sources/-/findings", "listFindingsResults",
                                  {"filter": 'state="ACTIVE" AND mute!="MUTED"', "pageSize": 500}, limit=500)])

    return {
        "provider": "GCP", "schema_version": 1, "collected_at": datetime.now(UTC).isoformat(),
        "project": {"id": (proj or {}).get("projectId") or p, "number": _last((proj or {}).get("name")),
                    "name": (proj or {}).get("displayName"), "parent": (proj or {}).get("parent"), "state": (proj or {}).get("state")},
        "iam": None if policy is None else {
            "bindings": _bindings(policy),
            "audit_configs": [{"service": a.get("service"),
                               "log_types": sorted({c.get("logType") for c in a.get("auditLogConfigs") or [] if c.get("logType")}),
                               "exempted": sorted({m for c in a.get("auditLogConfigs") or [] for m in c.get("exemptedMembers") or []})}
                              for a in policy.get("auditConfigs") or []],
        },
        "service_accounts": sas,
        "org_policies": org_policies,
        "buckets": bkts,
        "firewalls": fws, "networks": nets, "subnetworks": subnets,
        "compute_project": None if cproj is None else {"metadata": _meta((cproj.get("commonInstanceMetadata") or {}).get("items")),
                                                        "default_service_account": cproj.get("defaultServiceAccount")},
        "instances": vms, "sql_instances": sqls, "gke_clusters": clusters, "log_sinks": sinks, "scc_findings": scc,
        "errors": col.errors,
    }
