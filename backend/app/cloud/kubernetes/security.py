"""Kubernetes security posture rules for running clusters (EKS, GKE, AKS or self-managed).

Provider-independent: input is the snapshot from ``cloudguard collect k8s`` (kubectl, read-only
verbs). The same checks as the DevSecOps manifest rules (CG-K8S-0xx), but on what is actually
running, plus cluster-wide controls a manifest cannot show: RBAC bindings, namespaces without
NetworkPolicies and Pod Security Admission levels. Findings belong to the Cloud security
(cspm) module; reliability checks stay in rules.py (CloudOps).
"""

from __future__ import annotations

from app.cloud.common import CloudFinding, Evaluation, Resource, as_list
from app.models.enums import Severity

SCANNER = "cloudguard-k8s"
SYSTEM_NS = {"kube-system", "kube-public", "kube-node-lease"}
SYSTEM_NS_PREFIXES = ("gke-", "gmp-", "kube-")
DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_RAW", "ALL", "BPF", "PERFMON"}
SENSITIVE_HOST_PATHS = ("/", "/etc", "/root", "/proc", "/sys", "/var/run", "/var/run/docker.sock", "/run/containerd",
                        "/var/lib/kubelet", "/var/lib/docker", "/home")
PUBLIC_GROUPS = {"system:anonymous", "system:unauthenticated", "system:authenticated"}


def _f(rule_id, severity, title, *, resource, resource_type, description, remediation, evidence=None, compliance=None) -> CloudFinding:
    return CloudFinding(rule_id=rule_id, scanner=SCANNER, severity=Severity(severity), title=title, category="K8S_SECURITY",
                        description=description, resource=resource, remediation=remediation, evidence=evidence,
                        resource_type=resource_type, compliance=compliance or [])


def _system(ns: str | None) -> bool:
    return not ns or ns in SYSTEM_NS or ns.startswith(SYSTEM_NS_PREFIXES)


def _system_name(name: str | None) -> bool:
    n = name or ""
    return n.startswith(("system:", "gce:", "gke-", "eks:", "kubeadm:", "aws-node", "cluster-autoscaler")) or n in ("cluster-admin", "admin", "edit", "view")


def _pods(ev: Evaluation, cname: str, pods: list[dict]) -> None:
    seen: set[tuple] = set()

    def once(key: tuple) -> bool:
        if key in seen:
            return False
        seen.add(key)
        return True

    for p in pods:
        ns = p.get("namespace")
        if _system(ns):
            continue
        owner = f"{p.get('owner_kind') or 'Pod'}/{p.get('owner_name') or p.get('name')}"
        rid = f"{cname}/{ns}/{owner}"
        if any(p.get(k) for k in ("host_network", "host_pid", "host_ipc")) and once(("ns", rid)):
            used = [k.replace("host_", "host").replace("network", "Network").replace("pid", "PID").replace("ipc", "IPC")
                    for k in ("host_network", "host_pid", "host_ipc") if p.get(k)]
            ev.findings.append(_f("CG-K8S-SEC-002", "HIGH", f"{owner} in {ns} shares host namespaces ({', '.join(used)})", resource=rid,
                                  resource_type="Kubernetes::Workload",
                                  description="Sharing the node's network, PID or IPC namespace lets a compromised container observe or attack other workloads and the node.",
                                  remediation="Remove hostNetwork/hostPID/hostIPC unless the workload is a node agent in a dedicated namespace.",
                                  compliance=["CIS K8s 5.2.2", "SOC 2 CC6.8"]))
        for path in as_list(p.get("host_paths")):
            path = str(path)
            sensitive = path.rstrip("/") in [s.rstrip("/") for s in SENSITIVE_HOST_PATHS] or path == "/"
            if once(("hp", rid, path)):
                ev.findings.append(_f("CG-K8S-SEC-003", "HIGH" if sensitive else "MEDIUM", f"{owner} in {ns} mounts host path {path}",
                                      resource=rid, resource_type="Kubernetes::Workload",
                                      description="hostPath volumes expose the node's filesystem; sensitive paths allow container escape.",
                                      remediation="Use persistent volumes, emptyDir or CSI drivers instead of hostPath.",
                                      compliance=["CIS K8s 5.2.9", "SOC 2 CC6.8"]))
        for ctr in as_list(p.get("containers")):
            if not isinstance(ctr, dict):
                continue
            cid = f"{rid}/{ctr.get('name')}"
            if ctr.get("privileged") and once(("priv", cid)):
                ev.findings.append(_f("CG-K8S-SEC-001", "CRITICAL", f"Privileged container {ctr.get('name')} in {owner} ({ns})", resource=cid,
                                      resource_type="Kubernetes::Container",
                                      description="A privileged container has full access to the node and can escape to the host.",
                                      remediation="Set securityContext.privileged: false; grant only the specific capabilities needed.",
                                      compliance=["CIS K8s 5.2.1", "SOC 2 CC6.8"]))
            caps = sorted({str(c).upper() for c in as_list(ctr.get("cap_add"))} & DANGEROUS_CAPS)
            if caps and once(("cap", cid)):
                ev.findings.append(_f("CG-K8S-SEC-004", "HIGH", f"Container {ctr.get('name')} in {owner} adds {', '.join(caps)}", resource=cid,
                                      resource_type="Kubernetes::Container", evidence=", ".join(caps),
                                      description="These Linux capabilities allow network manipulation, kernel module loading or host inspection.",
                                      remediation="Drop ALL capabilities and add back only what the process needs (e.g. NET_BIND_SERVICE).",
                                      compliance=["CIS K8s 5.2.8", "SOC 2 CC6.8"]))
            non_root = ctr.get("run_as_non_root") or p.get("run_as_non_root")
            uid = ctr.get("run_as_user") if ctr.get("run_as_user") is not None else p.get("run_as_user")
            if not non_root and not (isinstance(uid, int) and uid > 0) and once(("root", cid)):
                ev.findings.append(_f("CG-K8S-SEC-005", "MEDIUM", f"Container {ctr.get('name')} in {owner} may run as root", resource=cid,
                                      resource_type="Kubernetes::Container",
                                      description="Processes running as UID 0 make container escapes and node compromise easier.",
                                      remediation="Set runAsNonRoot: true and a non-zero runAsUser in the pod or container securityContext.",
                                      compliance=["CIS K8s 5.2.6", "SOC 2 CC6.8"]))
            if ctr.get("allow_privilege_escalation") is not False and not ctr.get("privileged") and once(("esc", cid)):
                ev.findings.append(_f("CG-K8S-SEC-006", "LOW", f"Container {ctr.get('name')} in {owner} allows privilege escalation", resource=cid,
                                      resource_type="Kubernetes::Container",
                                      description="Without allowPrivilegeEscalation: false, setuid binaries can gain more privileges than the process started with.",
                                      remediation="Set securityContext.allowPrivilegeEscalation: false.",
                                      compliance=["CIS K8s 5.2.5", "SOC 2 CC6.8"]))


def _namespaces(ev: Evaluation, cname: str, snapshot: dict, pods: list[dict]) -> None:
    namespaces = snapshot.get("namespaces")
    netpols = snapshot.get("network_policies")
    used = {p.get("namespace") for p in pods if not _system(p.get("namespace"))}
    if netpols is not None:
        ev.coverage["network_policies"] = "assessed"
        covered = {n.get("namespace") for n in as_list(netpols) if isinstance(n, dict)}
        for ns in sorted(used - covered):
            ev.findings.append(_f("CG-K8S-SEC-007", "MEDIUM", f"Namespace {ns} has no NetworkPolicy", resource=f"{cname}/{ns}",
                                  resource_type="Kubernetes::Namespace",
                                  description="Without NetworkPolicies every pod accepts traffic from every other pod in the cluster; one compromised pod can reach all services.",
                                  remediation="Add a default-deny ingress policy and explicit allow rules (requires a CNI that enforces policies, e.g. Dataplane V2, Calico, VPC CNI network policies).",
                                  compliance=["CIS K8s 5.3.2", "SOC 2 CC6.6"]))
    else:
        ev.coverage["network_policies"] = "not_assessed"
    if namespaces is not None:
        ev.coverage["pod_security_admission"] = "assessed"
        for ns in as_list(namespaces):
            if not isinstance(ns, dict) or _system(ns.get("name")) or ns.get("name") not in used:
                continue
            level = ns.get("psa_enforce")
            ev.resources.append(Resource("Kubernetes::Namespace", f"{cname}/{ns.get('name')}", ns.get("name"), None, False, {"psa_enforce": level}))
            if level in (None, "", "privileged"):
                ev.findings.append(_f("CG-K8S-SEC-008", "MEDIUM" if level == "privileged" else "LOW",
                                      f"Namespace {ns.get('name')} does not enforce a Pod Security Standard", resource=f"{cname}/{ns.get('name')}",
                                      resource_type="Kubernetes::Namespace", evidence=f"pod-security.kubernetes.io/enforce={level or 'not set'}",
                                      description="Pod Security Admission blocks privileged and root pods at admission time; without it, the checks above are only detected afterwards.",
                                      remediation="Label the namespace pod-security.kubernetes.io/enforce=restricted (or baseline for workloads that need it).",
                                      compliance=["CIS K8s 5.2.1", "SOC 2 CC6.8"]))
    else:
        ev.coverage["pod_security_admission"] = "not_assessed"


def _rbac(ev: Evaluation, cname: str, snapshot: dict) -> None:
    rbac = snapshot.get("rbac")
    if not isinstance(rbac, dict):
        ev.coverage["rbac"] = "not_assessed"
        return
    ev.coverage["rbac"] = "assessed"
    roles = {("ClusterRole", r.get("name")): r for r in as_list(rbac.get("cluster_roles")) if isinstance(r, dict)}
    roles.update({("Role", f"{r.get('namespace')}/{r.get('name')}"): r for r in as_list(rbac.get("roles")) if isinstance(r, dict)})
    bindings = [dict(b, _kind="ClusterRoleBinding") for b in as_list(rbac.get("cluster_role_bindings")) if isinstance(b, dict)]
    bindings += [dict(b, _kind="RoleBinding") for b in as_list(rbac.get("role_bindings")) if isinstance(b, dict)]

    for b in bindings:
        role, bname = str(b.get("role") or ""), str(b.get("name") or "")
        subjects = [s for s in as_list(b.get("subjects")) if isinstance(s, dict)]
        rid = f"{cname}/{b['_kind']}/{(b.get('namespace') + '/') if b.get('namespace') else ''}{bname}"
        public = [s.get("name") for s in subjects if s.get("name") in PUBLIC_GROUPS]
        if public and not role.startswith("system:"):
            ev.findings.append(_f("CG-K8S-SEC-010", "CRITICAL", f"{b['_kind']} {bname} grants {role} to {', '.join(public)}", resource=rid,
                                  resource_type="Kubernetes::RBAC",
                                  description="system:anonymous / unauthenticated / authenticated include anyone who can reach the API server (on GKE, any Google account).",
                                  remediation="Bind roles to specific users, groups or service accounts only.",
                                  compliance=["CIS K8s 5.1.1", "SOC 2 CC6.1"]))
        if role == "cluster-admin" and b["_kind"] == "ClusterRoleBinding" and not _system_name(bname):
            names = [f"{s.get('kind')}:{s.get('name')}" for s in subjects if not str(s.get("name", "")).startswith("system:")]
            if names:
                ev.findings.append(_f("CG-K8S-SEC-009", "HIGH", f"cluster-admin granted by {bname} to {', '.join(names[:5])}", resource=rid,
                                      resource_type="Kubernetes::RBAC", evidence=", ".join(names[:20]),
                                      description="cluster-admin is full control of every namespace, Secret and workload in the cluster.",
                                      remediation="Use namespace-scoped roles; keep cluster-admin for a break-glass group and audit its use.",
                                      compliance=["CIS K8s 5.1.1", "SOC 2 CC6.3"]))

    bound = {(("ClusterRole", b.get("role")) if b.get("role_kind", "ClusterRole") == "ClusterRole"
              else ("Role", f"{b.get('namespace')}/{b.get('role')}")): b for b in bindings}
    for key, r in roles.items():
        name = str(r.get("name") or "")
        if _system_name(name) or key not in bound:
            continue
        rid = f"{cname}/{key[0]}/{key[1]}"
        rules = [x for x in as_list(r.get("rules")) if isinstance(x, dict)]
        if any("*" in as_list(x.get("verbs")) and "*" in as_list(x.get("resources")) for x in rules):
            ev.findings.append(_f("CG-K8S-SEC-011", "HIGH", f"{key[0]} {key[1]} allows all verbs on all resources", resource=rid,
                                  resource_type="Kubernetes::RBAC",
                                  description="Wildcard roles are equivalent to admin and silently gain access to new resource types.",
                                  remediation="List the exact resources and verbs the subject needs.",
                                  compliance=["CIS K8s 5.1.3", "SOC 2 CC6.3"]))
            continue
        reads_secrets = any(("secrets" in as_list(x.get("resources")) or "*" in as_list(x.get("resources")))
                            and set(as_list(x.get("verbs"))) & {"get", "list", "watch", "*"} for x in rules)
        if key[0] == "ClusterRole" and reads_secrets and bound[key]["_kind"] == "ClusterRoleBinding":
            ev.findings.append(_f("CG-K8S-SEC-012", "MEDIUM", f"ClusterRole {name} can read Secrets in every namespace", resource=rid,
                                  resource_type="Kubernetes::RBAC",
                                  description="Read access to all Secrets exposes every credential stored in the cluster.",
                                  remediation="Scope Secret access to the namespaces (RoleBinding) and secret names (resourceNames) that are needed.",
                                  compliance=["CIS K8s 5.1.2", "SOC 2 CC6.1"]))


def evaluate(snapshot: dict) -> Evaluation:
    ev = Evaluation()
    cname = str((snapshot.get("cluster") or {}).get("name") or "cluster")
    pods = [p for p in as_list(snapshot.get("pods")) if isinstance(p, dict)]
    has_security_fields = any("privileged" in c for p in pods for c in as_list(p.get("containers")) if isinstance(c, dict))
    ev.coverage["workload_security"] = "assessed" if has_security_fields else "not_assessed"
    if has_security_fields:
        _pods(ev, cname, pods)
    _namespaces(ev, cname, snapshot, pods)
    _rbac(ev, cname, snapshot)
    ev.evidence.append({"key": "k8s.security_configuration", "title": f"Kubernetes security configuration ({cname})", "content": {
        "cluster": cname, "coverage": dict(ev.coverage),
        "namespaces_without_network_policy": sorted({f.resource.split("/")[-1] for f in ev.findings if f.rule_id == "CG-K8S-SEC-007"}),
        "privileged_containers": sum(1 for f in ev.findings if f.rule_id == "CG-K8S-SEC-001"),
        "cluster_admin_bindings": [f.resource for f in ev.findings if f.rule_id == "CG-K8S-SEC-009"],
    }})
    return ev
