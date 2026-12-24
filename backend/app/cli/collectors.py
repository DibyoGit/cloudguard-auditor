"""Customer-side collectors for `cloudguard collect aws|k8s|terraform`.

They run inside the customer's environment (CI job, bastion, cron) with the customer's own
read-only credentials and send CloudGuard a *configuration snapshot* only:

* aws        - read-only AWS API calls through boto3 (same code the hosted assume-role integration uses).
* k8s        - `kubectl get ... -o json` for a fixed list of non-sensitive kinds. Secrets, ConfigMaps,
               environment variables, command lines and annotations are never read or sent.
* terraform  - `terraform show -json <planfile>`: only resource addresses, types and planned actions;
               attribute values (which can contain secrets) are dropped.

The pure `*_from_*` transform functions are unit-tested; the subprocess wrappers are thin."""

from __future__ import annotations

import json
import shutil
import subprocess  # noqa: S404 - fixed argument lists, no shell
import urllib.request
from datetime import UTC, datetime

SCHEMA_VERSION = 1
K8S_KINDS = ["nodes", "pods", "deployments", "statefulsets", "persistentvolumeclaims", "persistentvolumes",
             "poddisruptionbudgets", "horizontalpodautoscalers", "namespaces", "networkpolicies",
             "clusterroles", "clusterrolebindings", "roles", "rolebindings"]
PSA_LABEL = "pod-security.kubernetes.io/enforce"


class CollectorError(RuntimeError):
    pass


def _run(cmd: list[str], timeout: int = 120) -> str:
    exe = shutil.which(cmd[0])
    if exe is None:
        raise CollectorError(f"'{cmd[0]}' was not found on PATH")
    proc = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
    if proc.returncode != 0:
        raise CollectorError(f"{' '.join(cmd[:3])} failed: {proc.stderr.strip()[:300]}")
    return proc.stdout


# --- AWS ---------------------------------------------------------------------------------------
def collect_aws(profile: str | None, regions: list[str], include_costs: bool = True) -> dict:
    import boto3

    from app.cloud.aws.collector import collect_snapshot

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    if not regions:
        regions = [session.region_name or "us-east-1"]
    return collect_snapshot(session, regions, include_costs=include_costs)


# --- Google Cloud ----------------------------------------------------------------------------------
def collect_gcp(project: str, include_scc: bool = True) -> dict:
    """Application Default Credentials (gcloud, workload identity federation, metadata server), read-only scope."""
    from app.cloud.common import CloudAccessError
    from app.cloud.gcp.collector import collect_snapshot
    from app.cloud.gcp.session import PROJECT_ID_RE, default_client

    if not PROJECT_ID_RE.match(project or ""):
        raise CollectorError("--project must be a GCP project id (e.g. acme-prod-123)")
    try:
        return collect_snapshot(default_client(), project, include_scc=include_scc)
    except CloudAccessError as exc:
        raise CollectorError(str(exc)) from None


# --- Kubernetes ----------------------------------------------------------------------------------
def _cpu_milli(v: str | None) -> float | None:
    if not v:
        return None
    v = str(v)
    if v.endswith("n"):
        return float(v[:-1]) / 1e6
    if v.endswith("u"):
        return float(v[:-1]) / 1e3
    if v.endswith("m"):
        return float(v[:-1])
    return float(v) * 1000


_MEM = {"Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}


def _mem_bytes(v: str | None) -> float | None:
    if not v:
        return None
    v = str(v)
    for suffix in sorted(_MEM, key=len, reverse=True):
        if v.endswith(suffix):
            return float(v[: -len(suffix)]) * _MEM[suffix]
    return float(v)


def _items(doc: dict | None) -> list[dict]:
    return [i for i in (doc or {}).get("items", []) if isinstance(i, dict)]


def _owner(meta: dict) -> tuple[str | None, str | None]:
    refs = meta.get("ownerReferences") or []
    if not refs:
        return None, None
    kind, name = refs[0].get("kind"), refs[0].get("name")
    if kind == "ReplicaSet" and name and "-" in name:  # Deployment-owned ReplicaSet: strip the pod-template hash
        return "Deployment", name.rsplit("-", 1)[0]
    return kind, name


def _selector_matches(selector: dict | None, labels: dict) -> bool:
    match = (selector or {}).get("matchLabels") or {}
    return bool(match) and all(labels.get(k) == v for k, v in match.items())


def k8s_from_kubectl(objs: dict[str, dict], version: dict | None = None, top_nodes: dict[str, tuple[str, str]] | None = None,
                     helm: list[dict] | None = None, cluster_name: str | None = None) -> dict:
    """Builds the CloudGuard Kubernetes snapshot from `kubectl get <kind> -A -o json` documents.

    Only the fields below are copied; everything else (env, args, annotations, secrets) is discarded."""
    top_nodes = top_nodes or {}
    nodes = []
    for n in _items(objs.get("nodes")):
        meta, status = n.get("metadata", {}), n.get("status", {})
        conds = {c.get("type"): c.get("status") == "True" for c in status.get("conditions", []) if c.get("type")}
        labels = meta.get("labels") or {}
        usage = None
        if meta.get("name") in top_nodes:
            cpu, mem = top_nodes[meta["name"]]
            alloc = status.get("allocatable") or {}
            a_cpu, a_mem, u_cpu, u_mem = _cpu_milli(alloc.get("cpu")), _mem_bytes(alloc.get("memory")), _cpu_milli(cpu), _mem_bytes(mem)
            if a_cpu and a_mem and u_cpu is not None and u_mem is not None:
                usage = {"cpu_pct": round(100 * u_cpu / a_cpu), "mem_pct": round(100 * u_mem / a_mem)}
        nodes.append({
            "name": meta.get("name"), "ready": conds.pop("Ready", False),
            "zone": labels.get("topology.kubernetes.io/zone") or labels.get("failure-domain.beta.kubernetes.io/zone"),
            "kubelet_version": (status.get("nodeInfo") or {}).get("kubeletVersion"),
            "unschedulable": bool((n.get("spec") or {}).get("unschedulable")),
            "conditions": {k: v for k, v in conds.items() if k in ("MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable")},
            "usage": usage,
        })

    pods = []
    for p in _items(objs.get("pods")):
        meta, spec, status = p.get("metadata", {}), p.get("spec", {}), p.get("status", {})
        statuses = {s.get("name"): s for s in status.get("containerStatuses") or []}
        containers = []
        for c in spec.get("containers") or []:
            st = statuses.get(c.get("name"), {})
            state = st.get("state") or {}
            last = (st.get("lastState") or {}).get("terminated") or {}
            res = c.get("resources") or {}
            containers.append({
                "name": c.get("name"), "image": c.get("image"), "restart_count": st.get("restartCount", 0), "ready": st.get("ready", False),
                "state_reason": (state.get("waiting") or {}).get("reason"), "last_termination_reason": last.get("reason"),
                "requests": {k: v for k, v in (res.get("requests") or {}).items() if k in ("cpu", "memory")},
                "limits": {k: v for k, v in (res.get("limits") or {}).items() if k in ("cpu", "memory")},
                "liveness": "livenessProbe" in c, "readiness": "readinessProbe" in c,
                # security context (booleans / numbers only)
                "privileged": bool((c.get("securityContext") or {}).get("privileged")),
                "allow_privilege_escalation": (c.get("securityContext") or {}).get("allowPrivilegeEscalation"),
                "run_as_non_root": (c.get("securityContext") or {}).get("runAsNonRoot"),
                "run_as_user": (c.get("securityContext") or {}).get("runAsUser"),
                "read_only_root_fs": bool((c.get("securityContext") or {}).get("readOnlyRootFilesystem")),
                "cap_add": list(((c.get("securityContext") or {}).get("capabilities") or {}).get("add") or [])[:20],
            })
        kind, name = _owner(meta)
        psc = spec.get("securityContext") or {}
        pods.append({"namespace": meta.get("namespace"), "name": meta.get("name"), "phase": status.get("phase"),
                     "owner_kind": kind, "owner_name": name, "containers": containers,
                     "host_network": bool(spec.get("hostNetwork")), "host_pid": bool(spec.get("hostPID")), "host_ipc": bool(spec.get("hostIPC")),
                     "host_paths": [str((v.get("hostPath") or {}).get("path")) for v in spec.get("volumes") or [] if v.get("hostPath")][:20],
                     "run_as_non_root": psc.get("runAsNonRoot"), "run_as_user": psc.get("runAsUser"),
                     "service_account": spec.get("serviceAccountName")})

    pdbs = _items(objs.get("poddisruptionbudgets"))
    hpas = _items(objs.get("horizontalpodautoscalers"))

    def workload(w: dict, kind: str) -> dict:
        meta, spec, status = w.get("metadata", {}), w.get("spec", {}), w.get("status", {})
        ns, labels = meta.get("namespace"), ((spec.get("template") or {}).get("metadata") or {}).get("labels") or {}
        return {
            "namespace": ns, "name": meta.get("name"), "replicas": spec.get("replicas", 1),
            "available_replicas": status.get("availableReplicas", 0) if kind == "Deployment" else status.get("readyReplicas", 0),
            "ready_replicas": status.get("readyReplicas", 0),
            "has_pdb": any(b.get("metadata", {}).get("namespace") == ns and _selector_matches(b.get("spec", {}).get("selector"), labels) for b in pdbs),
            "has_hpa": any(h.get("metadata", {}).get("namespace") == ns and ((h.get("spec") or {}).get("scaleTargetRef") or {}).get("name") == meta.get("name")
                           for h in hpas),
        }

    deployments = [workload(d, "Deployment") for d in _items(objs.get("deployments"))]
    statefulsets = [workload(s, "StatefulSet") for s in _items(objs.get("statefulsets"))]
    pvcs = [{"namespace": c.get("metadata", {}).get("namespace"), "name": c.get("metadata", {}).get("name"),
             "phase": c.get("status", {}).get("phase"), "storage_class": c.get("spec", {}).get("storageClassName")}
            for c in _items(objs.get("persistentvolumeclaims"))]
    pvs = [{"name": v.get("metadata", {}).get("name"), "phase": v.get("status", {}).get("phase"),
            "reclaim_policy": v.get("spec", {}).get("persistentVolumeReclaimPolicy"), "storage_class": v.get("spec", {}).get("storageClassName")}
           for v in _items(objs.get("persistentvolumes"))]

    def rules(r: dict) -> list[dict]:
        return [{"verbs": x.get("verbs") or [], "resources": x.get("resources") or [], "api_groups": x.get("apiGroups") or []}
                for x in r.get("rules") or [] if isinstance(x, dict)][:100]

    def subjects(b: dict) -> list[dict]:
        return [{"kind": x.get("kind"), "name": x.get("name"), "namespace": x.get("namespace")} for x in b.get("subjects") or []][:100]

    rbac = None
    if objs.get("clusterroles") is not None:
        rbac = {
            "cluster_roles": [{"name": r.get("metadata", {}).get("name"), "rules": rules(r)} for r in _items(objs.get("clusterroles"))],
            "roles": [{"name": r.get("metadata", {}).get("name"), "namespace": r.get("metadata", {}).get("namespace"), "rules": rules(r)}
                      for r in _items(objs.get("roles"))],
            "cluster_role_bindings": [{"name": b.get("metadata", {}).get("name"), "role": (b.get("roleRef") or {}).get("name"),
                                       "role_kind": (b.get("roleRef") or {}).get("kind"), "subjects": subjects(b)}
                                      for b in _items(objs.get("clusterrolebindings"))],
            "role_bindings": [{"name": b.get("metadata", {}).get("name"), "namespace": b.get("metadata", {}).get("namespace"),
                               "role": (b.get("roleRef") or {}).get("name"), "role_kind": (b.get("roleRef") or {}).get("kind"),
                               "subjects": subjects(b)} for b in _items(objs.get("rolebindings"))],
        }
    namespaces = None if objs.get("namespaces") is None else [
        {"name": n.get("metadata", {}).get("name"), "psa_enforce": (n.get("metadata", {}).get("labels") or {}).get(PSA_LABEL)}
        for n in _items(objs.get("namespaces"))]
    network_policies = None if objs.get("networkpolicies") is None else [
        {"namespace": n.get("metadata", {}).get("namespace"), "name": n.get("metadata", {}).get("name")} for n in _items(objs.get("networkpolicies"))]

    names = {d["name"] for d in deployments} | {s["name"] for s in statefulsets}
    lower = " ".join(sorted(names)).lower()
    addons = {
        "metrics_server": "metrics-server" in lower, "prometheus": "prometheus" in lower or "grafana-agent" in lower or "datadog" in lower,
        "velero": "velero" in lower or "kasten" in lower, "cluster_autoscaler": "cluster-autoscaler" in lower or "karpenter" in lower,
    }
    server = (version or {}).get("serverVersion") or {}
    git = server.get("gitVersion") or ""
    return {
        "provider": "KUBERNETES", "schema_version": SCHEMA_VERSION, "collected_at": datetime.now(UTC).isoformat(),
        "cluster": {"name": cluster_name, "version": git.split("-")[0] or None,
                    "platform": "eks" if "eks" in git else "gke" if "gke" in git else "aks" if "aks" in git.lower() else None},
        "nodes": nodes, "pods": pods, "deployments": deployments, "statefulsets": statefulsets, "pvcs": pvcs, "pvs": pvs,
        "helm_releases": [{"name": h.get("name"), "namespace": h.get("namespace"), "chart": h.get("chart"), "status": h.get("status"),
                           "revision": h.get("revision")} for h in (helm or []) if isinstance(h, dict)],
        "addons": addons,
        "namespaces": namespaces, "network_policies": network_policies, "rbac": rbac,
    }


def collect_k8s(context: str | None = None, include_helm: bool = True) -> dict:
    base = ["kubectl", *(["--context", context] if context else [])]
    objs: dict[str, dict | None] = {}
    for kind in K8S_KINDS:
        try:
            objs[kind] = json.loads(_run([*base, "get", kind, "--all-namespaces", "-o", "json"]))
        except CollectorError:
            if kind in ("nodes", "pods"):
                raise
            objs[kind] = None  # not permitted for this context: reported as not assessed
    version = json.loads(_run([*base, "version", "-o", "json"]))
    top: dict[str, tuple[str, str]] = {}
    try:  # needs metrics-server; optional
        for line in _run([*base, "top", "nodes", "--no-headers"], timeout=30).splitlines():
            parts = line.split()
            if len(parts) >= 4:
                top[parts[0]] = (parts[1], parts[3])
    except CollectorError:
        pass
    helm = None
    if include_helm and shutil.which("helm"):
        try:
            helm = json.loads(_run(["helm", "list", "--all-namespaces", "-o", "json", *(["--kube-context", context] if context else [])]) or "[]")
        except (CollectorError, json.JSONDecodeError):
            helm = None
    name = context or _run([*base, "config", "current-context"]).strip()
    return k8s_from_kubectl(objs, version, top, helm, cluster_name=name)


# --- Terraform -----------------------------------------------------------------------------------
def terraform_from_plan(plan: dict, workspace: str | None = None) -> dict:
    """Keeps only addresses, types and actions of drifted / changing resources (no attribute values)."""
    def rows(key: str) -> list[dict]:
        out = []
        for r in plan.get(key) or []:
            actions = [a for a in ((r.get("change") or {}).get("actions") or []) if a not in ("no-op", "read")]
            if actions:
                out.append({"address": r.get("address"), "type": r.get("type"), "actions": actions})
        return out

    return {"kind": "terraform", "schema_version": SCHEMA_VERSION, "workspace": workspace,
            "terraform_version": plan.get("terraform_version"), "drift": rows("resource_drift"), "changes": rows("resource_changes")}


def collect_terraform(plan_file: str | None, plan_json: str | None, workspace: str | None) -> dict:
    if plan_json:
        try:
            with open(plan_json, encoding="utf-8") as fh:
                plan = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise CollectorError(f"cannot read {plan_json}: {exc}") from None
    elif plan_file:
        plan = json.loads(_run(["terraform", "show", "-json", plan_file], timeout=300))
    else:
        raise CollectorError("pass --plan <planfile> (from `terraform plan -refresh-only -out=...`) or --plan-json")
    return terraform_from_plan(plan, workspace)


# --- upload --------------------------------------------------------------------------------------
def upload_snapshot(server: str, api_key: str, kind: str, account: str, snapshot: dict, tool: str, timeout: int = 120) -> dict:
    body = json.dumps({"schema_version": SCHEMA_VERSION, "kind": kind, "account": account, "tool": tool, "snapshot": snapshot},
                      default=str).encode("utf-8")
    req = urllib.request.Request(  # noqa: S310 - URL is supplied by the operator
        server.rstrip("/") + "/api/v1/ingest/snapshots", data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}", "User-Agent": tool},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))
