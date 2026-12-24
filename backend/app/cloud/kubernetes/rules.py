"""CloudOps rules for Kubernetes cluster health and reliability.

Input is the snapshot produced by the customer-side collector (`cloudguard collect k8s`),
which reads the cluster with the customer's own kubeconfig and read-only verbs. It never
reads Secrets, ConfigMap data, environment variable values or Helm values.

These checks are a point-in-time assessment. CloudGuard is not a monitoring or alerting
system; use Prometheus/CloudWatch for continuous monitoring.
"""

from __future__ import annotations

import re

from app.cloud.common import CloudFinding, Evaluation, Resource, as_list
from app.models.enums import Severity

SCANNER = "cloudguard-k8s"
MIN_SUPPORTED_MINOR = 31  # upstream Kubernetes supports roughly the three newest minors; review quarterly
BAD_REASONS = {"CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "OOMKilled", "Error", "RunContainerError"}
SYSTEM_NS = {"kube-system", "kube-public", "kube-node-lease"}
PROD_NS = re.compile(r"(^|-)(prod|production|live)($|-)")


def _f(rule_id, severity, title, *, resource, resource_type, description=None, remediation=None, evidence=None,
       category="K8S_CLUSTER", compliance=None) -> CloudFinding:
    return CloudFinding(rule_id=rule_id, scanner=SCANNER, severity=Severity(severity), title=title, category=category,
                        description=description, resource=resource, remediation=remediation, evidence=evidence,
                        resource_type=resource_type, compliance=compliance or [])


def _version_minor(version: str | None) -> int | None:
    m = re.match(r"v?1\.(\d+)", version or "")
    return int(m.group(1)) if m else None


def evaluate(snapshot: dict) -> Evaluation:
    ev = Evaluation()
    cluster = snapshot.get("cluster") or {}
    cname = str(cluster.get("name") or "cluster")
    add = ev.findings.append

    minor = _version_minor(cluster.get("version"))
    if minor is not None and minor < MIN_SUPPORTED_MINOR:
        add(_f("CG-K8S-OPS-018", "MEDIUM", f"Kubernetes {cluster.get('version')} is outside upstream support", resource=f"{cname}/version",
               resource_type="Kubernetes::Cluster", remediation="Plan an upgrade; managed services (EKS/GKE/AKS) charge extra for extended support.",
               compliance=["SOC 2 CC7.1"]))

    nodes = [n for n in as_list(snapshot.get("nodes")) if isinstance(n, dict)]
    ev.coverage["nodes"] = "assessed" if snapshot.get("nodes") is not None else "not_assessed"
    zones = {n.get("zone") for n in nodes if n.get("zone")}
    for n in nodes:
        name = n.get("name", "?")
        rid = f"{cname}/node/{name}"
        usage = n.get("usage") or {}
        ev.resources.append(Resource("Kubernetes::Node", rid, name, n.get("zone"), False, {
            "ready": bool(n.get("ready")), "kubelet_version": n.get("kubelet_version"), "unschedulable": bool(n.get("unschedulable")),
            "cpu_pct": usage.get("cpu_pct"), "mem_pct": usage.get("mem_pct")}))
        if not n.get("ready"):
            add(_f("CG-K8S-OPS-001", "HIGH", f"Node {name} is NotReady", resource=rid, resource_type="Kubernetes::Node",
                   remediation="kubectl describe node; check kubelet, disk and network. Replace the node if it does not recover.",
                   compliance=["SOC 2 A1.1"]))
        pressures = [k for k, v in (n.get("conditions") or {}).items() if k.endswith("Pressure") and v]
        if pressures:
            add(_f("CG-K8S-OPS-002", "MEDIUM", f"Node {name} reports {', '.join(sorted(pressures))}", resource=f"{rid}/pressure",
                   resource_type="Kubernetes::Node", remediation="Free resources or add capacity; set requests/limits so the scheduler can place pods correctly.",
                   compliance=["SOC 2 A1.1"]))
        hot = [f"{k} {usage.get(k)}%" for k in ("cpu_pct", "mem_pct") if isinstance(usage.get(k), int | float) and usage.get(k) >= 85]
        if hot:
            add(_f("CG-K8S-OPS-013", "MEDIUM", f"Node {name} is running hot ({', '.join(hot)})", resource=f"{rid}/utilisation",
                   resource_type="Kubernetes::Node", remediation="Add nodes or enable the cluster autoscaler / Karpenter.", compliance=["SOC 2 A1.1"]))
    if len(nodes) > 1 and len(zones) == 1:
        add(_f("CG-K8S-OPS-017", "MEDIUM", "All nodes are in a single availability zone", resource=f"{cname}/zones", resource_type="Kubernetes::Cluster",
               evidence=f"zone {next(iter(zones))}", remediation="Spread node groups across at least two zones.", compliance=["SOC 2 A1.2"]))

    pods = [p for p in as_list(snapshot.get("pods")) if isinstance(p, dict)]
    ev.coverage["pods"] = "assessed" if snapshot.get("pods") is not None else "not_assessed"
    for p in pods:
        ns, name = p.get("namespace", "default"), p.get("name", "?")
        owner = f"{p.get('owner_kind') or 'Pod'}/{p.get('owner_name') or name}"
        rid = f"{cname}/{ns}/{owner}"
        if p.get("phase") == "Pending":
            add(_f("CG-K8S-OPS-005", "MEDIUM", f"Pod {ns}/{name} is Pending", resource=f"{rid}/pending", resource_type="Kubernetes::Pod",
                   remediation="kubectl describe pod to see scheduling events (insufficient resources, PVC, node selectors)."))
        for ctr in as_list(p.get("containers")):
            if not isinstance(ctr, dict):
                continue
            cid = f"{rid}/{ctr.get('name')}"
            reason = ctr.get("state_reason") or ""
            restarts = int(ctr.get("restart_count") or 0)
            if reason in BAD_REASONS:
                add(_f("CG-K8S-OPS-003", "HIGH", f"Container {ns}/{owner}:{ctr.get('name')} is in {reason}", resource=f"{cid}/state",
                       resource_type="Kubernetes::Container", evidence=f"restarts={restarts}",
                       remediation="kubectl logs --previous and kubectl describe pod; fix the image, configuration or memory limit.",
                       compliance=["SOC 2 A1.1"]))
            elif restarts > 5:
                add(_f("CG-K8S-OPS-004", "MEDIUM", f"Container {ns}/{owner}:{ctr.get('name')} restarted {restarts} times", resource=f"{cid}/restarts",
                       resource_type="Kubernetes::Container", evidence=f"last termination: {ctr.get('last_termination_reason') or 'unknown'}",
                       remediation="Check for OOMKilled terminations, failing liveness probes and crash loops."))
            if ns in SYSTEM_NS:
                continue
            req, lim = ctr.get("requests") or {}, ctr.get("limits") or {}
            if not req.get("cpu") or not req.get("memory"):
                add(_f("CG-K8S-OPS-006", "LOW", f"{ns}/{owner}:{ctr.get('name')} has no CPU/memory requests", resource=f"{cid}/requests",
                       resource_type="Kubernetes::Container", remediation="Set requests from observed usage so the scheduler and autoscaler work correctly.",
                       compliance=["SOC 2 A1.1"]))
            if not lim.get("memory"):
                add(_f("CG-K8S-OPS-007", "MEDIUM", f"{ns}/{owner}:{ctr.get('name')} has no memory limit", resource=f"{cid}/limits",
                       resource_type="Kubernetes::Container", remediation="Set a memory limit so one workload cannot exhaust a node.",
                       compliance=["SOC 2 A1.1"]))
            if not ctr.get("liveness") or not ctr.get("readiness"):
                missing = [k for k in ("liveness", "readiness") if not ctr.get(k)]
                add(_f("CG-K8S-OPS-014", "LOW", f"{ns}/{owner}:{ctr.get('name')} has no {' or '.join(missing)} probe", resource=f"{cid}/probes",
                       resource_type="Kubernetes::Container", remediation="Add readiness and liveness probes so failed instances are restarted and removed from service."))

    workloads = [(w, "Deployment") for w in as_list(snapshot.get("deployments"))] + [(w, "StatefulSet") for w in as_list(snapshot.get("statefulsets"))]
    for w, kind in workloads:
        if not isinstance(w, dict):
            continue
        ns, name = w.get("namespace", "default"), w.get("name", "?")
        rid = f"{cname}/{ns}/{kind}/{name}"
        desired, available = int(w.get("replicas") or 0), int(w.get("available_replicas") or w.get("ready_replicas") or 0)
        ev.resources.append(Resource(f"Kubernetes::{kind}", rid, f"{ns}/{name}", None, False, {
            "replicas": desired, "available": available, "has_pdb": bool(w.get("has_pdb")), "has_hpa": bool(w.get("has_hpa"))}))
        if desired > 0 and available < desired:
            add(_f("CG-K8S-OPS-008", "HIGH" if available == 0 else "MEDIUM", f"{kind} {ns}/{name}: {available}/{desired} replicas available",
                   resource=f"{rid}/availability", resource_type=f"Kubernetes::{kind}", remediation="kubectl rollout status and describe the failing pods.",
                   compliance=["SOC 2 A1.1"]))
        if ns not in SYSTEM_NS and PROD_NS.search(ns) and desired == 1:
            add(_f("CG-K8S-OPS-009", "LOW", f"{kind} {ns}/{name} runs a single replica in production", resource=f"{rid}/replicas",
                   resource_type=f"Kubernetes::{kind}", remediation="Run at least two replicas spread across zones (topologySpreadConstraints).",
                   compliance=["SOC 2 A1.2"]))
        if ns not in SYSTEM_NS and desired >= 2 and not w.get("has_pdb"):
            add(_f("CG-K8S-OPS-010", "LOW", f"{kind} {ns}/{name} has no PodDisruptionBudget", resource=f"{rid}/pdb", resource_type=f"Kubernetes::{kind}",
                   remediation="Add a PodDisruptionBudget (e.g. maxUnavailable: 1) so node upgrades do not take the service down.",
                   compliance=["SOC 2 A1.2"]))

    for pvc in as_list(snapshot.get("pvcs")):
        if isinstance(pvc, dict) and pvc.get("phase") in ("Pending", "Lost"):
            add(_f("CG-K8S-OPS-011", "HIGH", f"PersistentVolumeClaim {pvc.get('namespace')}/{pvc.get('name')} is {pvc.get('phase')}",
                   resource=f"{cname}/{pvc.get('namespace')}/pvc/{pvc.get('name')}", resource_type="Kubernetes::PersistentVolumeClaim",
                   remediation="Check the storage class, provisioner and capacity."))
    for pv in as_list(snapshot.get("pvs")):
        if isinstance(pv, dict) and pv.get("phase") == "Failed":
            add(_f("CG-K8S-OPS-011", "HIGH", f"PersistentVolume {pv.get('name')} has failed", resource=f"{cname}/pv/{pv.get('name')}",
                   resource_type="Kubernetes::PersistentVolume", remediation="Inspect the volume in the cloud provider and the CSI driver logs."))

    for rel in as_list(snapshot.get("helm_releases")):
        if not isinstance(rel, dict):
            continue
        status = str(rel.get("status") or "")
        rid = f"{cname}/{rel.get('namespace')}/helm/{rel.get('name')}"
        ev.resources.append(Resource("Helm::Release", rid, rel.get("name"), None, False,
                                     {"chart": rel.get("chart"), "status": status, "revision": rel.get("revision")}))
        if status in ("failed", "pending-install", "pending-upgrade", "pending-rollback"):
            add(_f("CG-K8S-OPS-012", "MEDIUM", f"Helm release {rel.get('namespace')}/{rel.get('name')} is {status}", resource=rid,
                   resource_type="Helm::Release", evidence=f"chart {rel.get('chart')}, revision {rel.get('revision')}",
                   remediation="helm history and helm rollback / re-run the upgrade after fixing the cause.", compliance=["SOC 2 CC8.1"]))

    addons = snapshot.get("addons")
    if isinstance(addons, dict):
        ev.coverage["addons"] = "assessed"
        if not addons.get("metrics_server"):
            add(_f("CG-K8S-OPS-015", "MEDIUM", "metrics-server is not installed", resource=f"{cname}/metrics-server", resource_type="Kubernetes::Cluster",
                   remediation="Install metrics-server; HPA and kubectl top depend on it.", compliance=["SOC 2 A1.1"]))
        if not addons.get("prometheus") and not addons.get("cloud_monitoring"):
            add(_f("CG-K8S-OPS-015", "LOW", "No cluster monitoring stack detected", resource=f"{cname}/monitoring", resource_type="Kubernetes::Cluster",
                   remediation="Deploy Prometheus (kube-prometheus-stack) or enable Container Insights / managed Prometheus with alerting.",
                   compliance=["SOC 2 CC7.2", "SOC 2 A1.1"]))
        if not addons.get("velero") and not addons.get("cloud_backup"):
            add(_f("CG-K8S-OPS-016", "MEDIUM", "No cluster backup tooling detected", resource=f"{cname}/backup", resource_type="Kubernetes::Cluster",
                   remediation="Back up cluster state and persistent volumes (Velero or AWS Backup for EKS) and test restores.",
                   compliance=["SOC 2 A1.2", "SOC 2 A1.3"]))

    ev.evidence.append({"key": "k8s.cluster_health_summary", "title": f"Kubernetes cluster health summary ({cname})", "content": {
        "cluster": cname, "version": cluster.get("version"), "nodes": len(nodes), "nodes_ready": sum(1 for n in nodes if n.get("ready")),
        "zones": sorted(z for z in zones if z), "pods": len(pods),
        "pods_failing": sum(1 for p in pods for c in as_list(p.get("containers")) if isinstance(c, dict) and c.get("state_reason") in BAD_REASONS),
        "workloads": len(workloads), "addons": addons if isinstance(addons, dict) else None}})
    return ev


def evaluate_terraform_drift(snapshot: dict) -> Evaluation:
    """Input: {"workspace", "drift": [{"address","type","actions"}], "changes": [...]} from `cloudguard collect terraform`.

    Only resource addresses and actions are sent; attribute values never leave the customer's environment.
    """
    ev = Evaluation()
    ws = str(snapshot.get("workspace") or "default")
    ev.coverage["terraform"] = "assessed"
    for d in as_list(snapshot.get("drift"))[:2000]:
        if not isinstance(d, dict):
            continue
        actions = [str(a) for a in as_list(d.get("actions"))]
        ev.findings.append(_f("CG-TF-DRIFT-001", "MEDIUM", f"{d.get('address')} was changed outside Terraform ({'/'.join(actions)})",
                              resource=f"terraform:{ws}:{d.get('address')}", resource_type=f"Terraform::{d.get('type')}", category="TERRAFORM_DRIFT",
                              description="The real infrastructure no longer matches the Terraform state. Manual changes bypass review and can be silently reverted.",
                              remediation="Review the change: codify it in Terraform or revert it with terraform apply.",
                              compliance=["SOC 2 CC8.1", "SOC 2 CC7.1"]))
    for ch in as_list(snapshot.get("changes"))[:2000]:
        if not isinstance(ch, dict):
            continue
        actions = [str(a) for a in as_list(ch.get("actions"))]
        destructive = "delete" in actions
        ev.findings.append(_f("CG-TF-DRIFT-002", "MEDIUM" if destructive else "LOW",
                              f"{ch.get('address')} has unapplied changes ({'/'.join(actions)})",
                              resource=f"terraform:{ws}:{ch.get('address')}:pending", resource_type=f"Terraform::{ch.get('type')}",
                              category="TERRAFORM_DRIFT", remediation="Apply the reviewed plan or reconcile the code with the deployed state.",
                              compliance=["SOC 2 CC8.1"]))
    return ev
