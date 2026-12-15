"""Kubernetes manifest rules, mapped to CIS Kubernetes Benchmark v1.8 section 5 (policies)."""

from __future__ import annotations

import copy
import re

import yaml

from app.models.enums import ArtifactKind, Severity
from app.scanners.base import NormalizedFinding, ScanFile
from app.scanners.builtin.yamlutil import line_of, load_all_with_lines, plain

SCANNER = "cloudguard"
CAT = ArtifactKind.KUBERNETES

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_RAW", "BPF"}
_SECRET_KEY = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)")


def pod_spec(doc: dict) -> dict | None:
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
    if kind in WORKLOAD_KINDS:
        return (spec.get("template") or {}).get("spec")
    return None


class _Ctx:
    def __init__(self, file: ScanFile, doc: dict):
        self.file = file
        self.doc = doc
        meta = doc.get("metadata") or {}
        self.name = meta.get("name", "<unnamed>")
        self.kind = doc.get("kind", "Unknown")
        self.namespace = meta.get("namespace")
        self.resource = f"{self.kind}/{self.name}"
        self.findings: list[NormalizedFinding] = []

    def add(self, rule_id, severity, title, *, line, description, remediation, cis=None, fix=None, container=None, evidence=None):
        self.findings.append(
            NormalizedFinding(
                rule_id=rule_id,
                scanner=SCANNER,
                severity=severity,
                title=title + (f" (container '{container}')" if container else ""),
                category=CAT,
                description=description,
                resource=self.resource + (f"/{container}" if container else ""),
                file_path=self.file.relative_path,
                line_number=line,
                remediation=remediation,
                fix_snippet=fix,
                evidence=evidence,
                compliance=[cis] if cis else [],
            )
        )


def _check_containers(c: _Ctx, spec: dict) -> None:
    pod_sc = spec.get("securityContext") or {}
    containers = [(x, False) for x in spec.get("containers") or []] + [(x, True) for x in spec.get("initContainers") or []]
    for container, is_init in containers:
        if not isinstance(container, dict):
            continue
        cname = container.get("name", "<unnamed>")
        cline = line_of(container)
        sc = container.get("securityContext") or {}
        sc_line = line_of(container, "securityContext") or cline

        if sc.get("privileged") is True:
            c.add(
                "CG-K8S-001", Severity.CRITICAL, "Privileged container", container=cname,
                line=line_of(sc, "privileged") or sc_line,
                description="A privileged container has full access to the host's devices and kernel capabilities; escaping to the node is trivial.",
                remediation="Remove `privileged: true`. Grant only the specific capability the workload needs, if any.",
                cis="CIS K8s 5.2.2", fix="securityContext:\n  privileged: false",
            )
        if sc.get("allowPrivilegeEscalation") is not False:
            c.add(
                "CG-K8S-002", Severity.MEDIUM, "Privilege escalation is not disabled", container=cname, line=sc_line,
                description="Without `allowPrivilegeEscalation: false`, a process can gain more privileges than its parent (e.g. via setuid binaries).",
                remediation="Set `allowPrivilegeEscalation: false` in the container securityContext.",
                cis="CIS K8s 5.2.6", fix="securityContext:\n  allowPrivilegeEscalation: false",
            )
        run_as_non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        run_as_user = sc.get("runAsUser", pod_sc.get("runAsUser"))
        if run_as_user == 0:
            c.add(
                "CG-K8S-003", Severity.HIGH, "Container explicitly runs as root (UID 0)", container=cname, line=sc_line,
                description="The container is configured with runAsUser: 0.",
                remediation="Run as a non-zero UID and set runAsNonRoot: true.",
                cis="CIS K8s 5.2.7", fix="securityContext:\n  runAsNonRoot: true\n  runAsUser: 10001",
            )
        elif run_as_non_root is not True and not (isinstance(run_as_user, int) and run_as_user > 0):
            c.add(
                "CG-K8S-003", Severity.HIGH, "Container may run as root", container=cname, line=sc_line,
                description="Neither runAsNonRoot nor a non-zero runAsUser is set, so the image's default user (often root) is used.",
                remediation="Set `runAsNonRoot: true` (and a non-zero runAsUser) at pod or container level.",
                cis="CIS K8s 5.2.7", fix="securityContext:\n  runAsNonRoot: true\n  runAsUser: 10001",
            )
        if sc.get("readOnlyRootFilesystem") is not True:
            c.add(
                "CG-K8S-004", Severity.MEDIUM, "Root filesystem is writable", container=cname, line=sc_line,
                description="A writable root filesystem lets an attacker persist tools or modify binaries inside the container.",
                remediation="Set `readOnlyRootFilesystem: true` and mount an emptyDir for paths that must be writable.",
                fix="securityContext:\n  readOnlyRootFilesystem: true",
            )
        caps = sc.get("capabilities") or {}
        added = {str(x).upper() for x in caps.get("add") or []}
        bad = added & DANGEROUS_CAPS
        if bad:
            c.add(
                "CG-K8S-005", Severity.HIGH, f"Dangerous Linux capabilities added: {', '.join(sorted(bad))}", container=cname,
                line=line_of(caps, "add") or sc_line,
                description="These capabilities allow container breakout or host network manipulation.",
                remediation="Remove the capabilities; if one is unavoidable, document and isolate the workload.",
                cis="CIS K8s 5.2.8",
            )
        drops = {str(x).upper() for x in caps.get("drop") or []}
        if "ALL" not in drops:
            c.add(
                "CG-K8S-006", Severity.MEDIUM, "Linux capabilities are not dropped", container=cname, line=sc_line,
                description="Containers receive a default set of capabilities (e.g. NET_RAW) that most applications never need.",
                remediation="Drop all capabilities and add back only what is required.",
                cis="CIS K8s 5.2.9", fix="securityContext:\n  capabilities:\n    drop: [\"ALL\"]",
            )
        seccomp = (sc.get("seccompProfile") or pod_sc.get("seccompProfile") or {}).get("type")
        if seccomp not in {"RuntimeDefault", "Localhost"}:
            c.add(
                "CG-K8S-018", Severity.LOW, "No seccomp profile applied", container=cname, line=sc_line,
                description="Without a seccomp profile the container can call every kernel syscall.",
                remediation="Use the runtime's default seccomp profile.",
                cis="CIS K8s 5.7.2", fix="securityContext:\n  seccompProfile:\n    type: RuntimeDefault",
            )

        resources = container.get("resources") or {}
        limits = resources.get("limits") or {}
        if not limits.get("memory") or not limits.get("cpu"):
            c.add(
                "CG-K8S-007", Severity.MEDIUM, "CPU/memory limits are not set", container=cname,
                line=line_of(container, "resources") or cline,
                description="A container without limits can exhaust node resources and cause a denial of service for other workloads.",
                remediation="Set resources.limits.cpu and resources.limits.memory based on observed usage.",
                fix="resources:\n  requests:\n    cpu: 100m\n    memory: 128Mi\n  limits:\n    cpu: 500m\n    memory: 512Mi",
            )
        if not (resources.get("requests") or {}):
            c.add(
                "CG-K8S-008", Severity.LOW, "CPU/memory requests are not set", container=cname,
                line=line_of(container, "resources") or cline,
                description="Without requests the scheduler cannot place the pod reliably and it is first to be evicted.",
                remediation="Set resources.requests.cpu and resources.requests.memory.",
            )
        if not is_init:
            if "livenessProbe" not in container:
                c.add(
                    "CG-K8S-009", Severity.LOW, "No liveness probe", container=cname, line=cline,
                    description="Kubernetes cannot detect and restart a hung container.",
                    remediation="Add a livenessProbe that checks the application's health endpoint.",
                    fix="livenessProbe:\n  httpGet:\n    path: /health\n    port: 8080\n  periodSeconds: 10",
                )
            if "readinessProbe" not in container:
                c.add(
                    "CG-K8S-010", Severity.LOW, "No readiness probe", container=cname, line=cline,
                    description="Traffic may be routed to the container before it is ready, or while it is failing.",
                    remediation="Add a readinessProbe.",
                    fix="readinessProbe:\n  httpGet:\n    path: /ready\n    port: 8080\n  periodSeconds: 5",
                )

        image = str(container.get("image") or "")
        tail = image.rsplit("/", 1)[-1]
        if image and "@sha256:" not in image and (":" not in tail or tail.endswith(":latest")):
            c.add(
                "CG-K8S-011", Severity.MEDIUM, "Image is not pinned to a version", container=cname,
                line=line_of(container, "image") or cline,
                description=f"Image '{image}' uses the latest tag; deployments are not reproducible and can pull unreviewed code.",
                remediation="Reference an explicit version tag, preferably with an immutable digest.",
                evidence=f"image: {image}",
            )
        for port in container.get("ports") or []:
            if isinstance(port, dict) and port.get("hostPort"):
                c.add(
                    "CG-K8S-016", Severity.MEDIUM, f"hostPort {port.get('hostPort')} is used", container=cname,
                    line=line_of(port) or cline,
                    description="hostPort binds directly on the node, bypassing network policies and limiting scheduling.",
                    remediation="Expose the workload through a Service instead of hostPort.",
                )
        for env in container.get("env") or []:
            if isinstance(env, dict) and "value" in env and _SECRET_KEY.search(str(env.get("name", ""))) and env.get("value"):
                c.add(
                    "CG-K8S-014", Severity.HIGH, f"Secret '{env.get('name')}' is hard-coded in an environment variable",
                    container=cname, line=line_of(env) or cline,
                    description="Plain-text secrets in manifests are visible to anyone with read access to the repository or the workload.",
                    remediation="Store the value in a Kubernetes Secret (or an external secret manager) and reference it with secretKeyRef.",
                    cis="CIS K8s 5.4.1",
                    evidence=f"- name: {env.get('name')}\n  value: ********",
                    fix=f"- name: {env.get('name')}\n  valueFrom:\n    secretKeyRef:\n      name: <secret-name>\n      key: {str(env.get('name')).lower()}",
                )


def _check_pod(c: _Ctx, spec: dict) -> None:
    spec_line = line_of(spec)
    for key, cis, title in (
        ("hostNetwork", "CIS K8s 5.2.5", "Pod shares the host network namespace"),
        ("hostPID", "CIS K8s 5.2.3", "Pod shares the host process ID namespace"),
        ("hostIPC", "CIS K8s 5.2.4", "Pod shares the host IPC namespace"),
    ):
        if spec.get(key) is True:
            c.add(
                "CG-K8S-012", Severity.HIGH, title, line=line_of(spec, key) or spec_line,
                description=f"`{key}: true` removes isolation between the pod and the node.",
                remediation=f"Remove `{key}: true` unless this is a dedicated, reviewed infrastructure component.",
                cis=cis,
            )
    for vol in spec.get("volumes") or []:
        if isinstance(vol, dict) and "hostPath" in vol:
            path = (vol.get("hostPath") or {}).get("path", "")
            sev = Severity.CRITICAL if path in {"/", "/var/run/docker.sock", "/run/containerd/containerd.sock", "/etc"} else Severity.HIGH
            c.add(
                "CG-K8S-013", sev, f"hostPath volume mounts '{path}'", line=line_of(vol) or spec_line,
                description="hostPath volumes expose the node's filesystem; mounting the container runtime socket grants full control of the node.",
                remediation="Use a PersistentVolumeClaim, ConfigMap, Secret or emptyDir instead of hostPath.",
            )
    if spec.get("automountServiceAccountToken") is not False:
        c.add(
            "CG-K8S-015", Severity.LOW, "Service account token is mounted automatically", line=spec_line,
            description="Every container receives an API token; a compromised container can then talk to the Kubernetes API.",
            remediation="Set `automountServiceAccountToken: false` unless the workload calls the Kubernetes API.",
            cis="CIS K8s 5.1.6", fix="spec:\n  automountServiceAccountToken: false",
        )


def _check_rbac(c: _Ctx) -> None:
    doc = c.doc
    if c.kind in {"Role", "ClusterRole"}:
        for rule in doc.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            verbs = {str(v) for v in rule.get("verbs") or []}
            resources = {str(r) for r in rule.get("resources") or []}
            groups = {str(g) for g in rule.get("apiGroups") or []}
            line = line_of(rule)
            if "*" in verbs or "*" in resources or "*" in groups:
                c.add(
                    "CG-K8S-020", Severity.HIGH, "RBAC rule uses wildcards", line=line,
                    description="Wildcards grant every current and future permission for the matched resources.",
                    remediation="List the exact apiGroups, resources and verbs required.",
                    cis="CIS K8s 5.1.3",
                    evidence=f"apiGroups: {sorted(groups)}\nresources: {sorted(resources)}\nverbs: {sorted(verbs)}",
                )
            if ("secrets" in resources or "*" in resources) and verbs & {"get", "list", "watch", "*"}:
                c.add(
                    "CG-K8S-021", Severity.MEDIUM, "Role can read Secrets", line=line,
                    description="Read access to Secrets exposes credentials of every workload in scope.",
                    remediation="Restrict Secret access to the specific secret names (resourceNames) the workload needs.",
                    cis="CIS K8s 5.1.2",
                )
            if ("pods" in resources or "*" in resources) and verbs & {"create", "*"}:
                c.add(
                    "CG-K8S-022", Severity.MEDIUM, "Role can create pods", line=line,
                    description="The ability to create pods allows privilege escalation to any service account in the namespace.",
                    remediation="Remove pod creation rights unless this is a controller that needs them.",
                    cis="CIS K8s 5.1.4",
                )
    if c.kind in {"RoleBinding", "ClusterRoleBinding"}:
        role = (doc.get("roleRef") or {}).get("name")
        subjects = [s for s in doc.get("subjects") or [] if isinstance(s, dict)]
        if role == "cluster-admin":
            c.add(
                "CG-K8S-023", Severity.HIGH, "Binding grants cluster-admin", line=line_of(doc, "roleRef") or line_of(doc),
                description="cluster-admin is unrestricted superuser access to the entire cluster.",
                remediation="Bind a narrowly scoped Role instead.",
                cis="CIS K8s 5.1.1",
            )
        for s in subjects:
            if s.get("name") in {"system:anonymous", "system:unauthenticated", "system:authenticated"}:
                c.add(
                    "CG-K8S-024", Severity.CRITICAL, f"Role bound to '{s.get('name')}'", line=line_of(s) or line_of(doc),
                    description="Permissions granted to anonymous or all authenticated users are available to anyone who can reach the API server.",
                    remediation="Bind permissions to specific users, groups or service accounts only.",
                    cis="CIS K8s 5.1.1",
                )


def scan_kubernetes(file: ScanFile) -> list[NormalizedFinding]:
    try:
        docs = load_all_with_lines(file.read_text())
    except yaml.YAMLError as exc:
        return [
            NormalizedFinding(
                rule_id="CG-PARSE-001", scanner=SCANNER, severity=Severity.INFO, category=CAT,
                title="File could not be parsed as YAML", file_path=file.relative_path,
                description=str(exc)[:500], remediation="Fix the YAML syntax so the file can be assessed.",
            )
        ]
    findings: list[NormalizedFinding] = []
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        items = doc.get("items") if doc.get("kind") == "List" else [doc]
        for item in items or []:
            if not isinstance(item, dict):
                continue
            c = _Ctx(file, item)
            spec = pod_spec(item)
            if spec:
                _check_pod(c, spec)
                _check_containers(c, spec)
                if not c.namespace or c.namespace == "default":
                    c.add(
                        "CG-K8S-017", Severity.LOW, "Workload is deployed to the default namespace", line=line_of(item),
                        description="Using the default namespace mixes unrelated workloads and makes RBAC/network policy isolation harder.",
                        remediation="Deploy into a dedicated namespace.",
                        cis="CIS K8s 5.7.4",
                    )
            _check_rbac(c)
            if item.get("kind") == "Service" and (item.get("spec") or {}).get("type") in {"NodePort", "LoadBalancer"}:
                c.add(
                    "CG-K8S-025", Severity.LOW, f"Service is exposed externally ({item['spec']['type']})",
                    line=line_of(item.get("spec"), "type") or line_of(item),
                    description="The service is reachable from outside the cluster. Confirm this is intended and protected.",
                    remediation="Use ClusterIP behind an Ingress with TLS and authentication, or restrict loadBalancerSourceRanges.",
                )
            findings.extend(c.findings)
    return findings


def _harden_spec(spec: dict) -> None:
    for key in ("hostNetwork", "hostPID", "hostIPC"):
        spec.pop(key, None)
    spec.setdefault("automountServiceAccountToken", False)
    pod_sc = spec.setdefault("securityContext", {}) or {}
    spec["securityContext"] = pod_sc
    pod_sc.setdefault("runAsNonRoot", True)
    pod_sc.setdefault("seccompProfile", {"type": "RuntimeDefault"})
    for container in (spec.get("containers") or []) + (spec.get("initContainers") or []):
        if not isinstance(container, dict):
            continue
        sc = container.get("securityContext") or {}
        sc["privileged"] = False
        sc["allowPrivilegeEscalation"] = False
        sc["readOnlyRootFilesystem"] = True
        if sc.get("runAsUser") == 0:
            sc["runAsUser"] = 10001
        sc["runAsNonRoot"] = True
        caps = sc.get("capabilities") or {}
        caps["drop"] = ["ALL"]
        if caps.get("add"):
            caps["add"] = [c for c in caps["add"] if str(c).upper() not in DANGEROUS_CAPS] or None
            if caps["add"] is None:
                caps.pop("add")
        sc["capabilities"] = caps
        container["securityContext"] = sc
        res = container.get("resources") or {}
        res.setdefault("requests", {"cpu": "100m", "memory": "128Mi"})
        res.setdefault("limits", {"cpu": "500m", "memory": "512Mi"})
        container["resources"] = res


def harden_manifest(text: str) -> str | None:
    """Return the manifest with secure defaults applied to every workload, or None if there are none.

    Comments are not preserved; values the fix cannot infer (probes, image digests) are left for the user.
    """
    try:
        docs = [plain(d) for d in load_all_with_lines(text)]
    except yaml.YAMLError:
        return None
    changed = False
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        spec = pod_spec(doc)
        if spec is not None:
            before = copy.deepcopy(spec)
            _harden_spec(spec)
            changed = changed or before != spec
    if not changed:
        return None
    header = "# Hardened by CloudGuard Auditor. Review resource values and add liveness/readiness probes.\n"
    return header + yaml.safe_dump_all(docs, sort_keys=False, explicit_start=True)
