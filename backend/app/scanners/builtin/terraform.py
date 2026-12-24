"""Terraform rules for AWS and GCP resources (CIS AWS / CIS GCP Foundations Benchmark references).

A small block parser is used instead of a full HCL implementation: it extracts every
top-level `resource`/`data`/`provider` block with its body and start line, which is all
these rules need. Checkov and Trivy provide deeper, graph-based analysis when installed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from app.models.enums import ArtifactKind, Severity
from app.scanners.base import NormalizedFinding, ScanFile

SCANNER = "cloudguard"
CAT = ArtifactKind.TERRAFORM

_BLOCK_START = re.compile(r'^\s*(resource|data|provider|module)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{', re.MULTILINE)


@dataclass
class Block:
    block_type: str  # resource | data | provider | module
    type: str  # e.g. aws_s3_bucket (provider/module name for those blocks)
    name: str
    body: str
    line: int
    file: ScanFile

    @property
    def address(self) -> str:
        return f"{self.type}.{self.name}" if self.block_type in {"resource", "module"} else f"{self.block_type}.{self.type}.{self.name}".rstrip(".")

    def attr(self, key: str) -> str | None:
        """Value of the first `key = value` assignment in the block (any nesting level)."""
        m = re.search(rf"(?m)^\s*{re.escape(key)}\s*=\s*(.+?)\s*$", self.body)
        if not m:
            return None
        return m.group(1).strip().strip('"')

    def line_of(self, pattern: str) -> int:
        m = re.search(pattern, self.body, re.MULTILINE)
        return self.line + self.body[: m.start()].count("\n") if m else self.line

    def has_block(self, name: str) -> bool:
        return re.search(rf"(?m)^\s*{re.escape(name)}\s*\{{", self.body) is not None


def _strip_comments(text: str) -> str:
    # keep line structure intact so line numbers remain correct
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL)
    out = []
    for line in text.splitlines():
        in_str = False
        cut = len(line)
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == '"' and (i == 0 or line[i - 1] != "\\"):
                in_str = not in_str
            elif not in_str and (ch == "#" or line.startswith("//", i)):
                cut = i
                break
            i += 1
        out.append(line[:cut])
    return "\n".join(out)


def parse_blocks(file: ScanFile) -> list[Block]:
    text = file.read_text()
    if file.relative_path.endswith(".json"):
        return _parse_json_blocks(file, text)
    text = _strip_comments(text)
    blocks: list[Block] = []
    for m in _BLOCK_START.finditer(text):
        depth = 0
        in_str = False
        end = None
        for i in range(m.end() - 1, len(text)):
            ch = text[i]
            if ch == '"' and text[i - 1] != "\\":
                in_str = not in_str
            elif not in_str:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
        body = text[m.end(): end] if end else text[m.end():]
        line = text[: m.start()].count("\n") + 1
        blocks.append(Block(m.group(1), m.group(2), m.group(3) or "", body, line, file))
    return blocks


def _parse_json_blocks(file: ScanFile, text: str) -> list[Block]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    blocks: list[Block] = []
    for rtype, items in (data.get("resource") or {}).items():
        for name, body in (items or {}).items():
            # render the JSON body as pseudo-HCL so the same attribute regexes apply
            rendered = "\n".join(f'{k} = {json.dumps(v)}' for k, v in (body or {}).items())
            blocks.append(Block("resource", rtype, name, rendered, 1, file))
    return blocks


def _f(block: Block, rule_id, severity, title, *, description, remediation, line=None, fix=None, cis=None, evidence=None):
    return NormalizedFinding(
        rule_id=rule_id,
        scanner=SCANNER,
        severity=severity,
        title=title,
        category=CAT,
        description=description,
        resource=block.address,
        file_path=block.file.relative_path,
        line_number=line or block.line,
        remediation=remediation,
        fix_snippet=fix,
        evidence=evidence,
        compliance=[cis] if cis else [],
    )


_OPEN_CIDR = re.compile(r'"(0\.0\.0\.0/0|::/0)"')
_ADMIN_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch"}
_SECRET_ATTR = re.compile(r'(?mi)^\s*(password|master_password|secret_key|access_key|token|client_secret|admin_password)\s*=\s*"([^"$]{3,})"')


def _ingress_sections(block: Block) -> list[tuple[int, str]]:
    """(offset in body, text) of every ingress rule in the block."""
    if block.type == "aws_security_group_rule":
        return [(0, block.body)] if (block.attr("type") or "") == "ingress" else []
    if block.type == "aws_vpc_security_group_ingress_rule":
        return [(0, block.body)]
    sections = []
    for m in re.finditer(r"\bingress\s*\{", block.body):
        depth, i = 0, m.end() - 1
        while i < len(block.body):
            if block.body[i] == "{":
                depth += 1
            elif block.body[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        sections.append((m.start(), block.body[m.start(): i + 1]))
    return sections


def _port_range(section: str) -> tuple[int, int] | None:
    fp = re.search(r"from_port\s*=\s*(-?\d+)", section)
    tp = re.search(r"to_port\s*=\s*(-?\d+)", section)
    if fp and tp:
        a, b = int(fp.group(1)), int(tp.group(1))
        return (0, 65535) if a in (-1, 0) and b in (-1, 0, 65535) else (a, b)
    return None


def _check_block(b: Block, all_blocks: list[Block]) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    t = b.type

    for m in _SECRET_ATTR.finditer(b.body):
        out.append(
            _f(
                b, "CG-TF-006", Severity.CRITICAL, f"Hard-coded secret in '{m.group(1)}'",
                line=b.line + b.body[: m.start()].count("\n"),
                description="Secrets committed in Terraform code end up in version control history and in plan output.",
                remediation="Read the value from a variable marked sensitive, a secret manager (AWS Secrets Manager/SSM) or use managed passwords (manage_master_user_password = true).",
                fix=f'variable "{m.group(1)}" {{\n  type      = string\n  sensitive = true\n}}\n\n{m.group(1)} = var.{m.group(1)}',
                evidence=f'{m.group(1)} = "********"',
            )
        )

    if t in {"aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}:
        for offset, section in _ingress_sections(b):
            open_world = _OPEN_CIDR.search(section) or re.search(r'cidr_ipv[46]\s*=\s*"(0\.0\.0\.0/0|::/0)"', section)
            if not open_world:
                continue
            rng = _port_range(section)
            exposed = [name for port, name in _ADMIN_PORTS.items() if rng and rng[0] <= port <= rng[1]]
            line = b.line + b.body[:offset].count("\n")
            if exposed:
                out.append(
                    _f(
                        b, "CG-TF-002", Severity.CRITICAL, f"{', '.join(exposed)} open to the internet",
                        line=line,
                        description="Administrative or database ports reachable from 0.0.0.0/0 are continuously brute-forced and exploited.",
                        remediation="Restrict the source CIDR to known networks, or use SSM Session Manager / a bastion / VPN instead of public access.",
                        cis="CIS AWS 5.2",
                        fix='cidr_blocks = ["10.0.0.0/8"] # replace with your trusted network range',
                    )
                )
            else:
                out.append(
                    _f(
                        b, "CG-TF-003", Severity.MEDIUM, "Ingress allowed from the entire internet",
                        line=line,
                        description="The security group accepts traffic from any address. Confirm the service is intended to be public.",
                        remediation="Limit ingress to the load balancer or trusted CIDR ranges.",
                    )
                )

    if t == "aws_s3_bucket":
        acl = b.attr("acl")
        if acl in {"public-read", "public-read-write", "authenticated-read"}:
            out.append(
                _f(
                    b, "CG-TF-001", Severity.CRITICAL if acl == "public-read-write" else Severity.HIGH,
                    f"S3 bucket ACL is '{acl}'", line=b.line_of(r"^\s*acl\s*="),
                    description="Objects in the bucket are readable (or writable) by anyone on the internet.",
                    remediation="Use a private ACL and enable S3 Block Public Access. Serve public content through CloudFront with OAC.",
                    cis="CIS AWS 2.1.4", fix='acl = "private"',
                )
            )
        refs = [x for x in all_blocks if x.type == "aws_s3_bucket_public_access_block" and (f"{t}.{b.name}." in x.body)]
        if not refs:
            out.append(
                _f(
                    b, "CG-TF-004", Severity.MEDIUM, "S3 bucket has no Block Public Access configuration",
                    description="Without a public access block, a future ACL or bucket policy change can expose the bucket.",
                    remediation="Add an aws_s3_bucket_public_access_block with all four settings enabled.",
                    cis="CIS AWS 2.1.4",
                    fix=(
                        f'resource "aws_s3_bucket_public_access_block" "{b.name}" {{\n'
                        f"  bucket                  = aws_s3_bucket.{b.name}.id\n"
                        "  block_public_acls       = true\n  block_public_policy     = true\n"
                        "  ignore_public_acls      = true\n  restrict_public_buckets = true\n}"
                    ),
                )
            )
        versioned = b.has_block("versioning") or any(
            x.type == "aws_s3_bucket_versioning" and f"{t}.{b.name}." in x.body for x in all_blocks
        )
        if not versioned:
            out.append(
                _f(
                    b, "CG-TF-005", Severity.LOW, "S3 bucket versioning is not enabled",
                    description="Without versioning, deleted or overwritten objects (e.g. by ransomware) cannot be recovered.",
                    remediation="Enable versioning with aws_s3_bucket_versioning.",
                    fix=(
                        f'resource "aws_s3_bucket_versioning" "{b.name}" {{\n  bucket = aws_s3_bucket.{b.name}.id\n'
                        '  versioning_configuration {\n    status = "Enabled"\n  }\n}'
                    ),
                )
            )

    if t in {"aws_db_instance", "aws_rds_cluster"}:
        if (b.attr("publicly_accessible") or "").lower() == "true":
            out.append(
                _f(
                    b, "CG-TF-007", Severity.HIGH, "Database is publicly accessible",
                    line=b.line_of(r"^\s*publicly_accessible\s*="),
                    description="The database endpoint gets a public IP address and is reachable from the internet.",
                    remediation="Set publicly_accessible = false and reach the database from inside the VPC.",
                    cis="CIS AWS 2.3.3", fix="publicly_accessible = false",
                )
            )
        if (b.attr("storage_encrypted") or "").lower() != "true":
            out.append(
                _f(
                    b, "CG-TF-008", Severity.HIGH, "Database storage is not encrypted",
                    description="Snapshots and underlying volumes of the database are stored unencrypted.",
                    remediation="Set storage_encrypted = true (requires recreating an existing instance).",
                    cis="CIS AWS 2.3.1", fix="storage_encrypted = true\nkms_key_id        = aws_kms_key.db.arn",
                )
            )
        if (b.attr("deletion_protection") or "").lower() != "true":
            out.append(
                _f(
                    b, "CG-TF-016", Severity.LOW, "Database deletion protection is disabled",
                    description="The database can be destroyed by a single API call or an accidental terraform destroy.",
                    remediation="Set deletion_protection = true for production databases.",
                    fix="deletion_protection = true",
                )
            )

    if t == "aws_ebs_volume" and (b.attr("encrypted") or "").lower() != "true":
        out.append(
            _f(
                b, "CG-TF-009", Severity.MEDIUM, "EBS volume is not encrypted",
                description="Data at rest on the volume and its snapshots is not encrypted.",
                remediation="Set encrypted = true, and enable EBS encryption by default for the account.",
                cis="CIS AWS 2.2.1", fix="encrypted = true",
            )
        )

    if t in {"aws_instance", "aws_launch_template"}:
        tokens = None
        m = re.search(r"metadata_options\s*\{([^}]*)\}", b.body)
        if m:
            tm = re.search(r'http_tokens\s*=\s*"(\w+)"', m.group(1))
            tokens = tm.group(1) if tm else None
        if tokens != "required":
            out.append(
                _f(
                    b, "CG-TF-010", Severity.MEDIUM, "Instance metadata service v1 (IMDSv1) is allowed",
                    description="IMDSv1 can be abused through SSRF vulnerabilities to steal the instance's IAM credentials.",
                    remediation="Require IMDSv2 session tokens.",
                    cis="CIS AWS 5.6",
                    fix='metadata_options {\n  http_endpoint = "enabled"\n  http_tokens   = "required"\n}',
                )
            )
        if (b.attr("associate_public_ip_address") or "").lower() == "true":
            out.append(
                _f(
                    b, "CG-TF-017", Severity.LOW, "Instance receives a public IP address",
                    line=b.line_of(r"^\s*associate_public_ip_address\s*="),
                    description="The instance is directly addressable from the internet.",
                    remediation="Place instances in private subnets behind a load balancer or NAT.",
                    fix="associate_public_ip_address = false",
                )
            )

    if t in {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"} or (
        b.block_type == "data" and t == "aws_iam_policy_document"
    ):
        star_action = re.search(r'"?[Aa]ctions?"?\s*[:=]\s*\[?\s*"\*"', b.body)
        star_resource = re.search(r'"?[Rr]esources?"?\s*[:=]\s*\[?\s*"\*"', b.body)
        if star_action and star_resource:
            out.append(
                _f(
                    b, "CG-TF-011", Severity.CRITICAL, "IAM policy grants full administrative access (*:*)",
                    line=b.line + b.body[: star_action.start()].count("\n"),
                    description="The policy allows every action on every resource, violating least privilege.",
                    remediation="Grant only the specific actions and resource ARNs the principal needs.",
                    cis="CIS AWS 1.16",
                )
            )
        elif star_action:
            out.append(
                _f(
                    b, "CG-TF-012", Severity.HIGH, "IAM policy allows all actions",
                    line=b.line + b.body[: star_action.start()].count("\n"),
                    description="Wildcard actions grant far more permissions than intended, including future API actions.",
                    remediation="List explicit actions.",
                )
            )

    if t == "aws_kms_key" and (b.attr("enable_key_rotation") or "").lower() != "true":
        out.append(
            _f(
                b, "CG-TF-013", Severity.MEDIUM, "KMS key rotation is disabled",
                description="Long-lived key material increases the impact of a key compromise.",
                remediation="Enable automatic yearly key rotation.",
                cis="CIS AWS 3.6", fix="enable_key_rotation = true",
            )
        )

    if t == "aws_cloudtrail":
        if (b.attr("enable_log_file_validation") or "").lower() != "true":
            out.append(
                _f(
                    b, "CG-TF-014", Severity.MEDIUM, "CloudTrail log file validation is disabled",
                    description="Without validation, tampering with audit logs cannot be detected.",
                    remediation="Set enable_log_file_validation = true.",
                    cis="CIS AWS 3.2", fix="enable_log_file_validation = true",
                )
            )
        if (b.attr("is_multi_region_trail") or "").lower() != "true":
            out.append(
                _f(
                    b, "CG-TF-018", Severity.MEDIUM, "CloudTrail is not multi-region",
                    description="Activity in other regions (a common attacker technique) is not logged.",
                    remediation="Set is_multi_region_trail = true.",
                    cis="CIS AWS 3.1", fix="is_multi_region_trail = true",
                )
            )

    if t in {"aws_lb_listener", "aws_alb_listener"} and (b.attr("protocol") or "").upper() == "HTTP":
        if "redirect" not in b.body:
            out.append(
                _f(
                    b, "CG-TF-015", Severity.MEDIUM, "Load balancer listener serves plain HTTP",
                    description="Traffic, including credentials and session cookies, is sent unencrypted.",
                    remediation="Serve HTTPS with a TLS 1.2+ policy and redirect HTTP to HTTPS.",
                    fix='default_action {\n  type = "redirect"\n  redirect {\n    port        = "443"\n    protocol    = "HTTPS"\n    status_code = "HTTP_301"\n  }\n}',
                )
            )

    if t == "aws_eks_cluster":
        public = (b.attr("endpoint_public_access") or "true").lower() == "true"
        if public and "public_access_cidrs" not in b.body:
            out.append(
                _f(
                    b, "CG-TF-019", Severity.HIGH, "EKS API endpoint is public to the internet",
                    description="The Kubernetes API server is reachable from any IP address.",
                    remediation="Disable the public endpoint or restrict public_access_cidrs to trusted ranges.",
                    cis="CIS EKS 5.4.2",
                    fix='vpc_config {\n  endpoint_private_access = true\n  endpoint_public_access  = false\n}',
                )
            )
        if "enabled_cluster_log_types" not in b.body:
            out.append(
                _f(
                    b, "CG-TF-020", Severity.LOW, "EKS control plane logging is disabled",
                    description="API server and authenticator audit logs are not collected.",
                    remediation="Enable control plane logging.",
                    cis="CIS EKS 2.1.1",
                    fix='enabled_cluster_log_types = ["api", "audit", "authenticator"]',
                )
            )
    return out


def _nested(body: str, name: str) -> list[tuple[int, str]]:
    """(offset, text) of every nested `name { ... }` block in a resource body."""
    out = []
    for m in re.finditer(rf"\b{re.escape(name)}\s*\{{", body):
        depth, i = 0, m.end() - 1
        while i < len(body):
            if body[i] == "{":
                depth += 1
            elif body[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        out.append((m.start(), body[m.start(): i + 1]))
    return out


def _value(text: str, key: str) -> str | None:
    m = re.search(rf"(?m)^\s*{re.escape(key)}\s*=\s*(.+?)\s*$", text)
    return m.group(1).strip().strip('"') if m else None


def _is_true(value: str | None) -> bool:
    return (value or "").lower() == "true"


_PUBLIC_MEMBER = re.compile(r'"(allUsers|allAuthenticatedUsers)"')
_PRIMITIVE_ROLE = re.compile(r'(?m)^\s*role\s*=\s*"(roles/(?:owner|editor))"')
_GCP_ADMIN_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"}
_CLOUD_PLATFORM_SCOPE = re.compile(r'"(?:https://www\.googleapis\.com/auth/)?cloud-platform"')


def _firewall_ports(section: str) -> list[tuple[int, int]] | None:
    """Port ranges an `allow` block opens; None means every port."""
    proto = (_value(section, "protocol") or "").lower()
    pm = re.search(r"ports\s*=\s*\[([^\]]*)\]", section)
    if proto == "all" or not pm or not pm.group(1).strip():
        return None if proto in {"all", "tcp", "udp", ""} else []
    out = []
    for p in re.findall(r'"(\d+)(?:-(\d+))?"', pm.group(1)):
        out.append((int(p[0]), int(p[1] or p[0])))
    return out


def _check_gcp_block(b: Block) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    t = b.type

    if t == "google_storage_bucket":
        if not _is_true(b.attr("uniform_bucket_level_access")):
            out.append(_f(
                b, "CG-TF-GCP-001", Severity.MEDIUM, "Cloud Storage bucket does not use uniform bucket-level access",
                description="Object ACLs stay active, so individual objects can be shared outside the bucket's IAM policy.",
                remediation="Enable uniform bucket-level access and manage access with IAM only.",
                cis="CIS GCP 5.2", fix="uniform_bucket_level_access = true",
            ))
        if (b.attr("public_access_prevention") or "").lower() != "enforced":
            out.append(_f(
                b, "CG-TF-GCP-002", Severity.MEDIUM, "Cloud Storage public access prevention is not enforced",
                description="A later IAM change can make the bucket public. The storage.publicAccessPrevention organisation "
                            "policy can enforce this centrally instead.",
                remediation="Set public_access_prevention = \"enforced\" (or enforce the organisation policy).",
                cis="CIS GCP 5.1", fix='public_access_prevention = "enforced"',
            ))
        versioning = _nested(b.body, "versioning")
        if not versioning or not _is_true(_value(versioning[0][1], "enabled")):
            out.append(_f(
                b, "CG-TF-GCP-003", Severity.LOW, "Cloud Storage bucket versioning is not enabled",
                description="Deleted or overwritten objects cannot be recovered.",
                remediation="Enable object versioning (and a lifecycle rule to expire old versions).",
                fix="versioning {\n  enabled = true\n}",
            ))

    if t.startswith("google_") and "_iam_" in t:
        m = _PUBLIC_MEMBER.search(b.body)
        if m:
            out.append(_f(
                b, "CG-TF-GCP-004", Severity.CRITICAL, f"IAM grant to {m.group(1)}",
                line=b.line + b.body[: m.start()].count("\n"),
                description=f"{m.group(1)} means anyone on the internet"
                            + (" with a Google account" if m.group(1) == "allAuthenticatedUsers" else "")
                            + " gets the granted role on this resource.",
                remediation="Grant the role to specific users, groups or service accounts.",
                cis="CIS GCP 5.1",
            ))
        r = _PRIMITIVE_ROLE.search(b.body)
        if r and t.split("_iam_")[0] in {"google_project", "google_folder", "google_organization"}:
            out.append(_f(
                b, "CG-TF-GCP-005", Severity.HIGH, f"Primitive role {r.group(1)} granted",
                line=b.line + b.body[: r.start()].count("\n"),
                description="Owner and Editor grant broad access to almost every service, violating least privilege.",
                remediation="Use predefined or custom roles scoped to what the principal needs.",
                cis="CIS GCP 1.5",
            ))

    if t == "google_compute_firewall":
        direction = (b.attr("direction") or "INGRESS").upper()
        open_world = re.search(r'source_ranges\s*=\s*\[[^\]]*"(0\.0\.0\.0/0|::/0)"', b.body)
        if direction == "INGRESS" and open_world and not _is_true(b.attr("disabled")):
            exposed: list[str] = []
            for _, section in _nested(b.body, "allow"):
                ranges = _firewall_ports(section)
                for port, name in _GCP_ADMIN_PORTS.items():
                    if (ranges is None or any(a <= port <= z for a, z in ranges)) and name not in exposed:
                        exposed.append(name)
            line = b.line_of(r"^\s*source_ranges\s*=")
            if exposed:
                out.append(_f(
                    b, "CG-TF-GCP-006", Severity.CRITICAL, f"Firewall rule opens {', '.join(exposed)} to the internet", line=line,
                    description="Administrative or database ports reachable from 0.0.0.0/0 are continuously brute-forced and exploited.",
                    remediation="Restrict source_ranges to trusted networks, or use Identity-Aware Proxy TCP forwarding (35.235.240.0/20).",
                    cis="CIS GCP 3.6", fix='source_ranges = ["35.235.240.0/20"] # IAP TCP forwarding',
                ))
            elif _nested(b.body, "allow"):
                out.append(_f(
                    b, "CG-TF-GCP-007", Severity.MEDIUM, "Firewall rule allows ingress from the entire internet", line=line,
                    description="The rule accepts traffic from any address. Confirm the service is intended to be public.",
                    remediation="Limit source_ranges to the load balancer ranges or trusted CIDRs.",
                ))

    if t == "google_sql_database_instance":
        for _, net in _nested(b.body, "authorized_networks"):
            if re.search(r'value\s*=\s*"0\.0\.0\.0/0"', net):
                out.append(_f(
                    b, "CG-TF-GCP-008", Severity.CRITICAL, "Cloud SQL instance accepts connections from 0.0.0.0/0",
                    line=b.line_of(r"authorized_networks\s*\{"),
                    description="The database is reachable from any address on the internet.",
                    remediation="Remove the 0.0.0.0/0 authorised network; use private IP or the Cloud SQL Auth Proxy.",
                    cis="CIS GCP 6.5",
                ))
                break
        ssl_mode = (b.attr("ssl_mode") or "").upper()
        if not _is_true(b.attr("require_ssl")) and ssl_mode not in {"ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"}:
            out.append(_f(
                b, "CG-TF-GCP-009", Severity.MEDIUM, "Cloud SQL instance does not require SSL/TLS",
                description="Clients can connect without encryption in transit.",
                remediation="Set ssl_mode = \"ENCRYPTED_ONLY\" in ip_configuration.",
                cis="CIS GCP 6.4", fix='ssl_mode = "ENCRYPTED_ONLY"',
            ))
        backups = _nested(b.body, "backup_configuration")
        if not backups or not _is_true(_value(backups[0][1], "enabled")):
            out.append(_f(
                b, "CG-TF-GCP-010", Severity.HIGH, "Cloud SQL automated backups are not enabled",
                description="The database cannot be restored to an earlier state after data loss or corruption.",
                remediation="Enable automated backups (and point-in-time recovery for production).",
                cis="CIS GCP 6.7", fix="backup_configuration {\n  enabled                        = true\n  point_in_time_recovery_enabled = true\n}",
            ))
        if (b.attr("deletion_protection") or "").lower() == "false":
            out.append(_f(
                b, "CG-TF-GCP-011", Severity.LOW, "Cloud SQL deletion protection is disabled",
                line=b.line_of(r"^\s*deletion_protection\s*="),
                description="The instance can be destroyed by an accidental terraform destroy.",
                remediation="Keep deletion_protection = true for production databases.", fix="deletion_protection = true",
            ))

    if t == "google_container_cluster":
        if _is_true(b.attr("enable_legacy_abac")):
            out.append(_f(
                b, "CG-TF-GCP-012", Severity.HIGH, "GKE legacy ABAC authorisation is enabled",
                line=b.line_of(r"^\s*enable_legacy_abac\s*="),
                description="Legacy ABAC grants broad permissions that bypass Kubernetes RBAC.",
                remediation="Disable legacy ABAC and use RBAC.", cis="CIS GKE 5.8.3", fix="enable_legacy_abac = false",
            ))
        if not _is_true(b.attr("enable_private_nodes")):
            out.append(_f(
                b, "CG-TF-GCP-013", Severity.MEDIUM, "GKE nodes have public IP addresses",
                description="Nodes are directly addressable from the internet.",
                remediation="Create a private cluster (private_cluster_config.enable_private_nodes = true).",
                cis="CIS GKE 5.6.5", fix="private_cluster_config {\n  enable_private_nodes = true\n}",
            ))
        if not _nested(b.body, "master_authorized_networks_config"):
            out.append(_f(
                b, "CG-TF-GCP-014", Severity.MEDIUM, "GKE control plane accepts connections from any address",
                description="No master authorised networks are configured, so the API server is reachable from the internet.",
                remediation="Restrict control plane access with master_authorized_networks_config.",
                cis="CIS GKE 5.6.3",
            ))
        if not _nested(b.body, "workload_identity_config"):
            out.append(_f(
                b, "CG-TF-GCP-015", Severity.MEDIUM, "GKE Workload Identity is not enabled",
                description="Pods use the node service account, so any pod can act with the node's Google Cloud permissions.",
                remediation="Enable Workload Identity and bind Kubernetes service accounts to dedicated Google service accounts.",
                cis="CIS GKE 5.2.2", fix='workload_identity_config {\n  workload_pool = "${var.project_id}.svc.id.goog"\n}',
            ))
        np = _nested(b.body, "network_policy")
        if (b.attr("datapath_provider") or "").upper() != "ADVANCED_DATAPATH" and not (np and _is_true(_value(np[0][1], "enabled"))):
            out.append(_f(
                b, "CG-TF-GCP-016", Severity.LOW, "GKE network policy enforcement is not enabled",
                description="Kubernetes NetworkPolicies are not enforced, so every pod can reach every other pod.",
                remediation="Use Dataplane V2 (datapath_provider = \"ADVANCED_DATAPATH\") or enable network_policy.",
                cis="CIS GKE 5.6.7",
            ))

    if t in {"google_compute_instance", "google_compute_instance_template"}:
        for _, sa in _nested(b.body, "service_account"):
            email = _value(sa, "email")
            default_sa = not email or "-compute@developer.gserviceaccount.com" in email
            if default_sa and _CLOUD_PLATFORM_SCOPE.search(sa):
                out.append(_f(
                    b, "CG-TF-GCP-017", Severity.HIGH, "Instance uses the default service account with full cloud-platform scope",
                    line=b.line_of(r"service_account\s*\{"),
                    description="The default Compute service account often has Editor; with the cloud-platform scope any process "
                                "on the VM can use that access.",
                    remediation="Attach a dedicated least-privilege service account.",
                    cis="CIS GCP 4.2",
                ))
        if re.search(r'"?serial-port-enable"?\s*=\s*"?(true|TRUE|1)"?', b.body):
            out.append(_f(
                b, "CG-TF-GCP-018", Severity.MEDIUM, "Interactive serial port access is enabled",
                line=b.line_of(r"serial-port-enable"),
                description="The serial console accepts connections from any IP address and is not covered by firewall rules.",
                remediation="Remove the serial-port-enable metadata key.", cis="CIS GCP 4.5",
            ))
        if _nested(b.body, "access_config"):
            out.append(_f(
                b, "CG-TF-GCP-019", Severity.LOW, "Instance receives an external IP address",
                line=b.line_of(r"access_config\s*\{"),
                description="The instance is directly addressable from the internet.",
                remediation="Remove access_config and reach the instance through IAP, a load balancer or Cloud NAT.",
                cis="CIS GCP 4.9",
            ))
        shielded = _nested(b.body, "shielded_instance_config")
        if not shielded or not _is_true(_value(shielded[0][1], "enable_secure_boot")):
            out.append(_f(
                b, "CG-TF-GCP-020", Severity.LOW, "Shielded VM secure boot is not enabled",
                description="Boot-level malware and rootkits are not prevented.",
                remediation="Enable secure boot, vTPM and integrity monitoring.", cis="CIS GCP 4.8",
                fix="shielded_instance_config {\n  enable_secure_boot          = true\n  enable_vtpm                 = true\n"
                    "  enable_integrity_monitoring = true\n}",
            ))

    if t == "google_service_account_key":
        out.append(_f(
            b, "CG-TF-GCP-021", Severity.HIGH, "User-managed service account key created in Terraform",
            description="The private key is written to Terraform state in plain text and does not expire by default.",
            remediation="Use service account impersonation or Workload Identity Federation instead of keys.",
            cis="CIS GCP 1.4",
        ))

    if t == "google_kms_crypto_key":
        period = b.attr("rotation_period")
        seconds = int(period[:-1]) if period and re.fullmatch(r"\d+s", period) else None
        if seconds is None or seconds > 90 * 86400:
            out.append(_f(
                b, "CG-TF-GCP-022", Severity.MEDIUM, "Cloud KMS key is not rotated at least every 90 days",
                description="Long-lived key material increases the impact of a key compromise.",
                remediation="Set rotation_period to 7776000s (90 days) or less.", cis="CIS GCP 1.10",
                fix='rotation_period = "7776000s"',
            ))
    return out


def scan_terraform(files: list[ScanFile]) -> list[NormalizedFinding]:
    blocks: list[Block] = []
    for f in files:
        blocks.extend(parse_blocks(f))
    findings: list[NormalizedFinding] = []
    for b in blocks:
        findings.extend(_check_block(b, blocks))
        if b.type.startswith("google_"):
            findings.extend(_check_gcp_block(b))
    return findings
