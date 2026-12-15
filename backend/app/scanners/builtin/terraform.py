"""Terraform rules (AWS focus, CIS AWS Foundations Benchmark references).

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


def scan_terraform(files: list[ScanFile]) -> list[NormalizedFinding]:
    blocks: list[Block] = []
    for f in files:
        blocks.extend(parse_blocks(f))
    findings: list[NormalizedFinding] = []
    for b in blocks:
        findings.extend(_check_block(b, blocks))
    return findings
