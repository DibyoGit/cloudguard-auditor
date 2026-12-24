from enum import StrEnum


class ScanStatus(StrEnum):
    PENDING = "PENDING"
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


ACTIVE_SCAN_STATUSES = {ScanStatus.PENDING, ScanStatus.QUEUED, ScanStatus.RUNNING}


class ScanType(StrEnum):
    """What the customer asked us to assess. AUTO detects the kind of every uploaded file."""

    AUTO = "AUTO"
    DOCKERFILE = "DOCKERFILE"
    KUBERNETES = "KUBERNETES"
    TERRAFORM = "TERRAFORM"
    GITLAB_CI = "GITLAB_CI"
    GITHUB_ACTIONS = "GITHUB_ACTIONS"


class ArtifactKind(StrEnum):
    """Detected type of a single uploaded file. Also used as the finding category."""

    DOCKERFILE = "DOCKERFILE"
    KUBERNETES = "KUBERNETES"
    TERRAFORM = "TERRAFORM"
    GITLAB_CI = "GITLAB_CI"
    GITHUB_ACTIONS = "GITHUB_ACTIONS"
    DEPENDENCIES = "DEPENDENCIES"  # lockfiles / manifests scanned for vulnerable packages (CLI only)
    CONTAINER_IMAGE = "CONTAINER_IMAGE"  # built images scanned for OS/package CVEs (CLI only)
    UNKNOWN = "UNKNOWN"


class ScanSource(StrEnum):
    UPLOAD = "UPLOAD"  # files uploaded through the web app and scanned by our worker
    CLI = "CLI"  # scanned in the customer's environment; only findings were sent
    AWS_API = "AWS_API"  # read-only cross-account role assumed by the platform
    GCP_API = "GCP_API"  # read-only service account impersonated by the platform
    COLLECTOR = "COLLECTOR"  # snapshot pushed by the customer-side collector
    DEMO = "DEMO"  # demo fixture


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}


class FindingStatus(StrEnum):
    OPEN = "OPEN"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    RESOLVED = "RESOLVED"


class MembershipRole(StrEnum):
    OWNER = "OWNER"
    ADMIN = "ADMIN"
    MEMBER = "MEMBER"
    VIEWER = "VIEWER"


WRITE_ROLES = {MembershipRole.OWNER, MembershipRole.ADMIN, MembershipRole.MEMBER}


class ScannerRunStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


class Plan(StrEnum):
    """Package codes. Definitions (modules, limits, prices) live in the `packages` table,
    seeded from app/core/plans.py defaults and editable by platform administrators."""

    FREE = "FREE"  # trial
    ESSENTIAL = "ESSENTIAL"
    PROFESSIONAL = "PROFESSIONAL"
    ADVANCED = "ADVANCED"
    DEVELOPER = "DEVELOPER"  # legacy
    CONSULTANCY = "CONSULTANCY"  # legacy


class Module(StrEnum):
    """The five product modules. Every assessment run, finding and entitlement names one."""

    CSPM = "cspm"
    DEVSECOPS = "devsecops"
    COMPLIANCE = "compliance"
    FINOPS = "finops"
    CLOUDOPS = "cloudops"


class Provider(StrEnum):
    AWS = "AWS"
    GCP = "GCP"
    AZURE = "AZURE"
    KUBERNETES = "KUBERNETES"


class IntegrationMode(StrEnum):
    ASSUME_ROLE = "ASSUME_ROLE"  # platform assumes a read-only cross-account role with an External ID
    COLLECTOR = "COLLECTOR"  # customer runs the CloudGuard CLI collector and pushes a snapshot
    DEMO = "DEMO"  # clearly labelled demo fixtures; never presented as live data


class AccountStatus(StrEnum):
    PENDING = "PENDING"  # created, role not yet verified
    CONNECTED = "CONNECTED"
    ERROR = "ERROR"
    DISABLED = "DISABLED"


class RemediationStatus(StrEnum):
    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    RESOLVED = "RESOLVED"  # verified: no longer reported by the latest assessment
    RISK_ACCEPTED = "RISK_ACCEPTED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


OPEN_REMEDIATION = {RemediationStatus.OPEN, RemediationStatus.IN_PROGRESS}


class ControlStatus(StrEnum):
    COMPLIANT = "COMPLIANT"
    PARTIALLY_COMPLIANT = "PARTIALLY_COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    NOT_ASSESSED = "NOT_ASSESSED"


class EvidenceSource(StrEnum):
    AUTOMATED = "AUTOMATED"
    MANUAL = "MANUAL"


class OrgStatus(StrEnum):
    TRIAL = "TRIAL"
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"


class ScheduleKind(StrEnum):
    ASSESSMENT = "ASSESSMENT"
    EXECUTIVE_REPORT = "EXECUTIVE_REPORT"


class Frequency(StrEnum):
    DAILY = "DAILY"
    WEEKLY = "WEEKLY"
    MONTHLY = "MONTHLY"


class TokenPurpose(StrEnum):
    PASSWORD_RESET = "PASSWORD_RESET"
    INVITATION = "INVITATION"
