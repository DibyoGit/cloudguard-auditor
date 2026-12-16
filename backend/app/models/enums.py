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
    FREE = "FREE"
    DEVELOPER = "DEVELOPER"
    PROFESSIONAL = "PROFESSIONAL"
    CONSULTANCY = "CONSULTANCY"
