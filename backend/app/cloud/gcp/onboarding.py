"""Customer-facing templates for read-only GCP access.

A custom role with exactly the permissions the collector uses (no data access: no
storage.objects.*, secretmanager.versions.access, cloudsql export, BigQuery data ...), a
dedicated service account whose description carries the CloudGuard verification token, and
- hosted mode only - Token Creator for the CloudGuard platform identity on that one account.
"""

from __future__ import annotations

PERMISSIONS = [
    "resourcemanager.projects.get",
    "resourcemanager.projects.getIamPolicy",
    "iam.serviceAccounts.get",
    "iam.serviceAccounts.list",
    "iam.serviceAccountKeys.list",
    "orgpolicy.policy.get",
    "storage.buckets.list",
    "storage.buckets.get",
    "storage.buckets.getIamPolicy",
    "compute.projects.get",
    "compute.firewalls.list",
    "compute.networks.list",
    "compute.subnetworks.list",
    "compute.instances.list",
    "cloudsql.instances.list",
    "container.clusters.list",
    "logging.sinks.list",
    "securitycenter.findings.list",
]
ROLE_ID = "cloudguardReadOnly"
SA_NAME = "cloudguard-reader"


def commands(project: str, verification_token: str, platform_identity: str | None) -> str:
    sa = f"{SA_NAME}@{project}.iam.gserviceaccount.com"
    lines = [
        f"PROJECT={project}",
        f"gcloud iam roles create {ROLE_ID} --project=$PROJECT --title='CloudGuard read-only' \\",
        "  --description='Read-only configuration access for CloudGuard (no data access)' --stage=GA \\",
        f"  --permissions={','.join(PERMISSIONS)}",
        f"gcloud iam service-accounts create {SA_NAME} --project=$PROJECT --display-name='CloudGuard read-only' \\",
        f"  --description='CloudGuard assessment {verification_token}'",
        f"gcloud projects add-iam-policy-binding $PROJECT --member=serviceAccount:{sa} \\",
        f"  --role=projects/$PROJECT/roles/{ROLE_ID} --condition=None",
    ]
    if platform_identity:
        lines += [
            "# hosted mode only: let the CloudGuard platform identity mint short-lived tokens for this one service account",
            f"gcloud iam service-accounts add-iam-policy-binding {sa} --project=$PROJECT \\",
            f"  --member=serviceAccount:{platform_identity} --role=roles/iam.serviceAccountTokenCreator",
        ]
    return "\n".join(lines)


def terraform(project: str, verification_token: str, platform_identity: str | None) -> str:
    perms = ",\n    ".join(f'"{p}"' for p in PERMISSIONS)
    tf = f'''resource "google_project_iam_custom_role" "cloudguard" {{
  project     = "{project}"
  role_id     = "{ROLE_ID}"
  title       = "CloudGuard read-only"
  description = "Read-only configuration access for CloudGuard (no data access)"
  permissions = [
    {perms}
  ]
}}

resource "google_service_account" "cloudguard" {{
  project      = "{project}"
  account_id   = "{SA_NAME}"
  display_name = "CloudGuard read-only"
  description  = "CloudGuard assessment {verification_token}"
}}

resource "google_project_iam_member" "cloudguard" {{
  project = "{project}"
  role    = google_project_iam_custom_role.cloudguard.id
  member  = "serviceAccount:${{google_service_account.cloudguard.email}}"
}}
'''
    if platform_identity:
        tf += f'''
# hosted mode only
resource "google_service_account_iam_member" "cloudguard_platform" {{
  service_account_id = google_service_account.cloudguard.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:{platform_identity}"
}}
'''
    return tf


def onboarding_bundle(project: str, verification_token: str, platform_identity: str | None, account_name: str, hosted: bool) -> dict:
    project = project or "<project-id>"
    identity = platform_identity if hosted else None
    return {
        "provider": "GCP",
        "verification_token": verification_token,
        "service_account": f"{SA_NAME}@{project}.iam.gserviceaccount.com",
        "platform_identity": identity,
        "platform_identity_configured": bool(platform_identity) or not hosted,
        "permissions": PERMISSIONS,
        "gcloud": commands(project, verification_token, identity),
        "terraform": terraform(project, verification_token, identity),
        "collector_command": f'gcloud auth application-default login   # or workload identity federation in CI\n'
                             f'cloudguard collect gcp --project {project} --account "{account_name}" --upload',
        "notes": [
            "Read-only: the custom role contains only get/list/getIamPolicy permissions for configuration metadata; "
            "no object, secret, database or log-entry contents.",
            "Tokens are requested with the cloud-platform.read-only scope and expire after 15 minutes; no key is created or stored.",
            "The verification token in the service account description prevents another CloudGuard tenant from using your service account.",
            "Security Command Center findings are included when SCC is activated and securitycenter.findings.list is granted; "
            "otherwise that section is reported as not assessed.",
            "For many projects, create the role at organisation level and bind it on a folder instead of per project.",
        ],
    }
