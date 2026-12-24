"""Read-only access to Google Cloud.

Two ways to obtain credentials, neither stores a key:

* Hosted (``ASSUME_ROLE`` integration mode): the platform's own identity (workload identity /
  attached service account, resolved by Application Default Credentials) **impersonates** a
  service account in the customer's project. The customer grants the platform identity
  ``roles/iam.serviceAccountTokenCreator`` on that one service account only. Tokens are
  short-lived (GCP_IMPERSONATION_LIFETIME_SECONDS, default 15 minutes) and requested with the
  ``cloud-platform.read-only`` OAuth scope, so they cannot change anything even if the
  service account had write roles.
* Collector (``cloudguard collect gcp``): Application Default Credentials of whoever runs it
  in the customer's environment (gcloud user, CI workload identity federation, GCE/GKE
  metadata), with the same read-only scope.

Confused-deputy protection (GCP has no External ID): the customer must put the account's
CloudGuard verification token (``cg-...``, generated per registered account) into the service
account's *description*. The platform refuses to use a service account whose description does
not carry the token of the CloudGuard account that requested it, so one tenant cannot point
CloudGuard at another tenant's service account.
"""

from __future__ import annotations

import re
from typing import Any

from app.cloud.common import CloudAccessError
from app.core.config import get_settings

READ_ONLY_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"
SA_EMAIL_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$")
PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
MAX_PAGES = 50


class GcpAccessError(CloudAccessError):
    """Credentials could not be obtained, impersonation was refused, or the verification token is missing."""


class GcpApiError(Exception):
    """A single API call failed (recorded as a coverage gap by the collector)."""

    def __init__(self, status: int, reason: str):
        super().__init__(f"{status} {reason}")
        self.status = status
        self.reason = reason


class GcpClient:
    """Minimal JSON REST client over an authorised ``requests`` session (google-auth).

    Only GET requests and the read-only ``getIamPolicy`` / ``getEffectivePolicy`` POST methods are issued."""

    READ_POSTS = (":getIamPolicy",)

    def __init__(self, session: Any, timeout: int = 30):
        self._s = session
        self.timeout = timeout

    def _check(self, resp) -> dict:
        if resp.status_code >= 400:
            reason = ""
            try:
                body = resp.json()
                err = body.get("error") if isinstance(body, dict) else None
                reason = (err.get("status") or err.get("message") or "") if isinstance(err, dict) else str(err or "")
            except ValueError:
                reason = resp.reason or ""
            raise GcpApiError(resp.status_code, str(reason)[:200])
        try:
            return resp.json() if resp.content else {}
        except ValueError:
            raise GcpApiError(resp.status_code, "invalid JSON") from None

    def get(self, url: str, params: dict | None = None) -> dict:
        return self._check(self._s.get(url, params=params or {}, timeout=self.timeout))

    def post_read(self, url: str, body: dict | None = None) -> dict:
        if not url.endswith(self.READ_POSTS):
            raise ValueError("only read-only POST methods are allowed")
        return self._check(self._s.post(url, json=body or {}, timeout=self.timeout))

    def pages(self, url: str, key: str, params: dict | None = None, limit: int = 2000) -> list:
        out: list = []
        params = dict(params or {})
        for _ in range(MAX_PAGES):
            data = self.get(url, params)
            items = data.get(key)
            if isinstance(items, dict):  # aggregatedList: {"zones/x": {"instances": [...]}}
                for scope in items.values():
                    if isinstance(scope, dict):
                        for v in scope.values():
                            if isinstance(v, list):
                                out.extend(v)
            elif isinstance(items, list):
                out.extend(items)
            token = data.get("nextPageToken")
            if not token or len(out) >= limit:
                break
            params["pageToken"] = token
        return out[:limit]


def _session(credentials) -> GcpClient:
    from google.auth.transport.requests import AuthorizedSession

    return GcpClient(AuthorizedSession(credentials))


def default_client() -> GcpClient:
    """Application Default Credentials with the read-only scope (collector mode)."""
    try:
        import google.auth
        from google.auth.exceptions import DefaultCredentialsError

        creds, _ = google.auth.default(scopes=[READ_ONLY_SCOPE])
    except DefaultCredentialsError as exc:
        raise GcpAccessError("NoCredentials", f"No Google credentials found: {exc}") from None
    return _session(creds)


def impersonate(service_account: str) -> GcpClient:
    """Short-lived, read-only token for the customer's service account (hosted mode)."""
    if not SA_EMAIL_RE.match(service_account or ""):
        raise GcpAccessError("InvalidServiceAccount", "The service account e-mail is not valid")
    try:
        import google.auth
        from google.auth import impersonated_credentials
        from google.auth.exceptions import DefaultCredentialsError

        source, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        creds = impersonated_credentials.Credentials(
            source_credentials=source, target_principal=service_account, target_scopes=[READ_ONLY_SCOPE],
            lifetime=get_settings().gcp_impersonation_lifetime_seconds,
        )
    except DefaultCredentialsError:
        raise GcpAccessError("NoPlatformCredentials", "The platform has no Google identity configured") from None
    return _session(creds)


def check_service_account(client: GcpClient, service_account: str, verification_token: str) -> dict:
    """Confused-deputy check: the service account description must contain this account's token."""
    try:
        sa = client.get(f"https://iam.googleapis.com/v1/projects/-/serviceAccounts/{service_account}")
    except GcpApiError as exc:
        raise GcpAccessError("ImpersonationFailed" if exc.status in (401, 403) else "ServiceAccountNotFound",
                             f"Could not read the service account ({exc.status} {exc.reason}). Check the Token Creator grant.") from None
    except Exception as exc:  # noqa: BLE001 - google-auth raises RefreshError etc. when impersonation is refused
        raise GcpAccessError("ImpersonationFailed", f"Impersonation was refused: {type(exc).__name__}") from None
    if not verification_token or verification_token not in str(sa.get("description") or ""):
        raise GcpAccessError("VerificationTokenMissing",
                             f"Add the verification token {verification_token} to the service account's description.")
    return sa


def verify(service_account: str, verification_token: str, project_id: str) -> str:
    client = impersonate(service_account)
    check_service_account(client, service_account, verification_token)
    try:
        project = client.get(f"https://cloudresourcemanager.googleapis.com/v3/projects/{project_id}")
    except GcpApiError as exc:
        raise GcpAccessError("ProjectNotVisible", f"The service account cannot read project {project_id} ({exc.status}).") from None
    return str(project.get("projectId") or project_id)
