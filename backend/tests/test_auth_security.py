import re

from app.core import totp
from app.db import system_session
from app.models import Notification, User
from app.models.enums import Plan
from tests.conftest import register, set_org

PASSWORD = "Str0ngPassw0rd"


def test_totp_rfc6238_vector():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # base32("12345678901234567890")
    assert totp.code_at(secret, 59) == "287082"
    assert totp.verify(secret, "287082", at=59) is not None
    assert totp.verify(secret, "000000", at=59) is None
    assert totp.verify(secret, "abc", at=59) is None


def _enable_mfa(client, headers) -> tuple[str, list[str]]:
    setup = client.post("/api/v1/auth/mfa/setup", headers=headers).json()
    r = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": totp.code_at(setup["secret"])})
    assert r.status_code == 200, r.text
    return setup["secret"], r.json()["recovery_codes"]


def test_mfa_login_flow_and_recovery_codes(client):
    headers = register(client)
    secret, codes = _enable_mfa(client, headers)
    # old bearer token is invalidated by the token_version bump
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
    client.cookies.clear()
    r = client.post("/api/v1/auth/login", json={"email": "owner@example.com", "password": PASSWORD}).json()
    assert r["mfa_required"] and r["access_token"] == "" and r["mfa_token"]
    bad = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": r["mfa_token"], "code": "000000"})
    assert bad.status_code == 401
    ok = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": r["mfa_token"], "code": codes[0]})
    assert ok.status_code == 200
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {ok.json()['access_token']}"}).json()
    assert me["mfa_enabled"] is True
    # recovery codes are single use
    r2 = client.post("/api/v1/auth/login", json={"email": "owner@example.com", "password": PASSWORD}).json()
    assert client.post("/api/v1/auth/mfa/verify", json={"mfa_token": r2["mfa_token"], "code": codes[0]}).status_code == 401


def test_account_lockout(client):
    register(client)
    for _ in range(8):
        assert client.post("/api/v1/auth/login", json={"email": "owner@example.com", "password": "Wrong-Passw0rd"}).status_code == 401
    # correct password is refused while locked, with the same generic message
    r = client.post("/api/v1/auth/login", json={"email": "owner@example.com", "password": PASSWORD})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid email or password"


def test_password_reset_and_session_revocation(client):
    headers = register(client)
    assert client.post("/api/v1/auth/password-reset/request", json={"email": "nobody@example.com"}).status_code == 202
    assert client.post("/api/v1/auth/password-reset/request", json={"email": "owner@example.com"}).status_code == 202
    with system_session() as db:
        note = db.query(Notification).filter(Notification.kind == "password_reset").one()
        assert note.status == "LOGGED" and note.sensitive
        token = re.search(r"token=([\w-]+)", note.body).group(1)
    weak = client.post("/api/v1/auth/password-reset/confirm", json={"token": token, "new_password": "weakpassword"})
    assert weak.status_code == 422
    r = client.post("/api/v1/auth/password-reset/confirm", json={"token": token, "new_password": "N3wStrongPassw0rd"})
    assert r.status_code == 204
    assert client.post("/api/v1/auth/password-reset/confirm", json={"token": token, "new_password": "N3wStrongPassw0rd2"}).status_code == 400
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401  # old sessions revoked
    client.cookies.clear()
    assert client.post("/api/v1/auth/login", json={"email": "owner@example.com", "password": "N3wStrongPassw0rd"}).status_code == 200


def test_org_mfa_requirement_and_suspension(client):
    headers = register(client)
    assert client.patch("/api/v1/organization", headers=headers, json={"require_mfa": True}).status_code == 409  # enrol first
    set_org(require_mfa=True)
    r = client.get("/api/v1/projects", headers=headers)
    assert r.status_code == 403 and r.json()["detail"] == "mfa_enrollment_required"
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200  # enrolment routes stay reachable
    set_org(require_mfa=False, status="SUSPENDED")
    assert client.get("/api/v1/projects", headers=headers).status_code == 403


def test_platform_admin_surface_hidden(client):
    headers = register(client)
    assert client.get("/api/v1/admin/tenants", headers=headers).status_code == 404
    with system_session() as db:
        u = db.query(User).one()
        u.is_platform_admin = True
        db.commit()
    tenants = client.get("/api/v1/admin/tenants", headers=headers)
    assert tenants.status_code == 200 and tenants.json()[0]["name"] == "Acme"
    pkg = client.put("/api/v1/admin/packages/STARTER", headers=headers, json={
        "name": "Starter", "monthly_price_usd": 149, "modules": ["cspm"], "limits": {"scans_per_month": 20, "max_cloud_accounts": 1}})
    assert pkg.status_code == 200 and pkg.json()["modules"] == ["cspm"]
    t = tenants.json()[0]
    assert client.patch(f"/api/v1/admin/tenants/{t['id']}", headers=headers, json={"plan": "STARTER"}).json()["package"] == "Starter"
    me = client.get("/api/v1/auth/me", headers=headers).json()
    assert me["modules"] == ["cspm"]
    events = client.get("/api/v1/admin/audit-events", headers=headers).json()
    assert {"admin.package_updated", "admin.tenant_updated", "auth.register"} <= {e["action"] for e in events}


def test_invitation_flow(client):
    headers = register(client)
    invite = {"email": "analyst@example.com", "role": "VIEWER"}
    assert client.post("/api/v1/members/invitations", headers=headers, json=invite).status_code == 402  # trial: 1 user
    set_org(plan=Plan.ESSENTIAL)
    r = client.post("/api/v1/members/invitations", headers=headers, json=invite)
    assert r.status_code == 201
    with system_session() as db:
        token = re.search(r"token=([\w-]+)", db.query(Notification).filter(Notification.kind == "invitation").one().body).group(1)
    info = client.get(f"/api/v1/auth/invitations/{token}").json()
    assert info["organization_name"] == "Acme" and not info["existing_account"]
    client.cookies.clear()
    acc = client.post("/api/v1/auth/invitations/accept", json={"token": token, "password": "An4lystPassw0rd", "full_name": "Ana"})
    assert acc.status_code == 200
    viewer = {"Authorization": f"Bearer {acc.json()['access_token']}"}
    assert client.get("/api/v1/auth/me", headers=viewer).json()["role"] == "VIEWER"
    assert client.post("/api/v1/projects", headers=viewer, json={"name": "nope"}).status_code == 403
    members = client.get("/api/v1/members", headers=headers).json()
    assert {m["email"] for m in members} == {"owner@example.com", "analyst@example.com"}
