"""Hosted-deployment support: database URL handling, S3-compatible storage, invite-only sign-up,
trusted client-IP header, derived encryption keys, the database role script, bootstrap and the
Render Blueprint."""

import uuid
from pathlib import Path

import pytest
import yaml

from app.core.config import Settings, get_settings
from tests.conftest import register

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def settings_override():
    """Temporarily change attributes of the cached settings object."""
    s = get_settings()
    saved: dict = {}

    def set_(**kw):
        for k, v in kw.items():
            saved.setdefault(k, getattr(s, k))
            setattr(s, k, v)

    yield set_
    for k, v in saved.items():
        setattr(s, k, v)


def test_database_urls_for_managed_postgres():
    s = Settings(database_url="postgresql://owner:ownerpw@db.internal:5432/cloudguard",
                 app_db_user="cloudguard_app", app_db_password="app-secret-0123456789")
    assert s.database_owner_url == "postgresql+psycopg://owner:ownerpw@db.internal:5432/cloudguard"
    assert s.database_url == "postgresql+psycopg://cloudguard_app:app-secret-0123456789@db.internal:5432/cloudguard"
    plain = Settings(database_url="postgres://u:p@h/db")
    assert plain.database_url == plain.database_owner_url == "postgresql+psycopg://u:p@h/db"
    sqlite = Settings(database_url="sqlite:///x.db", app_db_user="a", app_db_password="b" * 20)
    assert sqlite.database_url == "sqlite:///x.db"
    with pytest.raises(ValueError):
        Settings(storage_backend="s3", s3_bucket="")


def test_invite_only_registration(client, settings_override):
    settings_override(registration_mode="invite")
    r = client.post("/api/v1/auth/register", json={"email": "x@example.com", "password": "Str0ngPassw0rd", "full_name": "Xavier Example",
                                                     "organization_name": "Example Org"})
    assert r.status_code == 403 and "invitation" in r.json()["detail"]
    settings_override(registration_mode="open")
    register(client)


def test_client_ip_header(settings_override):
    from starlette.requests import Request

    from app.api.deps import client_ip

    req = Request({"type": "http", "headers": [(b"cf-connecting-ip", b"203.0.113.7")], "client": ("10.0.0.5", 1234)})
    assert client_ip(req) == "10.0.0.5"  # header ignored unless configured
    settings_override(client_ip_header="cf-connecting-ip")
    assert client_ip(req) == "203.0.113.7"


def test_encryption_key_may_be_any_long_secret(settings_override):
    from app.core import crypto

    settings_override(data_encryption_key="render-generated-secret-value-0123456789abcdef")
    crypto._fernet.cache_clear()
    try:
        token = crypto.encrypt("totp-seed")
        assert token != "totp-seed" and crypto.decrypt(token) == "totp-seed"
    finally:
        crypto._fernet.cache_clear()


def test_s3_storage_roundtrip(settings_override, monkeypatch):
    from moto import mock_aws

    from app.services import storage as st

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with mock_aws():
        import boto3

        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket="cg-test")
        settings_override(storage_backend="s3", s3_bucket="cg-test", s3_prefix="staging", s3_region="us-east-1")
        s3 = st.S3Storage(client=client)
        org, scan = uuid.uuid4(), uuid.uuid4()
        key = s3.new_key(org, scan, "reports", ".pdf")
        s3.save(key, b"%PDF-1.7")
        assert s3.exists(key) and s3.read(key) == b"%PDF-1.7"
        assert client.head_object(Bucket="cg-test", Key=f"staging/{key}")  # prefixed object name
        other = s3.new_key(org, uuid.uuid4())
        s3.save(other, b"x")
        s3.delete_scan(org, scan)
        assert not s3.exists(key) and s3.exists(other)
        with pytest.raises(FileNotFoundError):
            s3.read(key)
        s3.delete_organization(org)
        assert not s3.exists(other)
        for bad in ("../etc/passwd", "/abs", "a//b", ""):
            with pytest.raises(st.StorageError):
                s3.save(bad, b"x")
        s3.delete(s3.new_key(org, scan))  # deleting a missing object is not an error


def test_local_storage_delete(tmp_path):
    from app.services.storage import LocalStorage, StorageError

    store = LocalStorage(tmp_path)
    org = uuid.uuid4()
    k = store.new_key(org, uuid.uuid4())
    store.save(k, b"x")
    store.delete(k)
    assert not store.exists(k)
    store.save(k, b"x")
    store.delete_organization(org)
    assert not store.exists(k)
    with pytest.raises(StorageError):
        store.delete_prefix("../outside")


def test_db_setup_statements_and_noop_on_sqlite():
    from app.cli import db_setup

    stmts = db_setup.statements("cloudguard_app", 'own"er', "cloud guard")
    assert 'GRANT CONNECT ON DATABASE "cloud guard" TO cloudguard_app' in stmts
    assert any('FOR ROLE "own""er"' in s for s in stmts)
    assert any("REVOKE DELETE, TRUNCATE ON audit_events" in s for s in stmts)
    assert not db_setup.ROLE_RE.match("app; DROP TABLE users")
    assert db_setup.main() == 0  # tests run on SQLite without APP_DB_USER: nothing to do


def test_bootstrap_admin(monkeypatch):
    from app.cli import bootstrap
    from app.db import system_session
    from app.models import User

    monkeypatch.setenv("BOOTSTRAP_ADMIN_EMAIL", "Ops@Example.com")
    monkeypatch.setenv("BOOTSTRAP_ADMIN_PASSWORD", "weak")
    monkeypatch.delenv("SEED_DEMO", raising=False)
    assert bootstrap.main() == 1
    with system_session() as db:
        assert db.query(User).filter(User.email == "ops@example.com").first() is None

    monkeypatch.setenv("BOOTSTRAP_ADMIN_PASSWORD", "Sufficiently-L0ng-Secret")
    assert bootstrap.main() == 0 and bootstrap.main() == 0  # idempotent
    with system_session() as db:
        users = db.query(User).filter(User.email == "ops@example.com").all()
        assert len(users) == 1 and users[0].is_platform_admin


def test_render_blueprint_keeps_secrets_out_of_git():
    bp = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))
    groups = {g["name"]: g for g in bp["envVarGroups"]}
    names = {s["name"] for s in bp["services"]} | {d["name"] for d in bp["databases"]}
    secret_words = ("SECRET", "PASSWORD", "KEY", "TOKEN")
    entries = [e for g in groups.values() for e in g["envVars"]]
    for svc in bp["services"]:
        for e in svc.get("envVars", []):
            if "fromGroup" in e:
                assert e["fromGroup"] in groups
            elif "fromService" in e:
                assert e["fromService"]["name"] in names
            elif "fromDatabase" in e:
                assert e["fromDatabase"]["name"] in names
            else:
                entries.append(e)
    for e in entries:
        if any(w in e["key"] for w in secret_words) and e["key"] != "S3_ACCESS_KEY_ID":
            assert e.get("generateValue") or e.get("sync") is False, e["key"]
    public = [s for s in bp["services"] if s["type"] == "web"]
    assert [s["name"] for s in public] == ["cloudguard-frontend"], "only the frontend is internet-facing"
    assert all(s.get("ipAllowList") == [] for s in bp["services"] if s["type"] == "keyvalue")
    assert all(d.get("ipAllowList") == [] for d in bp["databases"])
    shared = {e["key"]: e.get("value") for e in groups["cloudguard-shared"]["envVars"]}
    assert shared["ENVIRONMENT"] == "production" and shared["REGISTRATION_MODE"] == "invite" and shared["STORAGE_BACKEND"] == "s3"


@pytest.mark.skipif(not __import__("os").environ.get("TEST_POSTGRES_URL"), reason="needs TEST_POSTGRES_URL (CI)")
def test_db_setup_creates_least_privilege_role(settings_override):
    import os

    from sqlalchemy import create_engine, text

    from app.cli import db_setup

    owner = Settings(database_url=os.environ["TEST_POSTGRES_URL"]).database_owner_url
    settings_override(database_owner_url=owner, app_db_user="cg_render_app", app_db_password="render-app-password-0123")
    assert db_setup.main() == 0
    assert db_setup.main() == 0  # idempotent (ALTER on the second run)
    engine = create_engine(owner)
    with engine.connect() as conn:
        row = conn.execute(text("SELECT rolsuper, rolbypassrls, rolcreaterole, rolcanlogin FROM pg_roles WHERE rolname = 'cg_render_app'")).one()
        assert tuple(row) == (False, False, False, True)
        conn.execute(text("DROP OWNED BY cg_render_app"))
        conn.execute(text("DROP ROLE cg_render_app"))
        conn.commit()
    engine.dispose()
