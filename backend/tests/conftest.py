import os
import shutil
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="cloudguard-test-"))
os.environ.update(
    {
        "ENVIRONMENT": "test",
        "DATABASE_URL": f"sqlite:///{(_TMP / 'test.db').as_posix()}",
        "STORAGE_DIR": str(_TMP / "storage"),
        "QUEUE_MODE": "eager",
        "ENABLED_SCANNERS": '["builtin"]',
        "LOGIN_RATE_LIMIT_PER_MINUTE": "1000",
        "API_RATE_LIMIT_PER_MINUTE": "100000",
        "SCHEDULER_MODE": "off",
        "AWS_PLATFORM_ACCOUNT_ID": "444455556666",
    }
)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.api.deps import api_limiter, ingest_limiter, login_limiter  # noqa: E402
from app.core.plans import invalidate_cache  # noqa: E402
from app.db import engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Base  # noqa: E402

SAMPLES = Path(__file__).resolve().parents[2] / "samples"


@pytest.fixture(autouse=True)
def _db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    login_limiter.reset()
    ingest_limiter.reset()
    api_limiter.reset()
    invalidate_cache()
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def register(client: TestClient, email="owner@example.com", org="Acme") -> dict:
    r = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "Str0ngPassw0rd", "full_name": "Owner", "organization_name": org},
    )
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
def auth(client):
    return register(client)


def pytest_sessionfinish(session, exitstatus):
    engine.dispose()
    shutil.rmtree(_TMP, ignore_errors=True)


def set_org(email: str = "owner@example.com", **fields) -> None:
    """Directly adjust the organization of a user (package, demo flag ...) for a test."""
    from app.db import system_session
    from app.models import Membership, User

    with system_session() as db:
        user = db.query(User).filter(User.email == email).one()
        org = db.query(Membership).filter(Membership.user_id == user.id).first().organization
        for k, v in fields.items():
            setattr(org, k, v)
        db.commit()
