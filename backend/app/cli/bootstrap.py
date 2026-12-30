"""First-deploy bootstrap for hosted environments (staging / production). Idempotent.

    python -m app.cli.bootstrap

- BOOTSTRAP_ADMIN_EMAIL + BOOTSTRAP_ADMIN_PASSWORD: creates that platform administrator if no user
  with the e-mail exists. Nothing is created with a built-in default password. In production the
  admin must enrol MFA at first sign-in.
- SEED_DEMO=true + DEMO_USER_EMAIL + DEMO_USER_PASSWORD: seeds the labelled demo organization
  (fictional data, is_demo=True, every assessment source=DEMO). Leave unset outside staging.

Existing users are never modified (passwords are not reset by a redeploy).
"""

from __future__ import annotations

import os
import sys

from app.core.security import hash_password, validate_password_strength
from app.db import system_session
from app.models import User
from app.repositories import get_user_by_email


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def _strong(password: str, label: str) -> bool:
    try:
        validate_password_strength(password)
    except ValueError as exc:
        print(f"{label}: {exc}", file=sys.stderr)
        return False
    if len(password) < 12:
        print(f"{label}: use at least 12 characters", file=sys.stderr)
        return False
    return True


def ensure_admin(email: str, password: str) -> bool:
    with system_session() as db:
        if get_user_by_email(db, email.lower()):
            print(f"Platform admin {email}: already exists (unchanged).")
            return True
        db.add(User(email=email.lower(), full_name="Platform Admin", password_hash=hash_password(password), is_platform_admin=True))
        db.commit()
    print(f"Platform admin {email}: created.")
    return True


def main() -> int:
    ok = True
    admin_email, admin_password = _env("BOOTSTRAP_ADMIN_EMAIL"), _env("BOOTSTRAP_ADMIN_PASSWORD")
    if admin_email and admin_password:
        ok = _strong(admin_password, "BOOTSTRAP_ADMIN_PASSWORD") and ensure_admin(admin_email, admin_password)
    elif admin_email or admin_password:
        print("Set both BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD (skipped).", file=sys.stderr)

    if _env("SEED_DEMO").lower() in ("1", "true", "yes"):
        demo_email, demo_password = _env("DEMO_USER_EMAIL"), _env("DEMO_USER_PASSWORD")
        if not demo_email or not demo_password:
            print("SEED_DEMO needs DEMO_USER_EMAIL and DEMO_USER_PASSWORD (skipped).", file=sys.stderr)
            ok = False
        elif _strong(demo_password, "DEMO_USER_PASSWORD"):
            from app.cli.seed_demo import seed

            seed(demo_email.lower(), demo_password)
        else:
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
