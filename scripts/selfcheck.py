#!/usr/bin/env python
"""Offline end-to-end self-check: no PostgreSQL, Redis, or pre-set environment.

The script forces an in-memory SQLite database and a generated JWT secret before
importing the application, seeds two fictional users, and walks through AC1-AC6.
Every check prints a CASE line; failures exit non-zero.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("JWT_SECRET", "selfcheck-" + secrets.token_urlsafe(40))
os.environ["APP_ENV"] = "development"
os.environ["DATABASE_URL"] = "sqlite+pysqlite:///:memory:"
os.environ["AUTO_CREATE_TABLES"] = "false"
os.environ["BCRYPT_ROUNDS"] = "4"
os.environ["TRUST_PROXY_HEADERS"] = "true"

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.db import SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import AuthSession, Base, User, new_id  # noqa: E402
from app.redis_store import get_store  # noqa: E402
from app.security import decode_token, hash_password  # noqa: E402

LOGIN_SECRET = "Selfcheck-Pass-1"
ROTATED_SECRET = "Selfcheck-Pass-2"
ADMIN_EMAIL = "selfcheck-admin@example.test"
STAFF_EMAIL = "selfcheck-staff@example.test"
STAFF2_EMAIL = "selfcheck-staff2@example.test"


def _seed() -> dict[str, str]:
    db = SessionLocal()
    org_id = new_id()
    site_id = new_id()
    users = [
        (ADMIN_EMAIL, "Ada Admin", ["admin"]),
        (STAFF_EMAIL, "Sam Staff", ["staff"]),
        (STAFF2_EMAIL, "Sue Staff", ["staff"]),
    ]
    created: dict[str, str] = {}
    try:
        for email, name, roles in users:
            user = User(
                id=new_id(),
                org_id=org_id,
                site_id=site_id,
                email=email,
                display_name=name,
                password_hash=hash_password(LOGIN_SECRET),
                roles=roles,
                role_version=1,
                token_version=1,
                is_active=True,
            )
            db.add(user)
            created[email] = user.id
        db.commit()
    finally:
        db.close()
    return created


def _login(client: TestClient, email: str, ip: str, ua: str):
    return client.post(
        "/api/iam/auth/login",
        json={"email": email, "password": LOGIN_SECRET},
        headers={"X-Forwarded-For": ip, "User-Agent": ua},
    )


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _case(name: str, resp, expected: int, code: str | None = None, **extra) -> dict:
    try:
        body = resp.json()
    except ValueError:
        body = {}
    payload = {"ac": _current_ac[0], "case": name, "status": resp.status_code, **extra}
    if code is not None:
        payload["code"] = body.get("code")
    print("CASE " + json.dumps(payload, ensure_ascii=False, sort_keys=True))
    assert resp.status_code == expected, (name, resp.status_code, resp.text)
    if code is not None:
        assert body.get("code") == code, (name, body)
    return body


_current_ac = ["AC0"]


def _production_gate_case() -> None:
    saved = {
        "APP_ENV": os.environ.get("APP_ENV"),
        "DATABASE_URL": os.environ.get("DATABASE_URL"),
        "REDIS_URL": os.environ.get("REDIS_URL"),
    }
    raised = False
    message = ""
    try:
        os.environ["APP_ENV"] = "production"
        os.environ["DATABASE_URL"] = "postgresql+psycopg://selfcheck.invalid/iam"
        os.environ.pop("REDIS_URL", None)
        get_settings.cache_clear()
        try:
            get_settings()
        except RuntimeError as exc:
            raised = True
            message = str(exc)
        assert raised, "production without REDIS_URL must not start"
        assert "REDIS_URL" in message, message

        os.environ["APP_ENV"] = "development"
        os.environ["DATABASE_URL"] = "sqlite+pysqlite:///:memory:"
        os.environ.pop("REDIS_URL", None)
        get_settings.cache_clear()
        development_ok = get_settings().app_env == "development"
        assert development_ok
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        get_settings.cache_clear()
    payload = {
        "ac": "AC1",
        "case": "production_requires_redis",
        "raised": raised,
        "env": "production",
        "development_ok": development_ok,
        "message_contains_redis_url": "REDIS_URL" in message,
    }
    print("CASE " + json.dumps(payload, ensure_ascii=False, sort_keys=True))


def main() -> int:
    _production_gate_case()
    Base.metadata.create_all(bind=engine)
    get_store().flushdb()
    ids = _seed()
    try:
        with TestClient(app) as client:
            _current_ac[0] = "AC1"
            admin = _login(client, ADMIN_EMAIL, "10.20.30.1", "Selfcheck-Admin")
            admin_tokens = _case("login", admin, 200)
            _case("me_before_logout", client.get("/api/iam/me", headers=_auth(admin_tokens["access_token"])), 200)
            _case("logout", client.post("/api/iam/auth/logout", headers=_auth(admin_tokens["access_token"])), 200)
            _case(
                "me_after_logout",
                client.get("/api/iam/me", headers=_auth(admin_tokens["access_token"])),
                401,
                "SESSION_REVOKED",
            )
            _case(
                "refresh_after_logout",
                client.post("/api/iam/auth/refresh", json={"refresh_token": admin_tokens["refresh_token"]}),
                401,
                "SESSION_REVOKED",
            )

            _current_ac[0] = "AC2"
            admin2 = _login(client, ADMIN_EMAIL, "10.20.30.2", "Selfcheck-Admin-2")
            admin2_tokens = _case("admin_login", admin2, 200)
            staff2_sessions = [_login(client, STAFF2_EMAIL, f"10.20.31.{i}", f"Selfcheck-AC2-{i}") for i in range(3)]
            for i, resp in enumerate(staff2_sessions):
                _case(f"staff2_login_{i}", resp, 200)
            forced = _case(
                "force_logout",
                client.post(
                    f"/api/iam/users/{ids[STAFF2_EMAIL]}/force-logout",
                    headers=_auth(admin2_tokens["access_token"]),
                ),
                200,
            )
            assert forced["revoked_sessions"] == 3
            for i, resp in enumerate(staff2_sessions):
                token = resp.json()["refresh_token"]
                _case(
                    f"refresh_after_force_logout_{i}",
                    client.post("/api/iam/auth/refresh", json={"refresh_token": token}),
                    401,
                    "SESSION_REVOKED",
                )
            db = SessionLocal()
            try:
                rows = db.scalars(select(AuthSession).where(AuthSession.user_id == ids[STAFF2_EMAIL])).all()
                revoked = [row for row in rows if row.revoked_at is not None]
            finally:
                db.close()
            print(
                "CASE "
                + json.dumps(
                    {"ac": "AC2", "case": "session_rows_revoked", "revoked": len(revoked), "total": len(rows)},
                    sort_keys=True,
                )
            )
            assert len(revoked) == 3

            _current_ac[0] = "AC3"
            staff = _login(client, STAFF_EMAIL, "10.20.30.5", "Selfcheck-Staff")
            staff_tokens = _case("staff_login", staff, 200)
            _case("me_before_role_change", client.get("/api/iam/me", headers=_auth(staff_tokens["access_token"])), 200)
            _case(
                "role_change",
                client.post(
                    f"/api/iam/users/{ids[STAFF_EMAIL]}/roles",
                    json={"roles": ["admin"]},
                    headers=_auth(admin2_tokens["access_token"]),
                ),
                200,
            )
            _case(
                "old_access_after_role_change",
                client.get("/api/iam/me", headers=_auth(staff_tokens["access_token"])),
                401,
                "TOKEN_VERSION_MISMATCH",
            )
            refreshed_tokens = _case(
                "refresh_after_role_change",
                client.post("/api/iam/auth/refresh", json={"refresh_token": staff_tokens["refresh_token"]}),
                200,
            )
            refreshed_claims = decode_token(refreshed_tokens["access_token"], "access")
            assert refreshed_claims["roles"] == ["admin"]
            assert refreshed_claims["tv"] == 2 and "rv" not in refreshed_claims
            db = SessionLocal()
            try:
                db_tv = int(db.get(User, ids[STAFF_EMAIL]).token_version)
            finally:
                db.close()
            print(
                "CASE "
                + json.dumps(
                    {
                        "ac": "AC3",
                        "case": "refresh_token_version_matches_db",
                        "db_tv": db_tv,
                        "old_access": 401,
                        "refresh_status": 200,
                        "refreshed_tv": int(refreshed_claims["tv"]),
                        "roles": refreshed_claims["roles"],
                    },
                    sort_keys=True,
                )
            )
            assert db_tv == 2
            _case("me_after_refresh", client.get("/api/iam/me", headers=_auth(refreshed_tokens["access_token"])), 200)

            _current_ac[0] = "AC4"
            for ip, ua in [
                ("10.20.30.5", "Selfcheck-AC4-v4"),
                ("2001:db8:abcd:1234:5678:9abc:def0:1234", "Selfcheck-AC4-v6"),
                ("::ffff:10.20.31.9", "Selfcheck-AC4-mapped"),
            ]:
                _case(f"login_{ua.rsplit('-', 1)[-1]}", _login(client, STAFF_EMAIL, ip, ua), 200)
            listed = _case(
                "sessions_list",
                client.get("/api/iam/me/sessions", headers=_auth(refreshed_tokens["access_token"])),
                200,
            )
            ips = [item["ip"] for item in listed["sessions"]]
            print(
                "CASE "
                + json.dumps(
                    {"ac": "AC4", "case": "masked_ips", "masked_ips": ips, "total": listed["total"]},
                    sort_keys=True,
                )
            )
            assert "10.20.30.x" in ips
            assert "2001:db8:abcd::x" in ips
            assert "10.20.31.x" in ips
            text = json.dumps(listed, ensure_ascii=False)
            assert "10.20.30.5" not in text
            assert "2001:db8:abcd:1234" not in text
            assert "10.20.31.9" not in text

            _current_ac[0] = "AC5"
            os.environ["ACCESS_TTL_SECONDS"] = "1"
            get_settings.cache_clear()
            expiring = _case("expiring_login", _login(client, STAFF_EMAIL, "10.20.30.7", "Selfcheck-Expiry"), 200)
            time.sleep(1.4)
            _case(
                "expired_access",
                client.get("/api/iam/me", headers=_auth(expiring["access_token"])),
                401,
                "TOKEN_EXPIRED",
            )
            os.environ["ACCESS_TTL_SECONDS"] = "300"
            get_settings.cache_clear()

            _current_ac[0] = "AC6"
            pw_session = _case("password_session", _login(client, STAFF_EMAIL, "10.20.30.8", "Selfcheck-Password"), 200)
            _case(
                "password_changed",
                client.post(
                    "/api/iam/me/password",
                    json={"current_password": LOGIN_SECRET, "new_password": ROTATED_SECRET},
                    headers=_auth(pw_session["access_token"]),
                ),
                200,
            )
            _case(
                "refresh_after_password_change",
                client.post("/api/iam/auth/refresh", json={"refresh_token": pw_session["refresh_token"]}),
                401,
                "SESSION_REVOKED",
            )

            totp_session = _case(
                "totp_session",
                client.post(
                    "/api/iam/auth/login",
                    json={"email": STAFF_EMAIL, "password": ROTATED_SECRET},
                    headers={"X-Forwarded-For": "10.20.30.10", "User-Agent": "Selfcheck-TOTP"},
                ),
                200,
            )
            _case(
                "totp_disabled",
                client.post("/api/iam/me/totp/disable", headers=_auth(totp_session["access_token"])),
                200,
            )
            _case(
                "refresh_after_totp_disable",
                client.post("/api/iam/auth/refresh", json={"refresh_token": totp_session["refresh_token"]}),
                401,
                "SESSION_REVOKED",
            )

            lock_session = _case(
                "lock_session",
                client.post(
                    "/api/iam/auth/login",
                    json={"email": STAFF_EMAIL, "password": ROTATED_SECRET},
                    headers={"X-Forwarded-For": "10.20.30.11", "User-Agent": "Selfcheck-Lock"},
                ),
                200,
            )
            _case(
                "user_locked",
                client.post(f"/api/iam/users/{ids[STAFF_EMAIL]}/lock", headers=_auth(admin2_tokens["access_token"])),
                200,
            )
            _case(
                "refresh_after_lock",
                client.post("/api/iam/auth/refresh", json={"refresh_token": lock_session["refresh_token"]}),
                401,
                "SESSION_REVOKED",
            )
            _case(
                "login_after_lock",
                client.post("/api/iam/auth/login", json={"email": STAFF_EMAIL, "password": ROTATED_SECRET}),
                401,
                "USER_DISABLED",
            )
    finally:
        engine.dispose()
        get_store().flushdb()

    print("SELFCHECK_OK")
    print("SELFCHECK_EXIT=0")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001 - self-check must print a terminal marker
        print(f"SELFCHECK_FAIL: {exc.__class__.__name__}: {exc}")
        print("SELFCHECK_EXIT=1")
        raise SystemExit(1) from exc
