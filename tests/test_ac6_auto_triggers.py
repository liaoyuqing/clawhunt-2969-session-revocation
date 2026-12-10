"""Rework item 2: every automatic security event revokes all sessions.

Covers self-service password change, TOTP disable/reset and account
lock/disable. Each case asserts that *all* sessions of the employee carry
``revoked_at`` with the matching ``reason_code``, that ``users.token_version``
was incremented, and that the old access/refresh tokens are rejected.
"""
from __future__ import annotations

import secrets
import threading
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db import get_db
from app.main import app
from app.models import AuthSession, Base, User, new_id
from app.security import hash_password
from app.services.session_rotation import rotate_refresh_token
from helpers import ADMIN_EMAIL, DEMO_SECRET, STAFF_EMAIL, auth, login, record

NEW_SECRET = "N3w-" + secrets.token_urlsafe(9)


def _open_sessions(client, email: str, count: int = 2) -> list[dict]:
    tokens = []
    for index in range(count):
        response = login(
            client,
            email,
            ip=f"10.20.30.{10 + index}",
            ua=f"AC6-Device-{index}",
        )
        assert response.status_code == 200, response.text
        tokens.append(response.json())
    return tokens


def _assert_hook_state(db, user_id: str, reason: str, is_active: bool = True) -> None:
    db.expire_all()
    user = db.get(User, user_id)
    assert user is not None
    sessions = db.scalars(select(AuthSession).where(AuthSession.user_id == user_id)).all()
    record(
        "AC6",
        f"{reason}_db_state",
        user_id=user_id,
        token_version=user.token_version,
        is_active=user.is_active,
        total_sessions=len(sessions),
        revoked_sessions=sum(1 for row in sessions if row.revoked_at is not None),
        revoke_reasons=sorted({row.revoke_reason for row in sessions if row.revoke_reason}),
    )
    assert int(user.token_version) == 2
    assert user.is_active is is_active
    assert len(sessions) == 2
    assert all(row.revoked_at is not None for row in sessions)
    assert all(row.revoke_reason == reason for row in sessions)


def _assert_tokens_dead(client, access_token: str, refresh_token: str, label: str) -> None:
    me = client.get("/api/iam/me", headers=auth(access_token))
    record("AC6", f"{label}_old_access", status=me.status_code, code=me.json().get("code"))
    assert me.status_code == 401

    refreshed = client.post("/api/iam/auth/refresh", json={"refresh_token": refresh_token})
    record(
        "AC6",
        f"{label}_old_refresh",
        status=refreshed.status_code,
        code=refreshed.json().get("code"),
    )
    assert refreshed.status_code == 401


def test_self_service_password_change_revokes_all_sessions(client, seeded, db):
    tokens = _open_sessions(client, STAFF_EMAIL)
    changed = client.post(
        "/api/iam/me/password",
        json={"current_password": DEMO_SECRET, "new_password": NEW_SECRET},
        headers=auth(tokens[0]["access_token"]),
    )
    record("AC6", "password_changed", status=changed.status_code, body=changed.json())
    assert changed.status_code == 200, changed.text
    assert changed.json()["reason"] == "password_changed"
    assert changed.json()["revoked_sessions"] == 2
    _assert_hook_state(db, seeded["staff_id"], "password_changed")
    _assert_tokens_dead(client, tokens[0]["access_token"], tokens[1]["refresh_token"], "password_changed")


def test_totp_disable_revokes_all_sessions(client, seeded, db):
    tokens = _open_sessions(client, STAFF_EMAIL)
    disabled = client.post(
        "/api/iam/me/totp/disable",
        headers=auth(tokens[0]["access_token"]),
    )
    record("AC6", "totp_disabled", status=disabled.status_code, body=disabled.json())
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["reason"] == "totp_disabled"
    assert disabled.json()["revoked_sessions"] == 2
    _assert_hook_state(db, seeded["staff_id"], "totp_disabled")
    _assert_tokens_dead(client, tokens[0]["access_token"], tokens[1]["refresh_token"], "totp_disabled")


def test_totp_reset_revokes_all_sessions(client, seeded, db):
    tokens = _open_sessions(client, STAFF_EMAIL)
    reset = client.post(
        "/api/iam/me/totp/reset",
        headers=auth(tokens[0]["access_token"]),
    )
    record("AC6", "totp_reset", status=reset.status_code, body=reset.json())
    assert reset.status_code == 200, reset.text
    assert reset.json()["reason"] == "totp_reset"
    assert reset.json()["revoked_sessions"] == 2
    _assert_hook_state(db, seeded["staff_id"], "totp_reset")
    _assert_tokens_dead(client, tokens[0]["access_token"], tokens[1]["refresh_token"], "totp_reset")


def test_user_lock_revokes_all_sessions(client, seeded, db):
    staff_tokens = _open_sessions(client, STAFF_EMAIL)
    admin = login(client, ADMIN_EMAIL, ip="10.20.30.9", ua="AC6-Admin")
    assert admin.status_code == 200, admin.text
    locked = client.post(
        f"/api/iam/users/{seeded['staff_id']}/lock",
        headers=auth(admin.json()["access_token"]),
    )
    record("AC6", "user_locked", status=locked.status_code, body=locked.json())
    assert locked.status_code == 200, locked.text
    assert locked.json()["reason"] == "user_locked"
    assert locked.json()["revoked_sessions"] == 2
    assert locked.json()["is_active"] is False
    _assert_hook_state(db, seeded["staff_id"], "user_locked", is_active=False)
    _assert_tokens_dead(client, staff_tokens[0]["access_token"], staff_tokens[1]["refresh_token"], "user_locked")
    relogin = login(client, STAFF_EMAIL)
    record("AC6", "user_locked_login", status=relogin.status_code, code=relogin.json().get("code"))
    assert relogin.status_code == 401
    assert relogin.json()["code"] == "USER_DISABLED"


def test_user_disable_revokes_all_sessions(client, seeded, db):
    staff_tokens = _open_sessions(client, STAFF_EMAIL)
    admin = login(client, ADMIN_EMAIL, ip="10.20.30.9", ua="AC6-Admin")
    assert admin.status_code == 200, admin.text
    disabled = client.post(
        f"/api/iam/users/{seeded['staff_id']}/disable",
        headers=auth(admin.json()["access_token"]),
    )
    record("AC6", "user_disabled", status=disabled.status_code, body=disabled.json())
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["reason"] == "user_disabled"
    assert disabled.json()["revoked_sessions"] == 2
    assert disabled.json()["is_active"] is False
    _assert_hook_state(db, seeded["staff_id"], "user_disabled", is_active=False)
    _assert_tokens_dead(client, staff_tokens[0]["access_token"], staff_tokens[1]["refresh_token"], "user_disabled")
    relogin = login(client, STAFF_EMAIL)
    record("AC6", "user_disabled_login", status=relogin.status_code, code=relogin.json().get("code"))
    assert relogin.status_code == 401
    assert relogin.json()["code"] == "USER_DISABLED"


def test_refresh_replay_is_rejected(client, seeded):
    tokens = _open_sessions(client, STAFF_EMAIL)
    first_refresh = tokens[0]["refresh_token"]

    rotated = client.post("/api/iam/auth/refresh", json={"refresh_token": first_refresh})
    record("AC6", "refresh_rotated", status=rotated.status_code)
    assert rotated.status_code == 200, rotated.text
    second_refresh = rotated.json()["refresh_token"]

    replay = client.post("/api/iam/auth/refresh", json={"refresh_token": first_refresh})
    record("AC6", "refresh_replay_rejected", status=replay.status_code, code=replay.json().get("code"))
    assert replay.status_code == 401
    assert replay.json()["code"] == "INVALID_REFRESH_TOKEN"

    still_valid = client.post("/api/iam/auth/refresh", json={"refresh_token": second_refresh})
    record("AC6", "rotated_refresh_still_valid", status=still_valid.status_code)
    assert still_valid.status_code == 200, still_valid.text

def test_rotation_is_a_compare_and_swap(client, seeded, db):
    tokens = login(client, STAFF_EMAIL, ip="10.20.30.51", ua="AC6-CAS")
    assert tokens.status_code == 200, tokens.text
    sid = tokens.json()["session_id"]
    row = db.get(AuthSession, sid)
    db.refresh(row)
    old_digest = row.refresh_token_hash
    first_digest = "a" * 64
    second_digest = "b" * 64

    first = rotate_refresh_token(db, sid, old_digest, first_digest)
    second = rotate_refresh_token(db, sid, old_digest, second_digest)
    db.expire_all()
    stored = db.get(AuthSession, sid).refresh_token_hash
    record(
        "AC6",
        "rotation_is_compare_and_swap",
        first_won=first,
        second_won=second,
        stored_is_first=stored == first_digest,
    )
    assert first is True
    assert second is False
    assert stored == first_digest


def test_concurrent_refresh_allows_exactly_one_winner(tmp_path):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'cas.db'}",
        connect_args={"check_same_thread": False, "timeout": 10},
        future=True,
    )
    Base.metadata.create_all(engine)
    testing_session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    org_id = new_id()
    site_id = new_id()
    with testing_session() as seed:
        seed.add(
            User(
                id=new_id(),
                org_id=org_id,
                site_id=site_id,
                email=STAFF_EMAIL,
                display_name="Concurrent Staff",
                password_hash=hash_password(DEMO_SECRET),
                roles=["staff"],
                role_version=1,
                token_version=1,
                is_active=True,
            )
        )
        seed.commit()

    def override_db():
        session = testing_session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as concurrent:
            login_resp = concurrent.post(
                "/api/iam/auth/login",
                json={"email": STAFF_EMAIL, "password": DEMO_SECRET},
                headers={"X-Forwarded-For": "10.20.30.60", "User-Agent": "AC6-Concurrent"},
            )
            assert login_resp.status_code == 200, login_resp.text
            refresh_token = login_resp.json()["refresh_token"]
            barrier = threading.Barrier(2)

            def call():
                barrier.wait()
                return concurrent.post(
                    "/api/iam/auth/refresh",
                    json={"refresh_token": refresh_token},
                )

            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(call) for _ in range(2)]
                results = [future.result() for future in futures]
    finally:
        app.dependency_overrides.pop(get_db, None)

    statuses = sorted(result.status_code for result in results)
    losers = [result for result in results if result.status_code == 401]
    loser_code = losers[0].json().get("code") if losers else None
    record(
        "AC6",
        "concurrent_refresh_single_winner",
        statuses=statuses,
        loser_code=loser_code,
    )
    assert statuses == [200, 401], statuses
    assert loser_code == "INVALID_REFRESH_TOKEN"
