from __future__ import annotations

from datetime import timedelta

import jwt
import pytest
from sqlalchemy import select

from app.config import get_settings
from app.models import AuthEvent, AuthSession, utcnow
from app.redis_store import get_store
from app.security import decode_token
from app.services.revocation import blacklist_access_jti, revoked_jti_key, session_state_key
from helpers import ADMIN_EMAIL, auth, login, record


def _blacklist_keys() -> set[str]:
    store = get_store()
    data = getattr(store, "_data", {})
    return {key for key in data if key.startswith("session:revoked_jti:")}


def test_logout_revokes_access_token_immediately(client, seeded, db):
    resp = login(client, ADMIN_EMAIL, ip="10.20.30.5", ua="AC1-Device")
    record("AC1", "login", status=resp.status_code)
    assert resp.status_code == 200, resp.text
    payload = resp.json()

    me = client.get("/api/iam/me", headers=auth(payload["access_token"]))
    body = me.json()
    record("AC1", "me_before_logout", status=me.status_code, email=body.get("email"))
    assert me.status_code == 200, me.text
    assert body["email"] == ADMIN_EMAIL

    logout = client.post("/api/iam/auth/logout", headers=auth(payload["access_token"]))
    record("AC1", "logout", status=logout.status_code, body=logout.json())
    assert logout.status_code == 200, logout.text

    again = client.get("/api/iam/me", headers=auth(payload["access_token"]))
    denied = again.json()
    record(
        "AC1",
        "me_after_logout_same_token",
        status=again.status_code,
        code=denied.get("code"),
        pass_=again.status_code == 401 and denied.get("code") == "SESSION_REVOKED",
    )
    assert again.status_code == 401
    assert denied["code"] == "SESSION_REVOKED"

    claims = decode_token(payload["access_token"], "access")
    blacklisted = get_store().exists(revoked_jti_key(claims["jti"]))
    session = db.get(AuthSession, payload["session_id"])
    db.refresh(session)
    event = db.scalars(
        select(AuthEvent).where(
            AuthEvent.session_id == payload["session_id"],
            AuthEvent.event_type == "session_revoked",
        )
    ).first()
    record(
        "AC1",
        "db_state",
        jti_blacklisted=blacklisted,
        revoked_at=session.revoked_at is not None,
        revoke_reason=session.revoke_reason,
        event_reason=event.reason_code if event else None,
    )
    assert blacklisted is True
    assert session.revoked_at is not None
    assert session.revoke_reason == "logout"
    assert event is not None and event.reason_code == "logout"

def test_logout_survives_session_cache_loss(client, seeded):
    resp = login(client, ADMIN_EMAIL, ip="10.20.30.6", ua="AC1-Device-Cache")
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    access = payload["access_token"]
    sid = payload["session_id"]

    logout = client.post("/api/iam/auth/logout", headers=auth(access))
    assert logout.status_code == 200, logout.text

    removed = get_store().delete(session_state_key(sid))
    cache_cleared = removed == 1 and get_store().get(session_state_key(sid)) is None

    again = client.get("/api/iam/me", headers=auth(access))
    denied = again.json()
    record(
        "AC1",
        "logout_without_cache",
        status=again.status_code,
        code=denied.get("code"),
        cache_cleared=cache_cleared,
    )
    assert cache_cleared, "session state cache was not present before deletion"
    assert again.status_code == 401
    assert denied["code"] == "SESSION_REVOKED"
    claims = decode_token(access, "access")
    assert get_store().exists(revoked_jti_key(claims["jti"])) is True


def test_forged_token_logout_never_touches_blacklist(client, seeded):
    before = _blacklist_keys()

    # The defensive validator is independently fail-able: without the
    # checks in blacklist_access_jti these calls would write Redis instead
    # of raising.
    for bad_jti in ("", "short", "bad+jti/with=chars", "x" * 129):
        with pytest.raises(ValueError):
            blacklist_access_jti(bad_jti, utcnow() + timedelta(seconds=60))
    assert _blacklist_keys() == before

    login_resp = login(client, ADMIN_EMAIL, ip="10.20.30.7", ua="AC1-Forged")
    assert login_resp.status_code == 200, login_resp.text
    claims = decode_token(login_resp.json()["access_token"], "access")

    # Correct looking claims, invalid signature: get_auth must reject it
    # before logout ever sees ctx.claims / calls blacklist_access_jti.
    forged = jwt.encode(claims, "wrong-secret", algorithm=get_settings().jwt_algorithm)
    logout = client.post("/api/iam/auth/logout", headers=auth(forged))
    body = logout.json()
    after = _blacklist_keys()
    record(
        "AC1",
        "forged_token_logout",
        status=logout.status_code,
        code=body.get("code"),
        blacklist_keys_unchanged=after == before,
        forged_jti_present=get_store().exists(revoked_jti_key(claims["jti"])),
    )
    assert logout.status_code == 401
    assert body.get("code") in ("INVALID_TOKEN", "UNAUTHENTICATED")
    assert after == before
    assert get_store().exists(revoked_jti_key(claims["jti"])) is False
