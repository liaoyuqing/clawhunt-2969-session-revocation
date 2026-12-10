from __future__ import annotations

import secrets
from datetime import timedelta
from pathlib import Path

import jwt
import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import AuthEvent, AuthSession, User, new_id, utcnow
from app.redis_store import get_store, loads
from app.security import decode_token, hash_password
from app.services.revocation import (
    blacklist_access_jti,
    revoked_jti_key,
    session_state_key,
)
from helpers import ADMIN_EMAIL, DEMO_SECRET, auth, login, record

FORBIDDEN_DEFAULT_SECRET = "dev-only-" + "secret-change-me"


def _blacklist_keys() -> set[str]:
    store = get_store()
    data = getattr(store, "_data", {})
    return {key for key in data if key.startswith("session:revoked_jti:")}


def test_jwt_secret_is_required(monkeypatch):
    try:
        monkeypatch.delenv("JWT_SECRET", raising=False)
        get_settings.cache_clear()
        with pytest.raises(RuntimeError, match="JWT_SECRET is required"):
            get_settings()

        monkeypatch.setenv("JWT_SECRET", "x" * 31)
        get_settings.cache_clear()
        with pytest.raises(RuntimeError, match="at least 32 characters"):
            get_settings()

        monkeypatch.setenv("JWT_SECRET", "x" * 32)
        get_settings.cache_clear()
        settings = get_settings()
        record(
            "AC1",
            "jwt_secret_required",
            missing="RuntimeError",
            short="RuntimeError",
            valid_length=len(settings.jwt_secret),
        )
        assert settings.jwt_secret == "x" * 32
    finally:
        get_settings.cache_clear()


def test_production_gate_rejects_sqlite_and_missing_redis(monkeypatch):
    try:
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite://")
        monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
        get_settings.cache_clear()
        with pytest.raises(RuntimeError, match="non-SQLite"):
            get_settings()

        monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pass@localhost:5432/iam")
        monkeypatch.delenv("REDIS_URL", raising=False)
        get_settings.cache_clear()
        with pytest.raises(RuntimeError, match="REDIS_URL"):
            get_settings()

        monkeypatch.setenv("APP_ENV", "development")
        monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite://")
        get_settings.cache_clear()
        settings = get_settings()
        record(
            "AC1",
            "production_gate",
            sqlite_rejected=True,
            redis_rejected=True,
            development_ok=settings.app_env == "development",
        )
        assert settings.app_env == "development"
    finally:
        get_settings.cache_clear()


def test_no_default_secret_literal_in_app():
    app_dir = Path(__file__).resolve().parents[1] / "app"
    files = sorted(app_dir.rglob("*.py"))
    hits = [
        str(path.relative_to(app_dir))
        for path in files
        if FORBIDDEN_DEFAULT_SECRET in path.read_text(encoding="utf-8")
    ]
    record("AC1", "no_default_secret", needle_count=len(hits), scanned=len(files))
    assert hits == []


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

def _cache_revoked(sid: str) -> bool:
    raw = get_store().get(session_state_key(sid))
    payload = loads(raw) if raw else {}
    return bool(payload.get("revoked"))


def _cache_user(db, seeded, email: str):
    user = User(
        id=new_id(),
        org_id=seeded["org_id"],
        site_id=seeded["site_id"],
        email=email,
        display_name="Cache Probe",
        password_hash=hash_password(DEMO_SECRET),
        roles=["staff"],
        role_version=1,
        token_version=1,
        is_active=True,
    )
    db.add(user)
    db.commit()
    return user


def test_valid_session_is_served_from_cache(client, seeded, monkeypatch):
    resp = login(client, ADMIN_EMAIL, ip="10.20.30.8", ua="AC1-Cache-Hit")
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    access = payload["access_token"]
    sid = payload["session_id"]

    first = client.get("/api/iam/me", headers=auth(access))
    assert first.status_code == 200, first.text
    cache_present = get_store().get(session_state_key(sid)) is not None

    original_get = Session.get

    def deny_session_lookup(self, entity, *args, **kwargs):
        if entity is AuthSession:
            raise AssertionError("AuthSession row must be served from the cache")
        return original_get(self, entity, *args, **kwargs)

    monkeypatch.setattr(Session, "get", deny_session_lookup)
    cached = client.get("/api/iam/me", headers=auth(access))
    record(
        "AC1",
        "valid_session_served_from_cache",
        status=cached.status_code,
        cache_present=cache_present,
        db_lookup_blocked=True,
    )
    assert cache_present is True
    assert cached.status_code == 200, cached.text


def test_every_revocation_trigger_writes_cache_true(client, seeded, db):
    admin = login(client, ADMIN_EMAIL, ip="10.20.30.9", ua="AC1-Cache-Admin")
    assert admin.status_code == 200, admin.text
    admin_token = admin.json()["access_token"]
    results = {}

    totp_off = _cache_user(db, seeded, "cache-totp-off@example.test")
    tokens = login(client, totp_off.email, ip="10.20.30.11", ua="AC1-Cache-TOTP-Off")
    assert tokens.status_code == 200, tokens.text
    sid = tokens.json()["session_id"]
    resp = client.post("/api/iam/me/totp/disable", headers=auth(tokens.json()["access_token"]))
    assert resp.status_code == 200, resp.text
    results["totp_disabled"] = _cache_revoked(sid)

    totp_reset = _cache_user(db, seeded, "cache-totp-reset@example.test")
    tokens = login(client, totp_reset.email, ip="10.20.30.12", ua="AC1-Cache-TOTP-Reset")
    assert tokens.status_code == 200, tokens.text
    sid = tokens.json()["session_id"]
    resp = client.post("/api/iam/me/totp/reset", headers=auth(tokens.json()["access_token"]))
    assert resp.status_code == 200, resp.text
    results["totp_reset"] = _cache_revoked(sid)

    rotated = "C4che-" + secrets.token_urlsafe(8)
    changed = _cache_user(db, seeded, "cache-password@example.test")
    tokens = login(client, changed.email, ip="10.20.30.13", ua="AC1-Cache-Password")
    assert tokens.status_code == 200, tokens.text
    sid = tokens.json()["session_id"]
    resp = client.post(
        "/api/iam/me/password",
        json={"current_password": DEMO_SECRET, "new_password": rotated},
        headers=auth(tokens.json()["access_token"]),
    )
    assert resp.status_code == 200, resp.text
    results["password_changed"] = _cache_revoked(sid)

    locked = _cache_user(db, seeded, "cache-locked@example.test")
    tokens = login(client, locked.email, ip="10.20.30.14", ua="AC1-Cache-Locked")
    assert tokens.status_code == 200, tokens.text
    sid = tokens.json()["session_id"]
    resp = client.post(f"/api/iam/users/{locked.id}/lock", headers=auth(admin_token))
    assert resp.status_code == 200, resp.text
    results["user_locked"] = _cache_revoked(sid)

    disabled = _cache_user(db, seeded, "cache-disabled@example.test")
    tokens = login(client, disabled.email, ip="10.20.30.15", ua="AC1-Cache-Disabled")
    assert tokens.status_code == 200, tokens.text
    sid = tokens.json()["session_id"]
    resp = client.post(f"/api/iam/users/{disabled.id}/disable", headers=auth(admin_token))
    assert resp.status_code == 200, resp.text
    results["user_disabled"] = _cache_revoked(sid)

    record(
        "AC1",
        "every_revocation_trigger_writes_cache_true",
        triggers=sorted(results),
        cache_revoked=all(results.values()),
        per_trigger=results,
    )
    assert all(results.values()), results


def test_direct_db_revocation_within_60s_window(client, seeded, db):
    resp = login(client, ADMIN_EMAIL, ip="10.20.30.16", ua="AC1-Direct-DB")
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    access = payload["access_token"]
    sid = payload["session_id"]

    before = client.get("/api/iam/me", headers=auth(access))
    assert before.status_code == 200, before.text
    assert _cache_revoked(sid) is False

    db.execute(
        update(AuthSession)
        .where(AuthSession.id == sid)
        .values(revoked_at=utcnow(), revoke_reason="manual_db")
    )
    db.commit()
    db.expire_all()

    within = client.get("/api/iam/me", headers=auth(access))
    record(
        "AC1",
        "direct_db_revocation_within_60s",
        status=within.status_code,
        window_seconds=60,
        cache_revoked=False,
    )
    assert within.status_code == 200, "cached state may lag a direct DB write by up to one TTL"

    get_store().delete(session_state_key(sid))
    after = client.get("/api/iam/me", headers=auth(access))
    record(
        "AC1",
        "direct_db_revocation_after_cache_clear",
        status=after.status_code,
        code=after.json().get("code"),
    )
    assert after.status_code == 401
    assert after.json()["code"] == "SESSION_REVOKED"

def test_healthz_reports_session_store(client, monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("REDIS_URL", raising=False)
    get_settings.cache_clear()
    memory = client.get("/healthz")
    memory_body = memory.json()
    record(
        "AC1",
        "healthz_session_store_memory",
        status=memory.status_code,
        session_store=memory_body.get("session_store"),
        app_env=memory_body.get("app_env"),
    )
    assert memory.status_code == 200
    assert memory_body["session_store"] == "memory"
    assert memory_body["app_env"] == "development"

    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    get_settings.cache_clear()
    redis = client.get("/healthz")
    redis_body = redis.json()
    record(
        "AC1",
        "healthz_session_store_redis",
        status=redis.status_code,
        session_store=redis_body.get("session_store"),
    )
    assert redis.status_code == 200
    assert redis_body["session_store"] == "redis"
    get_settings.cache_clear()


def test_production_gate_rejects_multi_worker_without_redis(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("WEB_CONCURRENCY", "4")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://iam:secret@db.internal:5432/iam")
    monkeypatch.delenv("REDIS_URL", raising=False)
    get_settings.cache_clear()
    try:
        with pytest.raises(RuntimeError) as excinfo:
            get_settings()
        record(
            "AC1",
            "production_gate_multi_worker",
            web_concurrency=4,
            raised=True,
            message_contains_redis_url="REDIS_URL" in str(excinfo.value),
        )
        assert "REDIS_URL" in str(excinfo.value)
    finally:
        get_settings.cache_clear()
