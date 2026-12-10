from __future__ import annotations

import json

from app.models import AuthSession, User
from app.redis_store import get_store
from app.security import decode_token
from app.services.revocation import session_state_key
from helpers import ADMIN_EMAIL, DEMO_SECRET, STAFF_EMAIL, auth, login, record


def test_role_change_invalidates_old_access_and_refresh_gets_new_role(client, seeded, db):
    staff_id = seeded["staff_id"]
    staff = login(client, STAFF_EMAIL, ip="10.20.30.5", ua="AC3-Device")
    assert staff.status_code == 200, staff.text
    tokens = staff.json()

    me = client.get("/api/iam/me", headers=auth(tokens["access_token"]))
    record("AC3", "me_before_role_change", status=me.status_code, roles=me.json().get("roles"))
    assert me.status_code == 200
    assert me.json()["roles"] == ["staff"]

    admin = login(client, ADMIN_EMAIL, ip="10.20.30.9", ua="Admin-Console")
    assert admin.status_code == 200, admin.text
    admin_token = admin.json()["access_token"]

    changed = client.post(
        f"/api/iam/users/{staff_id}/roles",
        json={"roles": ["admin"]},
        headers=auth(admin_token),
    )
    record("AC3", "role_change", status=changed.status_code, body=changed.json())
    assert changed.status_code == 200, changed.text
    assert changed.json()["token_version"] == 2
    assert changed.json()["role_version"] == 1

    stale = client.get("/api/iam/me", headers=auth(tokens["access_token"]))
    record("AC3", "old_access_rejected", status=stale.status_code, code=stale.json().get("code"))
    assert stale.status_code == 401
    assert stale.json()["code"] == "TOKEN_VERSION_MISMATCH"

    refreshed = client.post("/api/iam/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    record(
        "AC3",
        "refresh_after_role_change",
        status=refreshed.status_code,
        roles=refreshed.json().get("roles"),
    )
    assert refreshed.status_code == 200, refreshed.text
    new_tokens = refreshed.json()
    claims = decode_token(new_tokens["access_token"], "access")
    record(
        "AC3",
        "new_access_claims",
        roles=claims["roles"],
        token_version=claims["tv"],
    )
    assert claims["roles"] == ["admin"]
    assert claims["tv"] == 2
    record("AC3", "access_claims_have_no_rv", has_rv="rv" in claims, tv=claims["tv"])
    assert "rv" not in claims

    me_after = client.get("/api/iam/me", headers=auth(new_tokens["access_token"]))
    record("AC3", "me_after_refresh", status=me_after.status_code, roles=me_after.json().get("roles"))
    assert me_after.status_code == 200
    assert me_after.json()["roles"] == ["admin"]

    db.expire_all()
    staff_row = db.get(User, staff_id)
    assert staff_row is not None
    record(
        "AC3",
        "token_version_bumped",
        token_version=staff_row.token_version,
        role_version=staff_row.role_version,
        sessions_revoked=0,
    )
    assert int(staff_row.token_version) == 2
    assert int(staff_row.role_version) == 1

    session = db.get(AuthSession, tokens["session_id"])
    db.refresh(session)
    record(
        "AC3",
        "session_still_active",
        revoked_at=str(session.revoked_at),
    )
    assert session.revoked_at is None

    staff_row.token_version = 3
    db.commit()
    gated = client.get("/api/iam/me", headers=auth(new_tokens["access_token"]))
    record("AC3", "token_version_gate", status=gated.status_code, code=gated.json().get("code"))
    assert gated.status_code == 401
    assert gated.json()["code"] == "TOKEN_VERSION_MISMATCH"
    staff_row.token_version = 2
    db.commit()


def test_refresh_version_matrix(client, seeded, db):
    staff_id = seeded["staff_id"]
    staff = login(client, STAFF_EMAIL, ip="10.20.30.21", ua="AC3-Matrix-Staff")
    assert staff.status_code == 200, staff.text

    positive = client.post("/api/iam/auth/refresh", json={"refresh_token": staff.json()["refresh_token"]})
    positive_claims = decode_token(positive.json()["access_token"], "access")
    record(
        "AC3",
        "refresh_without_version_change",
        status=positive.status_code,
        token_version=positive_claims["tv"],
    )
    assert positive.status_code == 200, positive.text
    assert positive_claims["tv"] == 1
    old_access = positive.json()["access_token"]
    old_refresh = positive.json()["refresh_token"]

    admin = login(client, ADMIN_EMAIL, ip="10.20.30.22", ua="AC3-Matrix-Admin")
    assert admin.status_code == 200, admin.text
    admin_token = admin.json()["access_token"]

    changed = client.post(
        f"/api/iam/users/{staff_id}/roles",
        json={"roles": ["admin"]},
        headers=auth(admin_token),
    )
    assert changed.status_code == 200, changed.text

    old = client.get("/api/iam/me", headers=auth(old_access))
    assert old.status_code == 401
    assert old.json()["code"] == "TOKEN_VERSION_MISMATCH"

    refreshed = client.post("/api/iam/auth/refresh", json={"refresh_token": old_refresh})
    refreshed_claims = decode_token(refreshed.json()["access_token"], "access")
    record(
        "AC3",
        "refresh_matrix_role_change",
        status=refreshed.status_code,
        roles=refreshed_claims["roles"],
        token_version=refreshed_claims["tv"],
        has_rv="rv" in refreshed_claims,
    )
    assert refreshed.status_code == 200, refreshed.text
    assert refreshed_claims["roles"] == ["admin"]
    assert refreshed_claims["tv"] == 2
    assert "rv" not in refreshed_claims

    db.expire_all()
    db_tv = int(db.get(User, staff_id).token_version)
    record(
        "AC3",
        "refresh_token_version_matches_db",
        db_tv=db_tv,
        old_access=old.status_code,
        refresh_status=refreshed.status_code,
        refreshed_tv=int(refreshed_claims["tv"]),
        roles=refreshed_claims["roles"],
    )
    assert db_tv == 2
    assert old.status_code == 401
    assert refreshed.status_code == 200

    forced = client.post(f"/api/iam/users/{staff_id}/force-logout", headers=auth(admin_token))
    assert forced.status_code == 200, forced.text
    after_force = client.post(
        "/api/iam/auth/refresh",
        json={"refresh_token": refreshed.json()["refresh_token"]},
    )
    record(
        "AC3",
        "refresh_matrix_force_logout",
        status=after_force.status_code,
        code=after_force.json().get("code"),
    )
    assert after_force.status_code == 401
    assert after_force.json()["code"] == "SESSION_REVOKED"

    staff_again = login(client, STAFF_EMAIL, ip="10.20.30.23", ua="AC3-Matrix-Staff-2")
    assert staff_again.status_code == 200, staff_again.text
    change = client.post(
        "/api/iam/me/password",
        json={"current_password": DEMO_SECRET, "new_password": "M4trix-Reset-Pass"},
        headers=auth(staff_again.json()["access_token"]),
    )
    assert change.status_code == 200, change.text
    after_change = client.post(
        "/api/iam/auth/refresh",
        json={"refresh_token": staff_again.json()["refresh_token"]},
    )
    record(
        "AC3",
        "refresh_matrix_auto_trigger",
        status=after_change.status_code,
        code=after_change.json().get("code"),
        trigger="password_changed",
    )
    assert after_change.status_code == 401
    assert after_change.json()["code"] == "SESSION_REVOKED"

def test_role_downgrade_refresh_loses_admin(client, seeded, db):
    staff_id = seeded["staff_id"]
    staff = login(client, STAFF_EMAIL, ip="10.20.30.24", ua="AC3-Downgrade-Staff")
    assert staff.status_code == 200, staff.text

    admin = login(client, ADMIN_EMAIL, ip="10.20.30.25", ua="AC3-Downgrade-Admin")
    assert admin.status_code == 200, admin.text
    admin_token = admin.json()["access_token"]

    promoted = client.post(
        f"/api/iam/users/{staff_id}/roles",
        json={"roles": ["admin"]},
        headers=auth(admin_token),
    )
    assert promoted.status_code == 200, promoted.text
    promoted_refresh = client.post(
        "/api/iam/auth/refresh",
        json={"refresh_token": staff.json()["refresh_token"]},
    )
    assert promoted_refresh.status_code == 200, promoted_refresh.text
    promoted_claims = decode_token(promoted_refresh.json()["access_token"], "access")
    record(
        "AC3",
        "downgrade_before",
        roles=promoted_claims["roles"],
        token_version=promoted_claims["tv"],
    )
    assert promoted_claims["roles"] == ["admin"]
    assert promoted_claims["tv"] == 2

    demoted = client.post(
        f"/api/iam/users/{staff_id}/roles",
        json={"roles": ["staff"]},
        headers=auth(admin_token),
    )
    record("AC3", "downgrade_role_change", status=demoted.status_code, body=demoted.json())
    assert demoted.status_code == 200, demoted.text
    assert demoted.json()["token_version"] == 3

    refreshed = client.post(
        "/api/iam/auth/refresh",
        json={"refresh_token": promoted_refresh.json()["refresh_token"]},
    )
    assert refreshed.status_code == 200, refreshed.text
    claims = decode_token(refreshed.json()["access_token"], "access")
    record(
        "AC3",
        "downgrade_refresh_roles",
        status=refreshed.status_code,
        roles=claims["roles"],
        token_version=claims["tv"],
    )
    assert claims["roles"] == ["staff"]
    assert claims["tv"] == 3

    me = client.get("/api/iam/me", headers=auth(refreshed.json()["access_token"]))
    record("AC3", "downgrade_me", status=me.status_code, roles=me.json().get("roles"))
    assert me.status_code == 200
    assert me.json()["roles"] == ["staff"]

    denied = client.post(
        f"/api/iam/users/{staff_id}/roles",
        json={"roles": ["admin"]},
        headers=auth(refreshed.json()["access_token"]),
    )
    record(
        "AC3",
        "downgrade_admin_endpoint_denied",
        status=denied.status_code,
        code=denied.json().get("code"),
    )
    assert denied.status_code == 403
    assert denied.json()["code"] == "PERMISSION_DENIED"

def test_role_change_rejects_old_access_with_warm_session_cache(client, seeded, db):
    staff = login(client, STAFF_EMAIL, ip="10.20.30.26", ua="AC3-Warm-Cache")
    assert staff.status_code == 200, staff.text
    payload = staff.json()
    access = payload["access_token"]
    sid = payload["session_id"]

    warm = client.get("/api/iam/me", headers=auth(access))
    assert warm.status_code == 200, warm.text
    cache_present = get_store().get(session_state_key(sid)) is not None

    admin = login(client, ADMIN_EMAIL, ip="10.20.30.27", ua="AC3-Warm-Admin")
    assert admin.status_code == 200, admin.text
    changed = client.post(
        f"/api/iam/users/{seeded['staff_id']}/roles",
        json={"roles": ["admin"]},
        headers=auth(admin.json()["access_token"]),
    )
    assert changed.status_code == 200, changed.text

    again = client.get("/api/iam/me", headers=auth(access))
    body = again.json()
    raw = get_store().get(session_state_key(sid))
    cache_revoked = bool(json.loads(raw).get("revoked")) if raw else None
    record(
        "AC3",
        "role_change_rejects_old_access_warm_cache",
        status=again.status_code,
        code=body.get("code"),
        cache_present=cache_present,
        cache_revoked=cache_revoked,
    )
    assert cache_present is True, "the session state must be cached before the role change"
    assert again.status_code == 401
    assert body["code"] == "TOKEN_VERSION_MISMATCH"
    assert cache_revoked is False, "the token version gate must not depend on session revocation"

def test_refresh_after_role_change_reads_db_versions(client, seeded, db):
    staff = login(client, STAFF_EMAIL, ip="10.20.30.28", ua="AC3-DB-Versions")
    assert staff.status_code == 200, staff.text
    payload = staff.json()

    admin = login(client, ADMIN_EMAIL, ip="10.20.30.29", ua="AC3-DB-Admin")
    assert admin.status_code == 200, admin.text
    changed = client.post(
        f"/api/iam/users/{seeded['staff_id']}/roles",
        json={"roles": ["admin"]},
        headers=auth(admin.json()["access_token"]),
    )
    assert changed.status_code == 200, changed.text

    refreshed = client.post(
        "/api/iam/auth/refresh",
        json={"refresh_token": payload["refresh_token"]},
    )
    assert refreshed.status_code == 200, refreshed.text
    claims = decode_token(refreshed.json()["access_token"], "access")
    user = db.get(User, seeded["staff_id"])
    db.refresh(user)
    record(
        "AC3",
        "refresh_uses_db_versions",
        db_tv=user.token_version,
        refreshed_tv=claims["tv"],
        roles=claims["roles"],
    )
    assert claims["tv"] == user.token_version == 2
    assert claims["roles"] == list(user.roles) == ["admin"]

    old = client.get("/api/iam/me", headers=auth(payload["access_token"]))
    assert old.status_code == 401
    assert old.json()["code"] == "TOKEN_VERSION_MISMATCH"
