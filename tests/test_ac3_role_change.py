from __future__ import annotations

from app.models import AuthSession, User
from app.security import decode_token
from helpers import ADMIN_EMAIL, STAFF_EMAIL, auth, login, record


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
    assert changed.json()["role_version"] == 2
    assert changed.json()["token_version"] == 2

    stale = client.get("/api/iam/me", headers=auth(tokens["access_token"]))
    stale_body = stale.json()
    record(
        "AC3",
        "old_access_rejected",
        status=stale.status_code,
        code=stale_body.get("code"),
    )
    assert stale.status_code == 401
    assert stale_body["code"] == "ROLE_VERSION_MISMATCH"

    refreshed = client.post(
        "/api/iam/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    record("AC3", "refresh_without_login", status=refreshed.status_code)
    assert refreshed.status_code == 200, refreshed.text
    new_tokens = refreshed.json()
    claims = decode_token(new_tokens["access_token"], "access")
    record(
        "AC3",
        "new_access_claims",
        roles=claims["roles"],
        role_version=claims["rv"],
        session_id=claims["sid"],
    )
    assert claims["roles"] == ["admin"]
    assert claims["rv"] == 2
    assert claims["sid"] == tokens["session_id"]

    me_after = client.get("/api/iam/me", headers=auth(new_tokens["access_token"]))
    record(
        "AC3",
        "me_after_refresh",
        status=me_after.status_code,
        roles=me_after.json().get("roles"),
    )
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
    assert int(staff_row.role_version) == 2

    session = db.get(AuthSession, tokens["session_id"])
    db.refresh(session)
    record(
        "AC3",
        "session_still_active",
        revoked_at=str(session.revoked_at),
        login_calls_after_change=0,
    )
    assert session.revoked_at is None

    # Isolate the token_version gate: keep rv matching but bump tv on the user.
    staff_row.token_version = 3
    db.commit()
    gated = client.get("/api/iam/me", headers=auth(new_tokens["access_token"]))
    record(
        "AC3",
        "token_version_gate",
        status=gated.status_code,
        code=gated.json().get("code"),
    )
    assert gated.status_code == 401
    assert gated.json()["code"] == "TOKEN_VERSION_MISMATCH"
    staff_row.token_version = 2
    db.commit()
