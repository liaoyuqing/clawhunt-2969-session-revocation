from __future__ import annotations

from sqlalchemy import select

from app.models import AuthSession, User
from helpers import ADMIN_EMAIL, STAFF_EMAIL, auth, login, record

DEVICES = [
    ("10.20.30.5", "Device-Alpha"),
    ("10.20.30.6", "Device-Bravo"),
    ("10.20.30.7", "Device-Charlie"),
]


def test_force_logout_revokes_every_session(client, seeded, db):
    staff_id = seeded["staff_id"]
    staff_sessions = []
    for ip, ua in DEVICES:
        resp = login(client, STAFF_EMAIL, ip=ip, ua=ua)
        assert resp.status_code == 200, resp.text
        staff_sessions.append(resp.json())
    record("AC2", "staff_sessions_created", count=len(staff_sessions))

    admin = login(client, ADMIN_EMAIL, ip="10.20.30.9", ua="Admin-Console")
    assert admin.status_code == 200, admin.text
    admin_token = admin.json()["access_token"]

    denied = client.post(
        f"/api/iam/users/{staff_id}/force-logout",
        headers=auth(staff_sessions[0]["access_token"]),
    )
    record(
        "AC2",
        "staff_calls_force_logout",
        status=denied.status_code,
        code=denied.json().get("code"),
    )
    assert denied.status_code == 403
    assert denied.json()["code"] == "PERMISSION_DENIED"

    result = client.post(f"/api/iam/users/{staff_id}/force-logout", headers=auth(admin_token))
    body = result.json()
    record("AC2", "admin_force_logout", status=result.status_code, body=body)
    assert result.status_code == 200, result.text
    assert body["revoked_sessions"] == 3
    assert body["token_version"] == 2

    for index, session in enumerate(staff_sessions):
        refresh = client.post(
            "/api/iam/auth/refresh", json={"refresh_token": session["refresh_token"]}
        )
        refresh_body = refresh.json()
        record(
            "AC2",
            f"refresh_after_force_logout_{index}",
            session_id=session["session_id"],
            status=refresh.status_code,
            code=refresh_body.get("code"),
        )
        assert refresh.status_code == 401
        assert refresh_body["code"] == "SESSION_REVOKED"

    access_after = client.get(
        "/api/iam/me", headers=auth(staff_sessions[0]["access_token"])
    )
    record(
        "AC2",
        "old_access_after_force_logout",
        status=access_after.status_code,
        code=access_after.json().get("code"),
    )
    assert access_after.status_code == 401

    db.expire_all()
    rows = db.scalars(select(AuthSession).where(AuthSession.user_id == staff_id)).all()
    revoked = [
        row for row in rows if row.revoked_at is not None and row.revoke_reason == "force_logout"
    ]
    target = db.get(User, staff_id)
    record(
        "AC2",
        "db_sessions_revoked",
        total_sessions=len(rows),
        revoked_sessions=len(revoked),
        token_version=target.token_version,
    )
    assert len(rows) == 3
    assert len(revoked) == 3
    assert target.token_version == 2
