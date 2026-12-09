from __future__ import annotations

from app.models import AuthSession, User
from app.security import create_access_token
from helpers import ADMIN_EMAIL, auth, login, record


def test_expired_access_token_has_distinct_code(client, seeded, db):
    resp = login(client, ADMIN_EMAIL, ip="10.20.30.5", ua="AC5-Device")
    assert resp.status_code == 200, resp.text
    tokens = resp.json()
    user = db.get(User, seeded["admin_id"])
    session = db.get(AuthSession, tokens["session_id"])

    expired_token, _ = create_access_token(user, session.id, ttl_seconds=-5)
    expired = client.get("/api/iam/me", headers=auth(expired_token))
    expired_body = expired.json()
    record(
        "AC5",
        "expired_access_token",
        status=expired.status_code,
        code=expired_body.get("code"),
    )
    assert expired.status_code == 401
    assert expired_body["code"] == "TOKEN_EXPIRED"

    logout = client.post("/api/iam/auth/logout", headers=auth(tokens["access_token"]))
    assert logout.status_code == 200
    revoked = client.get("/api/iam/me", headers=auth(tokens["access_token"]))
    revoked_body = revoked.json()
    record(
        "AC5",
        "revoked_access_token",
        status=revoked.status_code,
        code=revoked_body.get("code"),
        codes_distinct=revoked_body.get("code") != expired_body.get("code"),
    )
    assert revoked.status_code == 401
    assert revoked_body["code"] == "SESSION_REVOKED"
    assert revoked_body["code"] != expired_body["code"]
