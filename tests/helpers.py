from __future__ import annotations

import json
import secrets

DEMO_SECRET = secrets.token_urlsafe(12)
ADMIN_EMAIL = "admin@example.com"
STAFF_EMAIL = "staff@example.com"


def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def login(client, email: str, password: str = DEMO_SECRET, ip: str | None = None, ua: str | None = None):
    headers = {}
    if ip is not None:
        headers["X-Forwarded-For"] = ip
    if ua is not None:
        headers["User-Agent"] = ua
    return client.post("/api/iam/auth/login", json={"email": email, "password": password}, headers=headers)


def record(ac: str, case: str, **fields) -> dict:
    payload = {"ac": ac, "case": case}
    payload.update(fields)
    print("\nCASE " + json.dumps(payload, ensure_ascii=False, sort_keys=True), flush=True)
    return payload
