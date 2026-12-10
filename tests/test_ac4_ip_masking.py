from __future__ import annotations

import json
import os

from app.config import get_settings
from app.db import SessionLocal
from app.models import AuthSession
from helpers import STAFF_EMAIL, auth, login, record

RAW_V4 = "10.20.30.5"
RAW_V6 = "2001:db8:abcd:1234:5678:90ab:cdef:1234"
RAW_MAPPED = "::ffff:10.20.30.9"
SPOOFED_IP = "203.0.113.77"


def test_session_list_masks_ip_after_third_segment(client, seeded):
    first = login(client, STAFF_EMAIL, ip=RAW_V4, ua="IPv4-Laptop")
    second = login(client, STAFF_EMAIL, ip=RAW_V6, ua="IPv6-Phone")
    third = login(client, STAFF_EMAIL, ip=RAW_MAPPED, ua="Mapped-Tablet")
    assert first.status_code == second.status_code == third.status_code == 200

    resp = client.get("/api/iam/me/sessions", headers=auth(first.json()["access_token"]))
    body = resp.json()
    ips = sorted({item["ip"] for item in body["sessions"]})
    record(
        "AC4",
        "sessions_list",
        status=resp.status_code,
        total=body.get("total"),
        masked_ips=ips,
    )
    assert resp.status_code == 200, resp.text
    assert body["total"] == 3
    assert "10.20.30.x" in ips
    assert "2001:db8:abcd::x" in ips

    text = json.dumps(body, ensure_ascii=False)
    raw_present = {
        "ipv4_full": RAW_V4 in text,
        "ipv6_fourth_segment": "2001:db8:abcd:1234" in text,
        "mapped_full": RAW_MAPPED in text,
    }
    record("AC4", "raw_values_absent", **raw_present)
    assert not any(raw_present.values())
    for item in body["sessions"]:
        assert item["ip"].endswith(".x") or item["ip"].endswith("::x")


def test_spoofed_forwarded_for_ignored_when_trust_disabled(client, seeded):
    os.environ["TRUST_PROXY_HEADERS"] = "false"
    get_settings.cache_clear()
    try:
        resp = login(client, STAFF_EMAIL, ip=SPOOFED_IP, ua="Spoof-Device")
        assert resp.status_code == 200, resp.text
        db = SessionLocal()
        try:
            row = db.get(AuthSession, resp.json()["session_id"])
            stored_ip = row.ip
        finally:
            db.close()
        record(
            "AC4",
            "xff_ignored_when_trust_disabled",
            status=resp.status_code,
            spoofed_ip=SPOOFED_IP,
            stored_ip=stored_ip,
            spoof_ignored=stored_ip != SPOOFED_IP,
        )
        assert stored_ip != SPOOFED_IP
        assert stored_ip == "testclient"
    finally:
        os.environ["TRUST_PROXY_HEADERS"] = "true"
        get_settings.cache_clear()
