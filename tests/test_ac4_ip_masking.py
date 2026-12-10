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


def _stored_ip(session_id: str) -> str:
    db = SessionLocal()
    try:
        row = db.get(AuthSession, session_id)
        return row.ip
    finally:
        db.close()


def test_login_stores_masked_ipv4(client, seeded):
    resp = login(client, STAFF_EMAIL, ip="10.20.30.41", ua="DB-IPv4")
    assert resp.status_code == 200, resp.text
    stored = _stored_ip(resp.json()["session_id"])
    record("AC4", "db_ipv4_masked", stored_ip=stored, full_ip_absent="10.20.30.41" not in stored)
    assert stored == "10.20.30.x"
    assert "10.20.30.41" not in stored


def test_login_stores_masked_ipv6(client, seeded):
    resp = login(client, STAFF_EMAIL, ip=RAW_V6, ua="DB-IPv6")
    assert resp.status_code == 200, resp.text
    stored = _stored_ip(resp.json()["session_id"])
    record("AC4", "db_ipv6_masked", stored_ip=stored, fourth_segment_absent="2001:db8:abcd:1234" not in stored)
    assert stored == "2001:db8:abcd::x"
    assert "2001:db8:abcd:1234" not in stored


def test_sessions_list_returns_stored_masked_value(client, seeded):
    first = login(client, STAFF_EMAIL, ip="10.20.30.42", ua="DB-List")
    assert first.status_code == 200, first.text
    stored = _stored_ip(first.json()["session_id"])
    resp = client.get("/api/iam/me/sessions", headers=auth(first.json()["access_token"]))
    assert resp.status_code == 200, resp.text
    current = [item for item in resp.json()["sessions"] if item["id"] == first.json()["session_id"]][0]
    record("AC4", "list_returns_stored_value", stored_ip=stored, listed_ip=current["ip"], same=stored == current["ip"])
    assert current["ip"] == stored
    assert current["ip"] == "10.20.30.x"


def test_non_ip_host_stored_as_truncated_literal(client, seeded):
    os.environ["TRUST_PROXY_HEADERS"] = "false"
    get_settings.cache_clear()
    try:
        resp = login(client, STAFF_EMAIL, ip=SPOOFED_IP, ua="DB-Literal")
        assert resp.status_code == 200, resp.text
        stored = _stored_ip(resp.json()["session_id"])
        record("AC4", "non_ip_literal_stored", stored_ip=stored, length_ok=len(stored) <= 45)
        assert stored == "testclient"
        assert len(stored) <= 45
    finally:
        os.environ["TRUST_PROXY_HEADERS"] = "true"
        get_settings.cache_clear()

def test_ipv6_mask_keeps_only_three_hextets(client, seeded, db):
    forms = [
        ("2001:db8:abcd:1234:5678:9abc:def0:1234", "expanded", "2001:db8:abcd::x"),
        ("2001:db8:abcd:1234::", "compressed", "2001:db8:abcd::x"),
        ("2001:DB8:ABCD:1234:5678:9ABC:DEF0:1234", "uppercase", "2001:db8:abcd::x"),
        ("::ffff:10.20.30.9", "mapped", "10.20.30.x"),
    ]
    created = []
    token = None
    for raw, label, expected in forms:
        resp = login(client, STAFF_EMAIL, ip=raw, ua=f"AC4-IPv6-{label}")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        token = token or body["access_token"]
        created.append((label, body["session_id"], expected))

    listed = client.get("/api/iam/me/sessions", headers=auth(token))
    assert listed.status_code == 200, listed.text
    listed_ips = [item["ip"] for item in listed.json()["sessions"]]

    masked_v6 = []
    stored_ips = []
    for label, sid, expected in created:
        row = db.get(AuthSession, sid)
        stored_ips.append(row.ip)
        assert row.ip == expected, f"{label}: stored {row.ip!r} != {expected!r}"
        if expected.endswith("::x"):
            masked_v6.append(row.ip)

    assert len(masked_v6) == 3
    for value in masked_v6:
        hextets = [part for part in value.split(":") if part and part != "x"]
        assert len(hextets) == 3, value
        assert value.endswith("::x"), value
        assert len(value) <= 20, value

    haystack = " ".join(listed_ips + stored_ips)
    raw_tail_absent = all(tail not in haystack for tail in ("1234", "5678", "9abc", "def0"))
    record(
        "AC4",
        "ipv6_mask_three_hextets_only",
        hextets=3,
        suffix="::x",
        raw_tail_absent=raw_tail_absent,
    )
    assert raw_tail_absent is True
