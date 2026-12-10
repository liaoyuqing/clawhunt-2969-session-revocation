from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import AuthEvent, AuthSession, User, new_id, utcnow
from ..redis_store import dumps, get_store, loads
from ..security import ensure_utc
from .ipmask import mask_ip

SESSION_STATE_KEY = "session:state:{sid}"
REVOKED_JTI_KEY = "session:revoked_jti:{jti}"
JTI_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


def session_state_key(session_id: str) -> str:
    return SESSION_STATE_KEY.format(sid=session_id)


def revoked_jti_key(jti: str) -> str:
    return REVOKED_JTI_KEY.format(jti=jti)


def cache_session_state(session_id: str, revoked: bool, expires_at: datetime | None) -> None:
    settings = get_settings()
    payload: dict[str, Any] = {"revoked": bool(revoked)}
    if expires_at is not None:
        payload["expires_at"] = ensure_utc(expires_at).isoformat()
    get_store().setex(session_state_key(session_id), settings.session_cache_ttl_seconds, dumps(payload))


def get_session_state(db: Session, session_id: str) -> dict[str, Any] | None:
    store = get_store()
    key = session_state_key(session_id)
    raw = store.get(key)
    if raw:
        # Cache-first, as the order specifies: the session state lives in Redis
        # for up to 60 seconds. Every revocation path calls
        # cache_session_state(session.id, True, ...) after writing the DB row, so
        # a service-level revocation is visible to the very next request. A
        # revocation written straight into the database (bypassing the service)
        # is visible after at most one TTL, which is the window the order allows.
        return loads(raw)
    row = db.get(AuthSession, session_id)
    if row is None:
        return None
    payload: dict[str, Any] = {
        "revoked": row.revoked_at is not None,
        "expires_at": ensure_utc(row.expires_at).isoformat(),
        "user_id": row.user_id,
    }
    store.setex(key, get_settings().session_cache_ttl_seconds, dumps(payload))
    return payload


def invalidate_session_state(session_id: str) -> None:
    get_store().delete(session_state_key(session_id))


def blacklist_access_jti(jti: str, expires_at: datetime | int | float) -> int:
    # Only a jti copied out of claims that get_auth has already verified may
    # reach this function. Reject malformed values before touching Redis so a
    # future call site cannot turn an unverified token into a blacklist write.
    if not isinstance(jti, str) or JTI_PATTERN.fullmatch(jti) is None:
        raise ValueError("invalid jti: expected 8-128 base64url characters")
    if isinstance(expires_at, (int, float)):
        expiry = datetime.fromtimestamp(expires_at, tz=timezone.utc)
    else:
        expiry = ensure_utc(expires_at)
    remaining = int((expiry - utcnow()).total_seconds())
    if remaining <= 0:
        return 0
    get_store().setex(revoked_jti_key(jti), remaining, "1")
    return remaining


def revoke_session(
    db: Session,
    session: AuthSession,
    reason: str,
    actor_id: str | None = None,
    ip: str | None = None,
) -> bool:
    """Idempotently revoke one session and append an auth_event row."""
    now = utcnow()
    if session.revoked_at is None:
        session.revoked_at = now
        session.revoke_reason = reason
        session.updated_at = now
    cache_session_state(session.id, True, session.expires_at)
    db.add(
        AuthEvent(
            id=new_id(),
            org_id=session.org_id,
            site_id=session.site_id,
            user_id=session.user_id,
            session_id=session.id,
            event_type="session_revoked",
            reason_code=reason,
            detail={"revoked_by": actor_id},
            ip=mask_ip(ip),
            created_by=actor_id,
        )
    )
    return True


def revoke_all_sessions(
    db: Session,
    user: User,
    reason: str,
    actor_id: str | None = None,
    ip: str | None = None,
    increment_token_version: bool = True,
) -> int:
    sessions = db.scalars(
        select(AuthSession).where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))
    ).all()
    for session in sessions:
        revoke_session(db, session, reason, actor_id=actor_id, ip=ip)
    if increment_token_version:
        user.token_version = int(user.token_version or 1) + 1
        user.updated_at = utcnow()
    return len(sessions)
