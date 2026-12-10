from __future__ import annotations

import hmac
from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..deps import AuthContext, client_ip, get_auth
from ..errors import AuthError
from ..models import AuthEvent, AuthSession, User, new_id, utcnow
from ..schemas import LoginRequest, RefreshRequest
from ..security import (
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_token,
    ensure_utc,
    sha256_hex,
    verify_password,
)
from ..services.ipmask import mask_ip
from ..services.revocation import blacklist_access_jti, revoke_session
from ..services.session_rotation import rotate_refresh_token

router = APIRouter(prefix="/api/iam/auth", tags=["auth"])


def _user_payload(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "display_name": user.display_name,
        "roles": list(user.roles or []),
        "role_version": user.role_version,
    }


def _token_payload(user: User, session: AuthSession, access_token: str, refresh_token: str) -> dict:
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "expires_in": get_settings().access_ttl_seconds,
        "session_id": session.id,
        "roles": list(user.roles or []),
        "role_version": user.role_version,
        "user": _user_payload(user),
    }


@router.post("/login")
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)) -> dict:
    user = db.scalars(select(User).where(User.email == body.email.strip().lower(), User.deleted_at.is_(None))).first()
    if user is None or not verify_password(body.password, user.password_hash):
        raise AuthError("INVALID_CREDENTIALS", "email or password is incorrect")
    if not user.is_active:
        raise AuthError("USER_DISABLED", "user is disabled")

    now = utcnow()
    session = AuthSession(
        id=new_id(),
        org_id=user.org_id,
        site_id=user.site_id,
        created_by=user.id,
        user_id=user.id,
        refresh_token_hash="pending",
        ip=mask_ip(client_ip(request)),
        user_agent=(request.headers.get("user-agent") or "")[:400] or None,
        last_seen_at=now,
        expires_at=now + timedelta(seconds=get_settings().refresh_ttl_seconds),
    )
    access_token, _ = create_access_token(user, session.id)
    refresh_token, _ = create_refresh_token(user, session.id, session.expires_at)
    session.refresh_token_hash = sha256_hex(refresh_token)
    db.add(session)
    db.add(
        AuthEvent(
            id=new_id(),
            org_id=user.org_id,
            site_id=user.site_id,
            user_id=user.id,
            session_id=session.id,
            event_type="session_created",
            reason_code="login",
            detail={"ip": session.ip},
            ip=session.ip,
            created_by=user.id,
        )
    )
    db.commit()
    return _token_payload(user, session, access_token, refresh_token)


@router.post("/refresh")
def refresh(body: RefreshRequest, request: Request, db: Session = Depends(get_db)) -> dict:
    try:
        claims = decode_token(body.refresh_token, "refresh")
    except TokenError as exc:
        raise AuthError(exc.code, exc.message) from exc

    session = db.get(AuthSession, claims["sid"])
    if session is None or session.user_id != claims["sub"]:
        raise AuthError("SESSION_REVOKED", "session no longer exists")
    if session.revoked_at is not None:
        raise AuthError("SESSION_REVOKED", f"session revoked: {session.revoke_reason or 'unknown'}")
    if ensure_utc(session.expires_at) <= utcnow():
        raise AuthError("SESSION_EXPIRED", "session has expired")
    if not hmac.compare_digest(session.refresh_token_hash, sha256_hex(body.refresh_token)):
        raise AuthError("INVALID_REFRESH_TOKEN", "refresh token does not match the session")

    user = db.get(User, claims["sub"])
    if user is None or user.deleted_at is not None:
        raise AuthError("USER_NOT_FOUND", "user no longer exists")
    if not user.is_active:
        raise AuthError("USER_DISABLED", "user is disabled")

    now = utcnow()
    new_refresh, _ = create_refresh_token(user, session.id, session.expires_at)
    rotated = rotate_refresh_token(
        db,
        session.id,
        session.refresh_token_hash,
        sha256_hex(new_refresh),
        ip=mask_ip(client_ip(request)),
        now=now,
    )
    if not rotated:
        raise AuthError("INVALID_REFRESH_TOKEN", "refresh token does not match the session")
    access_token, _ = create_access_token(user, session.id)
    return _token_payload(user, session, access_token, new_refresh)


@router.post("/logout")
def logout(
    request: Request,
    ctx: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
) -> dict:
    session = db.get(AuthSession, ctx.session_id)
    if session is None:
        raise AuthError("SESSION_REVOKED", "session no longer exists")
    revoke_session(db, session, "logout", actor_id=ctx.user.id, ip=client_ip(request))
    blacklist_access_jti(ctx.claims["jti"], ctx.claims["exp"])
    db.commit()
    return {"revoked": True, "session_id": session.id, "reason": "logout"}
