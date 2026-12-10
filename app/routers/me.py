from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import AuthContext, client_ip, get_auth
from ..errors import AuthError
from ..models import AuthSession, utcnow
from ..schemas import ChangePasswordRequest
from ..security import ensure_utc, hash_password, verify_password
from ..services.ipmask import mask_ip
from ..services.revocation import revoke_session
from ..services.session_events import on_password_changed, on_totp_disabled, on_totp_reset

router = APIRouter(prefix="/api/iam", tags=["me"])


def _iso(value):
    return None if value is None else ensure_utc(value).isoformat()


def _validate_new_password(current: str, new: str) -> None:
    if new == current:
        raise AuthError("WEAK_PASSWORD", "new password must differ from the current one", status_code=400)
    if len(new) < 8 or not any(ch.isalpha() for ch in new) or not any(ch.isdigit() for ch in new):
        raise AuthError(
            "WEAK_PASSWORD",
            "new password must be at least 8 characters and contain a letter and a digit",
            status_code=400,
        )


@router.get("/me")
def me(ctx: AuthContext = Depends(get_auth)) -> dict:
    user = ctx.user
    return {
        "id": user.id,
        "email": user.email,
        "display_name": user.display_name,
        "org_id": user.org_id,
        "site_id": user.site_id,
        "roles": list(user.roles or []),
        "role_version": user.role_version,
        "session_id": ctx.session_id,
    }


@router.get("/me/sessions")
def list_sessions(ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)) -> dict:
    now = utcnow()
    rows = db.scalars(
        select(AuthSession)
        .where(AuthSession.user_id == ctx.user.id, AuthSession.revoked_at.is_(None))
        .order_by(AuthSession.created_at.desc())
    ).all()
    active = [row for row in rows if ensure_utc(row.expires_at) > now]
    sessions = [
        {
            "id": row.id,
            "device": row.user_agent or "unknown",
            "ip": mask_ip(row.ip),
            "last_active_at": _iso(row.last_seen_at),
            "created_at": _iso(row.created_at),
            "current": row.id == ctx.session_id,
        }
        for row in active
    ]
    return {"total": len(sessions), "sessions": sessions}


@router.delete("/me/sessions/{session_id}")
def revoke_own_session(
    session_id: str,
    request: Request,
    ctx: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
) -> dict:
    session = db.get(AuthSession, session_id)
    if session is None or session.user_id != ctx.user.id or session.deleted_at is not None:
        raise AuthError("SESSION_NOT_FOUND", "session not found for current user", status_code=404)
    revoke_session(db, session, "user_revoked", actor_id=ctx.user.id, ip=client_ip(request))
    db.commit()
    return {"revoked": True, "session_id": session.id, "reason": "user_revoked"}


@router.post("/me/password")
def change_password(
    body: ChangePasswordRequest,
    request: Request,
    ctx: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
) -> dict:
    user = ctx.user
    if not verify_password(body.current_password, user.password_hash):
        raise AuthError("INVALID_CURRENT_PASSWORD", "current password is incorrect", status_code=400)
    _validate_new_password(body.current_password, body.new_password)
    user.password_hash = hash_password(body.new_password)
    revoked = on_password_changed(db, user.id, actor_id=user.id, ip=client_ip(request))
    db.commit()
    db.refresh(user)
    return {
        "changed": True,
        "revoked_sessions": revoked,
        "token_version": user.token_version,
        "reason": "password_changed",
    }


@router.post("/me/totp/disable")
def disable_totp(
    request: Request,
    ctx: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
) -> dict:
    revoked = on_totp_disabled(db, ctx.user.id, actor_id=ctx.user.id, ip=client_ip(request))
    db.commit()
    db.refresh(ctx.user)
    return {
        "totp_enabled": False,
        "revoked_sessions": revoked,
        "token_version": ctx.user.token_version,
        "reason": "totp_disabled",
    }


@router.post("/me/totp/reset")
def reset_totp(
    request: Request,
    ctx: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
) -> dict:
    revoked = on_totp_reset(db, ctx.user.id, actor_id=ctx.user.id, ip=client_ip(request))
    db.commit()
    db.refresh(ctx.user)
    return {
        "totp_enabled": False,
        "revoked_sessions": revoked,
        "token_version": ctx.user.token_version,
        "reason": "totp_reset",
    }
