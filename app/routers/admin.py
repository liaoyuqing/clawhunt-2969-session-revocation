from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import AuthContext, client_ip, require_permission
from ..errors import AuthError
from ..models import AuthEvent, User, new_id, utcnow
from ..schemas import ResetPasswordRequest, RoleUpdateRequest
from ..security import ROLE_PERMISSIONS, hash_password
from ..services.revocation import revoke_all_sessions

router = APIRouter(prefix="/api/iam/users", tags=["admin"])


def _load_user(db: Session, user_id: str) -> User:
    user = db.get(User, user_id)
    if user is None or user.deleted_at is not None:
        raise AuthError("USER_NOT_FOUND", "user not found", status_code=404)
    return user


@router.post("/{user_id}/force-logout")
def force_logout(
    user_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_permission("iam.user.manage")),
    db: Session = Depends(get_db),
) -> dict:
    target = _load_user(db, user_id)
    revoked = revoke_all_sessions(db, target, "force_logout", actor_id=ctx.user.id, ip=client_ip(request))
    db.commit()
    db.refresh(target)
    return {
        "user_id": target.id,
        "revoked_sessions": revoked,
        "token_version": target.token_version,
        "reason": "force_logout",
    }


@router.post("/{user_id}/roles")
def update_roles(
    user_id: str,
    body: RoleUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("iam.role.manage")),
    db: Session = Depends(get_db),
) -> dict:
    target = _load_user(db, user_id)
    wanted = list(dict.fromkeys(body.roles))
    unknown = [role for role in wanted if role not in ROLE_PERMISSIONS]
    if unknown:
        raise AuthError("INVALID_ROLE", f"unknown roles: {','.join(unknown)}", status_code=400)
    before = list(target.roles or [])
    target.roles = wanted
    target.role_version = int(target.role_version or 1) + 1
    target.updated_at = utcnow()
    db.add(
        AuthEvent(
            id=new_id(),
            org_id=target.org_id,
            site_id=target.site_id,
            user_id=target.id,
            session_id=None,
            event_type="role_changed",
            reason_code="role_granted_or_revoked",
            detail={"before": before, "after": wanted},
            ip=client_ip(request),
            created_by=ctx.user.id,
        )
    )
    db.commit()
    db.refresh(target)
    return {
        "user_id": target.id,
        "roles": list(target.roles or []),
        "role_version": target.role_version,
        "sessions_revoked": 0,
    }


@router.post("/{user_id}/reset-password")
def reset_password(
    user_id: str,
    body: ResetPasswordRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("iam.user.manage")),
    db: Session = Depends(get_db),
) -> dict:
    target = _load_user(db, user_id)
    target.password_hash = hash_password(body.new_password)
    target.updated_at = utcnow()
    revoked = revoke_all_sessions(db, target, "password_reset", actor_id=ctx.user.id, ip=client_ip(request))
    db.add(
        AuthEvent(
            id=new_id(),
            org_id=target.org_id,
            site_id=target.site_id,
            user_id=target.id,
            session_id=None,
            event_type="password_reset",
            reason_code="password_reset",
            detail={"revoked_sessions": revoked},
            ip=client_ip(request),
            created_by=ctx.user.id,
        )
    )
    db.commit()
    db.refresh(target)
    return {"user_id": target.id, "revoked_sessions": revoked, "token_version": target.token_version}
