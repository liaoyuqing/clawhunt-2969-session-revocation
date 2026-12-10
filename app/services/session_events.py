"""Named hooks for account-security events that must revoke every session.

Business modules (self-service password, TOTP management, account admin)
call these functions after the state change is persisted. Each hook revokes
every active ``auth_sessions`` row with a stable ``reason_code``, appends an
``auth_events`` row and increments ``users.token_version`` by one so that all
previously issued access tokens are rejected and a new login is required.
The caller owns the transaction and must commit.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..errors import AuthError
from ..models import AuthEvent, User, new_id
from .ipmask import mask_ip
from .revocation import revoke_all_sessions

PASSWORD_CHANGED = "password_changed"
PASSWORD_RESET = "password_reset"
TOTP_DISABLED = "totp_disabled"
TOTP_RESET = "totp_reset"
USER_LOCKED = "user_locked"
USER_DISABLED = "user_disabled"


def _load_user(db: Session, user_id: str) -> User:
    user = db.get(User, user_id)
    if user is None or user.deleted_at is not None:
        raise AuthError("USER_NOT_FOUND", "user not found", status_code=404)
    return user


def _revoke_everything(db: Session, user: User, reason: str, actor_id: str | None, ip: str | None) -> int:
    revoked = revoke_all_sessions(
        db,
        user,
        reason,
        actor_id=actor_id,
        ip=ip,
        increment_token_version=True,
    )
    db.add(
        AuthEvent(
            id=new_id(),
            org_id=user.org_id,
            site_id=user.site_id,
            user_id=user.id,
            session_id=None,
            event_type=reason,
            reason_code=reason,
            detail={
                "revoked_sessions": revoked,
                "token_version": user.token_version,
                "must_relogin": True,
            },
            ip=mask_ip(ip),
            created_by=actor_id or user.id,
        )
    )
    return revoked


def on_password_changed(db: Session, user_id: str, actor_id: str | None = None, ip: str | None = None) -> int:
    """Self-service password change succeeded."""
    return _revoke_everything(db, _load_user(db, user_id), PASSWORD_CHANGED, actor_id, ip)


def on_password_reset(db: Session, user_id: str, actor_id: str | None = None, ip: str | None = None) -> int:
    """Administrator reset the password for another user."""
    return _revoke_everything(db, _load_user(db, user_id), PASSWORD_RESET, actor_id, ip)


def on_totp_disabled(db: Session, user_id: str, actor_id: str | None = None, ip: str | None = None) -> int:
    """Two-factor authentication was switched off."""
    return _revoke_everything(db, _load_user(db, user_id), TOTP_DISABLED, actor_id, ip)


def on_totp_reset(db: Session, user_id: str, actor_id: str | None = None, ip: str | None = None) -> int:
    """TOTP secret was reset / re-enrolled."""
    return _revoke_everything(db, _load_user(db, user_id), TOTP_RESET, actor_id, ip)


def on_user_locked(db: Session, user_id: str, actor_id: str | None = None, ip: str | None = None) -> int:
    """Account was locked by an administrator."""
    user = _load_user(db, user_id)
    user.is_active = False
    return _revoke_everything(db, user, USER_LOCKED, actor_id, ip)


def on_user_disabled(db: Session, user_id: str, actor_id: str | None = None, ip: str | None = None) -> int:
    """Account was disabled by an administrator."""
    user = _load_user(db, user_id)
    user.is_active = False
    return _revoke_everything(db, user, USER_DISABLED, actor_id, ip)
