from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .errors import AuthError
from .models import User, utcnow
from .redis_store import get_store
from .security import TokenError, decode_token, permissions_for
from .services.revocation import get_session_state, revoked_jti_key

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass
class AuthContext:
    user: User
    session_id: str
    claims: dict


def client_ip(request: Request) -> str | None:
    settings = get_settings()
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else None


def get_auth(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> AuthContext:
    if credentials is None:
        raise AuthError("UNAUTHENTICATED", "missing bearer token")
    try:
        claims = decode_token(credentials.credentials, "access")
    except TokenError as exc:
        raise AuthError(exc.code, exc.message) from exc

    if get_store().exists(revoked_jti_key(claims["jti"])):
        raise AuthError("SESSION_REVOKED", "access token is in the revocation blacklist")

    state = get_session_state(db, claims["sid"])
    if state is None:
        raise AuthError("SESSION_REVOKED", "session no longer exists")
    if state.get("revoked"):
        raise AuthError("SESSION_REVOKED", "session has been revoked")
    expires_at = state.get("expires_at")
    if expires_at is not None and datetime.fromisoformat(expires_at) <= utcnow():
        raise AuthError("SESSION_EXPIRED", "session has expired")

    user = db.get(User, claims["sub"])
    if user is None or user.deleted_at is not None:
        raise AuthError("USER_NOT_FOUND", "user no longer exists")
    if not user.is_active:
        raise AuthError("USER_DISABLED", "user is disabled")
    if int(claims.get("rv", -1)) != int(user.role_version or 1):
        raise AuthError("ROLE_VERSION_MISMATCH", "token role snapshot is stale")
    if int(claims.get("tv", -1)) != int(user.token_version or 1):
        raise AuthError("TOKEN_VERSION_MISMATCH", "token version is stale")

    return AuthContext(user=user, session_id=claims["sid"], claims=claims)


def require_permission(permission: str):
    def dependency(ctx: AuthContext = Depends(get_auth)) -> AuthContext:
        if permission not in permissions_for(ctx.user.roles):
            raise AuthError("PERMISSION_DENIED", f"missing permission: {permission}", status_code=403)
        return ctx

    return dependency
