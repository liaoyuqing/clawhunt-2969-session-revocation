from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from jwt import ExpiredSignatureError, InvalidTokenError

from .config import get_settings
from .models import User, utcnow

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {"iam.user.manage", "iam.role.manage", "iam.session.read_all"},
    "staff": set(),
}


class TokenError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    rounds = get_settings().bcrypt_rounds
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds)).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def permissions_for(roles: list[str] | None) -> set[str]:
    granted: set[str] = set()
    for role in roles or []:
        granted |= ROLE_PERMISSIONS.get(role, set())
    return granted


def _encode(claims: dict, ttl_seconds: int) -> str:
    settings = get_settings()
    now = utcnow()
    payload = dict(claims)
    payload.update(
        {
            "iat": now,
            "exp": now + timedelta(seconds=ttl_seconds),
            "iss": settings.issuer,
        }
    )
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def create_access_token(user: User, session_id: str, ttl_seconds: int | None = None) -> tuple[str, str]:
    settings = get_settings()
    jti = str(uuid.uuid4())
    ttl = settings.access_ttl_seconds if ttl_seconds is None else ttl_seconds
    token = _encode(
        {
            "sub": user.id,
            "sid": session_id,
            "jti": jti,
            "typ": "access",
            "roles": list(user.roles or []),
            "rv": int(user.role_version or 1),
            "tv": int(user.token_version or 1),
        },
        ttl,
    )
    return token, jti


def create_refresh_token(user: User, session_id: str, expires_at: datetime) -> tuple[str, str]:
    jti = str(uuid.uuid4())
    remaining = int((ensure_utc(expires_at) - utcnow()).total_seconds())
    token = _encode(
        {
            "sub": user.id,
            "sid": session_id,
            "jti": jti,
            "typ": "refresh",
            "roles": list(user.roles or []),
            "rv": int(user.role_version or 1),
            "tv": int(user.token_version or 1),
        },
        max(remaining, 60),
    )
    return token, jti


def decode_token(token: str, expected_type: str) -> dict:
    settings = get_settings()
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.issuer,
            options={"require": ["exp", "iat", "sub", "jti", "sid", "typ"]},
        )
    except ExpiredSignatureError as exc:
        raise TokenError("TOKEN_EXPIRED", "token has expired") from exc
    except InvalidTokenError as exc:
        raise TokenError("INVALID_TOKEN", "token is invalid") from exc
    if claims.get("typ") != expected_type:
        raise TokenError("INVALID_TOKEN", "token type mismatch")
    return claims
