from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw)


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """All configuration is read from environment variables only."""

    database_url: str
    jwt_secret: str
    jwt_algorithm: str
    issuer: str
    access_ttl_seconds: int
    refresh_ttl_seconds: int
    session_cache_ttl_seconds: int
    bcrypt_rounds: int
    redis_url: str | None
    trust_proxy_headers: bool
    auto_create_tables: bool


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    database_url = os.environ.get("DATABASE_URL", "sqlite+pysqlite:///./iam_dev.db")
    jwt_secret = os.environ.get("JWT_SECRET", "dev-only-secret-change-me")
    if not jwt_secret:
        raise RuntimeError("JWT_SECRET must not be empty")
    return Settings(
        database_url=database_url,
        jwt_secret=jwt_secret,
        jwt_algorithm=os.environ.get("JWT_ALGORITHM", "HS256"),
        issuer=os.environ.get("JWT_ISSUER", "clawhunt-iam"),
        access_ttl_seconds=_int("ACCESS_TTL_SECONDS", 300),
        refresh_ttl_seconds=_int("REFRESH_TTL_SECONDS", 14 * 24 * 3600),
        session_cache_ttl_seconds=_int("SESSION_CACHE_TTL_SECONDS", 60),
        bcrypt_rounds=_int("BCRYPT_ROUNDS", 12),
        redis_url=os.environ.get("REDIS_URL") or None,
        trust_proxy_headers=_bool("TRUST_PROXY_HEADERS", False),
        auto_create_tables=_bool("AUTO_CREATE_TABLES", True),
    )
