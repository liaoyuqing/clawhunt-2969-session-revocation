from __future__ import annotations

import json
import time
from typing import Any

from .config import get_settings


class InMemoryRedis:
    """Minimal Redis-compatible store used when REDIS_URL is not configured.

    Supports the subset this service needs: setex/get/exists/delete/ttl/flushdb.
    Every operation keeps the same semantics as Redis for the keys used here.
    """

    def __init__(self) -> None:
        self._data: dict[str, tuple[str, float | None]] = {}

    def _purge(self, key: str) -> None:
        item = self._data.get(key)
        if item is None:
            return
        _, expires_at = item
        if expires_at is not None and expires_at <= time.time():
            self._data.pop(key, None)

    def setex(self, key: str, ttl_seconds: int, value: str) -> None:
        self._data[key] = (value, time.time() + max(int(ttl_seconds), 1))

    def set(self, key: str, value: str, ex: int | None = None) -> None:
        self._data[key] = (value, None if ex is None else time.time() + int(ex))

    def get(self, key: str) -> str | None:
        self._purge(key)
        item = self._data.get(key)
        return None if item is None else item[0]

    def exists(self, key: str) -> bool:
        return self.get(key) is not None

    def delete(self, *keys: str) -> int:
        removed = 0
        for key in keys:
            if key in self._data:
                self._data.pop(key, None)
                removed += 1
        return removed

    def ttl(self, key: str) -> int:
        self._purge(key)
        item = self._data.get(key)
        if item is None:
            return -2
        expires_at = item[1]
        if expires_at is None:
            return -1
        return max(int(expires_at - time.time()), 0)

    def flushdb(self) -> None:
        self._data.clear()


class RealRedis:
    def __init__(self, url: str) -> None:
        import redis

        self._client = redis.Redis.from_url(url, decode_responses=True)

    def setex(self, key: str, ttl_seconds: int, value: str) -> None:
        self._client.setex(key, max(int(ttl_seconds), 1), value)

    def set(self, key: str, value: str, ex: int | None = None) -> None:
        self._client.set(key, value, ex=ex)

    def get(self, key: str) -> str | None:
        return self._client.get(key)

    def exists(self, key: str) -> bool:
        return bool(self._client.exists(key))

    def delete(self, *keys: str) -> int:
        return int(self._client.delete(*keys))

    def ttl(self, key: str) -> int:
        return int(self._client.ttl(key))

    def flushdb(self) -> None:
        self._client.flushdb()


_store: Any = None


def get_store() -> Any:
    global _store
    if _store is None:
        url = get_settings().redis_url
        _store = RealRedis(url) if url else InMemoryRedis()
    return _store


def reset_store() -> None:
    global _store
    _store = None


def dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def loads(raw: str) -> Any:
    return json.loads(raw)
