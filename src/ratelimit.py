"""Fixed-window rate limits: one counter per name and window, kept in Redis.

A window is ``window_s`` seconds aligned to the epoch; its key expires after two windows, so
old windows clean themselves up. When Redis can't be reached the caller gets
``LimitUnavailable`` and should answer 503 with a Retry-After rather than let requests through.
"""
import threading
import time
from typing import Dict, Optional

import redis


class LimitUnavailable(Exception):
    """The counter store could not be reached, so no limit can be checked."""


class MemoryCounter:
    """In-process counter with the same interface as ``RedisCounter`` (tests, single process)."""

    def __init__(self) -> None:
        self._counts: Dict[str, int] = {}
        self._lock = threading.Lock()

    def incr(self, key: str, ttl_s: int) -> int:
        with self._lock:
            self._counts[key] = self._counts.get(key, 0) + 1
            return self._counts[key]

    def get(self, key: str) -> int:
        with self._lock:
            return self._counts.get(key, 0)


class RedisCounter:
    def __init__(self, url: str) -> None:
        self._redis = redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)

    def incr(self, key: str, ttl_s: int) -> int:
        try:
            pipe = self._redis.pipeline()
            pipe.incr(key)
            pipe.expire(key, ttl_s)
            count, _ = pipe.execute()
        except redis.RedisError as exc:
            raise LimitUnavailable(str(exc)) from exc
        return int(count)

    def get(self, key: str) -> int:
        try:
            value = self._redis.get(key)
        except redis.RedisError as exc:
            raise LimitUnavailable(str(exc)) from exc
        return int(value) if value is not None else 0


def _key(name: str, window_s: int, now: float) -> str:
    return f"rl:{name}:{window_s}:{int(now // window_s)}"


def hit(counter, name: str, limit: int, window_s: int, now: Optional[float] = None) -> Optional[int]:
    """Count one request against ``name``. None while within ``limit``, else seconds until the window ends."""
    if now is None:
        now = time.time()
    count = counter.incr(_key(name, window_s, now), 2 * window_s)
    if count <= limit:
        return None
    return max(1, window_s - int(now % window_s))


def peek(counter, name: str, window_s: int, now: Optional[float] = None) -> int:
    """The current window's count for ``name``, without adding to it."""
    if now is None:
        now = time.time()
    return counter.get(_key(name, window_s, now))
