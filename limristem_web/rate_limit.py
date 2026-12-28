"""Lightweight rate limiting with optional Redis, falling back to process memory + SQLite."""

import os
import threading
import time
from collections import defaultdict, deque

_lock = threading.Lock()
_buckets = defaultdict(deque)  # key -> deque of timestamps

# Defaults
DEFAULT_LIMITS = {
    "login": (20, 60),          # 20 attempts / 60s per IP
    "login_user": (10, 300),    # 10 attempts / 5m per username
    "api_post": (120, 60),      # 120 POSTs / min per IP (authenticated)
    "api_post_anon": (30, 60),  # anonymous POST
    "sensitive": (10, 60),      # admin create, update install, etc.
    "mysql_test": (15, 60),     # external/local MySQL connection tests
}


def _redis_client():
    url = os.environ.get("LIMRISTEM_REDIS_URL") or os.environ.get("REDIS_URL")
    if not url:
        return None
    try:
        import redis  # optional dependency
        client = redis.Redis.from_url(url, socket_connect_timeout=0.5, socket_timeout=0.5)
        client.ping()
        return client
    except Exception:
        return None


_redis = None
_redis_checked = False


def _get_redis():
    global _redis, _redis_checked
    if not _redis_checked:
        _redis = _redis_client()
        _redis_checked = True
    return _redis


def _memory_hit(key, limit, window_seconds):
    now = time.time()
    cutoff = now - window_seconds
    with _lock:
        q = _buckets[key]
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= limit:
            retry_after = max(1, int(window_seconds - (now - q[0])))
            return False, retry_after, len(q)
        q.append(now)
        return True, 0, len(q)


def _redis_hit(key, limit, window_seconds):
    client = _get_redis()
    if client is None:
        return None
    rkey = f"limristem:rl:{key}"
    try:
        pipe = client.pipeline()
        now = time.time()
        pipe.zremrangebyscore(rkey, 0, now - window_seconds)
        pipe.zadd(rkey, {str(now): now})
        pipe.zcard(rkey)
        pipe.expire(rkey, window_seconds + 1)
        _, _, count, _ = pipe.execute()
        if count > limit:
            return False, window_seconds, count
        return True, 0, count
    except Exception:
        return None


def hit(bucket, identity, limit=None, window_seconds=None):
    """
    Record a hit for (bucket, identity).
    Returns (allowed: bool, retry_after: int, current_count: int).
    """
    if limit is None or window_seconds is None:
        limit, window_seconds = DEFAULT_LIMITS.get(bucket, (60, 60))
    key = f"{bucket}:{identity}"

    redis_result = _redis_hit(key, limit, window_seconds)
    if redis_result is not None:
        return redis_result
    return _memory_hit(key, limit, window_seconds)


def is_limited(bucket, identity, limit=None, window_seconds=None):
    """Check without consuming (best-effort memory only)."""
    if limit is None or window_seconds is None:
        limit, window_seconds = DEFAULT_LIMITS.get(bucket, (60, 60))
    key = f"{bucket}:{identity}"
    now = time.time()
    cutoff = now - window_seconds
    with _lock:
        q = _buckets[key]
        while q and q[0] < cutoff:
            q.popleft()
        return len(q) >= limit
