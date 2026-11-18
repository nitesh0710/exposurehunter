"""Fixed-window rate limiting backed by Redis, with an in-process fallback for tests and outages."""
import logging
import threading
import time

import redis

from app.core.config import get_settings

log = logging.getLogger(__name__)
_local: dict[str, tuple[int, float]] = {}
_lock = threading.Lock()
_client: redis.Redis | None = None
_retry_at = 0.0


def _redis() -> redis.Redis | None:
    """Shared Redis client; after a failure, retry at most every 30 s (in-process fallback meanwhile)."""
    global _client, _retry_at
    if _client is None and time.time() >= _retry_at:
        try:
            c = redis.Redis.from_url(get_settings().redis_url, socket_timeout=1, socket_connect_timeout=1)
            c.ping()
            _client = c
        except Exception:  # noqa: BLE001
            log.warning("Redis unavailable; using in-process rate limiting")
            _retry_at = time.time() + 30
    return _client


def reset_local() -> None:
    """Test helper: clear in-process counters."""
    with _lock:
        _local.clear()


def hit(key: str, limit: int, window_seconds: int = 60) -> bool:
    """Count one hit. Returns True if the caller is still within the limit."""
    bucket = f"rl:{key}:{int(time.time() // window_seconds)}"
    r = _redis()
    if r is not None:
        try:
            pipe = r.pipeline()
            pipe.incr(bucket)
            pipe.expire(bucket, window_seconds + 1)
            count = pipe.execute()[0]
            return count <= limit
        except Exception:  # noqa: BLE001
            pass
    with _lock:
        count, exp = _local.get(bucket, (0, time.time() + window_seconds))
        _local[bucket] = (count + 1, exp)
        for k in [k for k, (_, e) in _local.items() if e < time.time()]:
            _local.pop(k, None)
        return count + 1 <= limit


def wait_for_slot(key: str, per_minute: int, max_wait: float = 120.0) -> None:
    """Block until a request slot is free for `key` (used for per-domain scanner pacing)."""
    interval = 60.0 / max(1, per_minute)
    r = _redis()
    deadline = time.time() + max_wait
    while True:
        now = time.time()
        if r is not None:
            try:
                # SET NX with a TTL equal to the interval acts as a distributed spacing lock.
                if r.set(f"pace:{key}", "1", nx=True, px=int(interval * 1000)):
                    return
            except Exception:  # noqa: BLE001
                r = None
        if r is None:
            with _lock:
                nxt, _ = _local.get(f"pace:{key}", (0, 0.0))
                if now >= nxt:
                    _local[f"pace:{key}"] = (now + interval, now + interval)
                    return
        if now > deadline:
            raise TimeoutError(f"rate limit wait exceeded for {key}")
        time.sleep(min(interval, 0.25))
