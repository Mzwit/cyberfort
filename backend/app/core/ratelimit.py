"""Fixed-window rate limiting. Redis-backed when configured (required in production), in-memory otherwise."""
import threading
import time
from dataclasses import dataclass

from app.core.config import get_settings


@dataclass(frozen=True)
class Limit:
    count: int
    seconds: int

    @classmethod
    def parse(cls, spec: str) -> "Limit":
        c, s = spec.split("/")
        return cls(int(c), int(s))


class MemoryBackend:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[int, float]] = {}

    def hit(self, key: str, window: int) -> int:
        now = time.monotonic()
        with self._lock:
            count, reset = self._buckets.get(key, (0, now + window))
            if now >= reset:
                count, reset = 0, now + window
            count += 1
            self._buckets[key] = (count, reset)
            if len(self._buckets) > 100_000:  # bound memory
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] > now}
            return count

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


class RedisBackend:
    def __init__(self, url: str) -> None:
        import redis

        self._r = redis.Redis.from_url(url)

    def hit(self, key: str, window: int) -> int:
        bucket = f"cf:rl:{key}:{int(time.time()) // window}"
        pipe = self._r.pipeline()
        pipe.incr(bucket)
        pipe.expire(bucket, window + 1)
        count, _ = pipe.execute()
        return int(count)

    def reset(self) -> None:
        for k in self._r.scan_iter("cf:rl:*"):
            self._r.delete(k)


_backend: MemoryBackend | RedisBackend | None = None


def get_backend() -> MemoryBackend | RedisBackend:
    global _backend
    if _backend is None:
        url = get_settings().redis_url
        _backend = RedisBackend(url) if url else MemoryBackend()
    return _backend


def set_backend(backend: MemoryBackend | RedisBackend | None) -> None:
    global _backend
    _backend = backend


def check(scope: str, identity: str, spec: str) -> tuple[bool, int]:
    """Returns (allowed, retry_after_seconds)."""
    limit = Limit.parse(spec)
    n = get_backend().hit(f"{scope}:{identity}", limit.seconds)
    return n <= limit.count, limit.seconds
