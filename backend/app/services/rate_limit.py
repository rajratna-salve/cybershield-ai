"""
CyberShield AI — In-Memory Sliding-Window Rate Limiter

Zero-dependency, thread-safe rate limiter used to throttle sensitive
authentication endpoints (login and forgot-password) against brute-force
and email-enumeration abuse.

Note: In multi-worker / multi-instance production deployments, combine this
with edge/reverse-proxy rate limiting or a shared Redis store.
"""

import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict

from fastapi import HTTPException, status


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window request limiter."""

    def __init__(self, max_requests: int, window_seconds: int, name: str = "rate_limit"):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.name = name
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, key: str, detail: str = "Too many requests. Please try again later.") -> None:
        """Record a hit for `key` or raise HTTP 429 with Retry-After if limit exceeded."""
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=detail,
                    headers={"Retry-After": str(retry_after)},
                )

            bucket.append(now)

    def reset(self) -> None:
        """Clear all recorded hits (intended for deterministic unit tests)."""
        with self._lock:
            self._hits.clear()


# Shared limiters for sensitive authentication endpoints
login_rate_limiter = SlidingWindowRateLimiter(
    max_requests=10,
    window_seconds=60,
    name="auth_login",
)

forgot_password_rate_limiter = SlidingWindowRateLimiter(
    max_requests=5,
    window_seconds=300,
    name="auth_forgot_password",
)
