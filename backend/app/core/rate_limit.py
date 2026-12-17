"""In-process sliding-window rate limiter.

Suitable for the single-process lab deployment. If the backend is ever scaled
horizontally this should move to Redis; the dependency signature stays the same.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable

from fastapi import Request

from app.core.config import Settings
from app.core.errors import AppError


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: float, max_keys: int = 10_000) -> None:
        self.limit = limit
        self.window = window_seconds
        self._max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int]:
        """Register a hit. Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > self._max_keys:
                self._prune(now)
            dq = self._hits.get(key)
            if dq is None:
                dq = deque()
                self._hits[key] = dq
            cutoff = now - self.window
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.limit:
                retry = max(1, int(self.window - (now - dq[0])) + 1)
                return False, retry
            dq.append(now)
            return True, 0

    def _prune(self, now: float) -> None:
        cutoff = now - self.window
        stale = [k for k, dq in self._hits.items() if not dq or dq[-1] <= cutoff]
        for k in stale:
            self._hits.pop(k, None)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


_limiters: dict[str, SlidingWindowLimiter] = {}
_limiters_lock = threading.Lock()


def get_limiter(name: str, limit: int, window_seconds: float) -> SlidingWindowLimiter:
    with _limiters_lock:
        limiter = _limiters.get(name)
        if limiter is None or limiter.limit != limit or limiter.window != window_seconds:
            limiter = SlidingWindowLimiter(limit, window_seconds)
            _limiters[name] = limiter
        return limiter


def reset_all_limiters() -> None:
    with _limiters_lock:
        _limiters.clear()


def client_ip(request: Request) -> str:
    """Best-effort client address.

    Forwarded headers are only honoured when the deployment explicitly opts in
    (``SENTINEL_TRUST_PROXY_HEADERS=true``) behind a trusted reverse proxy.
    """
    settings: Settings = request.app.state.settings
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def rate_limit(
    scope: str,
    limit: Callable[[Settings], int],
    window_seconds: int = 60,
    *,
    by_user: bool = False,
) -> Callable[[Request], None]:
    """FastAPI dependency factory.

    ``by_user=True`` keys the bucket on ``request.state.user_id`` which is set
    by the authentication dependency; mount this dependency *after* auth.
    """

    async def dependency(request: Request) -> None:
        settings: Settings = request.app.state.settings
        if not settings.rate_limit_enabled:
            return
        resolved = limit(settings)
        if resolved <= 0:
            return
        limiter = get_limiter(f"{scope}:{resolved}:{window_seconds}", resolved, window_seconds)
        if by_user:
            key = f"user:{getattr(request.state, 'user_id', None) or client_ip(request)}"
        else:
            key = f"ip:{client_ip(request)}"
        allowed, retry_after = limiter.check(key)
        if not allowed:
            raise AppError(
                429,
                "rate_limited",
                "Too many requests. Slow down and try again later.",
                details={"retry_after_seconds": retry_after},
                headers={"Retry-After": str(retry_after)},
            )

    return dependency
