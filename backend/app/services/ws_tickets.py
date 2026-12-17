"""Single-use WebSocket tickets.

Browsers cannot set Authorization headers on WebSocket handshakes, and putting
an access JWT in a query string leaks it into access logs and browser history.
Instead the dashboard authenticates over REST, receives a 60-second single-use
ticket, and presents that to `/ws/dashboard`.
"""

from __future__ import annotations

import secrets
import threading
import time


class WsTicketStore:
    def __init__(self, ttl_seconds: int = 60, max_entries: int = 4096) -> None:
        self.ttl = ttl_seconds
        self._entries: dict[str, tuple[int, int, float]] = {}
        self._lock = threading.Lock()
        self._max_entries = max_entries

    def issue(self, user_id: int, session_id: int) -> str:
        ticket = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            if len(self._entries) > self._max_entries:
                self._prune(now)
            self._entries[ticket] = (user_id, session_id, now + self.ttl)
        return ticket

    def consume(self, ticket: str) -> tuple[int, int] | None:
        if not ticket:
            return None
        now = time.monotonic()
        with self._lock:
            entry = self._entries.pop(ticket, None)
            self._prune(now)
        if entry is None:
            return None
        user_id, session_id, expires_at = entry
        if expires_at < now:
            return None
        return user_id, session_id

    def _prune(self, now: float) -> None:
        stale = [key for key, (_, _, expires) in self._entries.items() if expires < now]
        for key in stale:
            self._entries.pop(key, None)
