"""Supervised background tasks.

Disconnect cleanup (presence updates, audit, session teardown) must run even
if the socket handler itself is cancelled while the connection is closing.
Tasks are strongly referenced until completion and exceptions are logged.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Coroutine
from typing import Any

logger = logging.getLogger("sentinel.tasks")

_tasks: set[asyncio.Task[Any]] = set()


def _on_done(task: asyncio.Task[Any]) -> None:
    _tasks.discard(task)
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        logger.error("background task failed: %r", exc, exc_info=exc)


def spawn(coro: Coroutine[Any, Any, Any], *, name: str | None = None) -> asyncio.Task[Any]:
    task = asyncio.create_task(coro, name=name)
    _tasks.add(task)
    task.add_done_callback(_on_done)
    return task


async def drain(timeout: float = 2.0) -> None:
    """Best-effort wait for pending background tasks (used on shutdown/tests)."""
    pending = [t for t in _tasks if not t.done()]
    if not pending:
        return
    try:
        await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout=timeout)
    except TimeoutError:
        logger.warning("%d background task(s) did not finish within %.1fs", len(pending), timeout)
