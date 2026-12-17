"""`/ws/dashboard` - push channel for the React SOC dashboard.

Auth: single-use ``?ticket=`` issued by ``POST /api/auth/ws-ticket`` (60 s TTL).
The socket is closed when the backing access session expires or is revoked.
Incoming frames are limited to ``ping``; the channel is push-only.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from app.core.tasks import spawn
from app.models import AuthSession, User

logger = logging.getLogger("sentinel.ws.dashboard")
router = APIRouter()


@router.websocket("/ws/dashboard")
async def dashboard_socket(websocket: WebSocket, ticket: str | None = Query(default=None)) -> None:
    app = websocket.app
    settings = app.state.settings
    hub = app.state.hub
    store = app.state.ws_tickets

    consumed = store.consume(ticket or "")
    if consumed is None:
        await websocket.close(code=4401, reason="invalid or expired ticket")
        return
    user_id, session_id = consumed

    db = app.state.db.session()
    try:
        session = db.get(AuthSession, session_id)
        user = db.get(User, user_id)
        if (
            session is None
            or session.user_id != user_id
            or session.revoked_at is not None
            or user is None
            or not user.is_active
        ):
            await websocket.close(code=4401, reason="session is not active")
            return
        expires_at = session.access_expires_at
        role = user.role.value
    finally:
        db.close()

    await websocket.accept()
    conn_id = await hub.register_dashboard(websocket, {"role": role, "user_id": user_id})
    await hub.send_dashboard(
        conn_id,
        "hello.ack",
        {
            "user_id": user_id,
            "role": user.role.value,
            "heartbeat_seconds": settings.ws_heartbeat_seconds,
            "session_expires_at": expires_at.isoformat(),
            "online_peers": hub.online_peers,
        },
    )

    try:
        while True:
            remaining = (expires_at - datetime.now(UTC)).total_seconds()
            if remaining <= 0:
                await hub.send_dashboard(
                    conn_id, "error", {"code": "session_expired", "message": "Access session expired"}
                )
                await websocket.close(code=4408, reason="session expired")
                break
            timeout = min(float(settings.ws_heartbeat_seconds), remaining)
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=timeout)
            except TimeoutError:
                if not await hub.send_dashboard(conn_id, "ping", {}):
                    break
                continue
            try:
                message = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(message, dict) and message.get("type") == "ping":
                await hub.send_dashboard(conn_id, "pong", {})
    except WebSocketDisconnect:
        pass
    except Exception:  # pragma: no cover - defensive
        logger.exception("dashboard socket crashed")
    finally:
        # Unregister in a supervised task: the handler can be cancelled mid-close.
        spawn(hub.unregister_dashboard(conn_id), name="dashboard-unregister")
