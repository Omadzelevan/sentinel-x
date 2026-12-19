"""WebSocket connection registry and RPC broker.

Agents and devices connect outbound and are keyed by their public device id.
Dashboards are anonymous push-only peers authenticated by JWT ticket.
The broker lets HTTP handlers call an agent synchronously:

    result = await hub.rpc(device_id, "system.stats", timeout=5)
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import WebSocket

from app.core.errors import AppError

logger = logging.getLogger("sentinel.hub")

PeerKind = Literal["agent", "device"]


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def envelope(msg_type: str, data: Any, msg_id: str | None = None) -> dict[str, Any]:
    return {"id": msg_id or uuid.uuid4().hex, "type": msg_type, "ts": _now_iso(), "data": data}


@dataclass
class Peer:
    kind: PeerKind
    key: str
    websocket: WebSocket
    meta: dict[str, Any] = field(default_factory=dict)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    connected_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class ConnectionManager:
    def __init__(self) -> None:
        self._peers: dict[str, Peer] = {}
        self._dashboards: dict[str, tuple[WebSocket, asyncio.Lock, dict[str, Any]]] = {}
        self._pending: dict[str, tuple[asyncio.Future[Any], str]] = {}
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ peers
    @property
    def online_peers(self) -> list[str]:
        return list(self._peers)

    def is_online(self, key: str) -> bool:
        return key in self._peers

    def peer_meta(self, key: str) -> dict[str, Any] | None:
        peer = self._peers.get(key)
        return peer.meta if peer else None

    async def register_peer(
        self, kind: PeerKind, key: str, websocket: WebSocket, meta: dict[str, Any] | None = None
    ) -> Peer:
        peer = Peer(kind=kind, key=key, websocket=websocket, meta=meta or {})
        async with self._lock:
            previous = self._peers.get(key)
            self._peers[key] = peer
        if previous is not None and previous.websocket is not websocket:
            logger.info("replacing stale %s connection for %s", kind, key)
            with suppress(Exception):  # pragma: no cover - best effort
                await previous.websocket.close(code=4001, reason="replaced by newer connection")
        return peer

    async def unregister_peer(self, key: str, websocket: WebSocket) -> None:
        async with self._lock:
            peer = self._peers.get(key)
            if peer is not None and peer.websocket is websocket:
                self._peers.pop(key, None)
        async with self._lock:
            stale = [(rid, fut) for rid, (fut, peer_key) in self._pending.items() if peer_key == key]
            for rid, _ in stale:
                self._pending.pop(rid, None)
        for _, future in stale:
            if not future.done():
                future.set_exception(AppError(503, "agent_offline", "Agent disconnected during the request"))

    # ------------------------------------------------------------------ sends
    @staticmethod
    async def _send(websocket: WebSocket, lock: asyncio.Lock, payload: dict[str, Any]) -> bool:
        try:
            async with lock:
                await websocket.send_json(payload)
            return True
        except Exception as exc:  # closed/broken socket: drop the peer, never crash the broadcaster
            logger.debug("websocket send failed (%s): %r", payload.get("type"), exc)
            return False

    async def send_peer(self, key: str, payload: dict[str, Any]) -> bool:
        peer = self._peers.get(key)
        if peer is None:
            return False
        ok = await self._send(peer.websocket, peer.lock, payload)
        if not ok:
            await self.unregister_peer(key, peer.websocket)
        return ok

    async def close_peer(self, key: str, code: int = 4002, reason: str = "closed by server") -> bool:
        """Forcibly disconnect an agent/device (revocation, deletion, replacement)."""
        peer = self._peers.get(key)
        if peer is None:
            return False
        try:
            async with peer.lock:
                await peer.websocket.close(code=code, reason=reason)
        except Exception:  # pragma: no cover - already closed
            pass
        await self.unregister_peer(key, peer.websocket)
        return True

    async def broadcast(
        self, msg_type: str, data: Any, *, roles: set[str] | None = None
    ) -> int:
        """Fan a message out to dashboards (optionally only certain roles).

        Returns the delivery count. ``roles`` lets sensitive streams such as
        screen frames exclude read-only viewers.
        """
        if not self._dashboards:
            return 0
        payload = envelope(msg_type, data)
        targets = [
            (conn_id, entry)
            for conn_id, entry in self._dashboards.items()
            if roles is None or entry[2].get("role") in roles
        ]
        if not targets:
            return 0
        results = await asyncio.gather(
            *(self._send(ws, lock, payload) for _, (ws, lock, _meta) in targets),
            return_exceptions=True,
        )
        delivered = 0
        for (conn_id, _), ok in zip(targets, results, strict=True):
            if ok is True:
                delivered += 1
            else:
                self._dashboards.pop(conn_id, None)
        if delivered != len(targets):
            logger.debug("broadcast %s delivered to %d/%d dashboards", msg_type, delivered, len(targets))
        return delivered

    # ------------------------------------------------------------------ configuration updates
    async def send_config_update(
        self, key: str, config: dict[str, Any], *, force: bool = False
    ) -> bool:
        """Send a configuration update to a specific agent or device.

        Used for remote configuration changes (e.g., scan settings, telemetry
        intervals, consent mode). The recipient should acknowledge the update.

        Returns True if the update was sent successfully.
        """
        peer = self._peers.get(key)
        if peer is None:
            return False
        payload = envelope("config.update", {"config": config, "force": force})
        ok = await self._send(peer.websocket, peer.lock, payload)
        if not ok:
            await self.unregister_peer(key, peer.websocket)
        return ok

    # ------------------------------------------------------------------ dashboards
    async def register_dashboard(
        self, websocket: WebSocket, meta: dict[str, Any] | None = None
    ) -> str:
        conn_id = uuid.uuid4().hex
        self._dashboards[conn_id] = (websocket, asyncio.Lock(), meta or {})
        return conn_id

    async def unregister_dashboard(self, conn_id: str) -> None:
        self._dashboards.pop(conn_id, None)

    async def send_dashboard(self, conn_id: str, msg_type: str, data: Any) -> bool:
        entry = self._dashboards.get(conn_id)
        if entry is None:
            return False
        websocket, lock, _meta = entry
        ok = await self._send(websocket, lock, envelope(msg_type, data))
        if not ok:
            self._dashboards.pop(conn_id, None)
        return ok

    @property
    def dashboard_count(self) -> int:
        return len(self._dashboards)

    async def broadcast_presence(self, data: dict[str, Any]) -> None:
        await self.broadcast("presence", data)

    # ------------------------------------------------------------------ rpc
    async def rpc(
        self,
        key: str,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        peer = self._peers.get(key)
        if peer is None:
            raise AppError(503, "agent_offline", "The agent is not connected")
        request_id = uuid.uuid4().hex
        loop = asyncio.get_running_loop()
        future: asyncio.Future[Any] = loop.create_future()
        self._pending[request_id] = (future, key)
        try:
            sent = await self.send_peer(
                key, envelope("rpc.request", {"method": method, "params": params or {}}, request_id)
            )
            if not sent:
                raise AppError(503, "agent_offline", "The agent connection dropped")
            return await asyncio.wait_for(future, timeout=timeout)
        except TimeoutError:
            raise AppError(504, "agent_timeout", f"The agent did not answer '{method}' in time") from None
        finally:
            self._pending.pop(request_id, None)

    def resolve_rpc(self, request_id: str, ok: bool, result: Any = None, error: Any = None) -> bool:
        entry = self._pending.get(request_id)
        if entry is None:
            return False
        future, _ = entry
        if future.done():
            return False
        if ok:
            future.set_result(result if result is not None else {})
        else:
            code = "agent_error"
            message = "Agent reported an error"
            if isinstance(error, dict):
                code = str(error.get("code") or code)[:64]
                message = str(error.get("message") or message)[:300]
            future.set_exception(AppError(502, code, message))
        return True
