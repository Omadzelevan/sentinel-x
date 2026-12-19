"""Outbound WebSocket client for ``/ws/agent``.

* One outbound WSS connection; no listening sockets.
* TLS verification is always on (``websockets`` verifies by default).
* Reconnect with capped exponential backoff and jitter.
* RPC requests are handled concurrently; telemetry and ARP snapshots run on
  timers; consent resolution, screen frames and events share the same socket.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import platform
import random
import socket
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

from sentinel_agent import __version__
from sentinel_agent.config import AgentConfig
from sentinel_agent.errors import AgentError
from sentinel_agent.monitor import Monitor
from sentinel_agent.rpc import AgentRPC
from sentinel_agent.safety import PathJail
from sentinel_agent.sessions import ConsentProvider, SessionManager

logger = logging.getLogger("sentinel.agent.ws")

CAPABILITIES = [
    "arp.snapshot",
    "consent",
    "file.list",
    "file.read",
    "file.write",
    "network.info",
    "process.list",
    "process.terminate",
    "screen",
    "scan.port",
    "scan.vuln",
    "config.update",
    "service.control",
    "session.consent",
    "system.stats",
    "telemetry",
    "terminal.run",
    "terminal.allowlist",
]


class FatalAuthError(Exception):
    """The server permanently rejected our credentials (rotated/deleted key)."""


def _envelope(msg_type: str, data: Any, msg_id: str | None = None) -> dict:
    return {
        "id": msg_id or uuid.uuid4().hex,
        "type": msg_type,
        "ts": datetime.now(UTC).isoformat(),
        "data": data,
    }


class AgentRuntime:
    def __init__(
        self,
        config: AgentConfig,
        *,
        monitor: Monitor | None = None,
        jail: PathJail | None = None,
        consent_provider: ConsentProvider | None = None,
        status_callback: Callable[[dict], None] | None = None,
        telemetry_interval: float | None = None,
        arp_interval: float | None = None,
        reconnect_initial: float = 1.0,
        reconnect_max: float = 60.0,
    ) -> None:
        from sentinel_agent.sessions import DenyConsentProvider

        self.config = config
        self.monitor = monitor or Monitor()
        self.jail = jail if jail is not None else PathJail(config.file_roots)
        self.consent_provider = consent_provider or DenyConsentProvider()
        self.status_callback = status_callback
        self.telemetry_interval = telemetry_interval or config.telemetry_interval_seconds
        self.arp_interval = arp_interval or config.arp_interval_seconds
        self.reconnect_initial = reconnect_initial
        self.reconnect_max = reconnect_max

        self._ws: Any = None
        self._send_lock = asyncio.Lock()
        self.sessions = SessionManager(
            config, self, self.monitor, self.jail, self.consent_provider
        )
        self.rpc = AgentRPC(self.monitor, self.sessions)
        self._stop_event = asyncio.Event()
        self._stop_reason = "stopped"
        self._background: list[asyncio.Task] = []
        self._rpc_tasks: set[asyncio.Task] = set()
        self._close_tasks: set[asyncio.Task] = set()
        self._connected = False
        self._started_at = datetime.now(UTC).isoformat()
        self._last_error: str | None = None

    # ---------------------------------------------------------------- status
    def _status(self, state: str) -> None:
        if self.status_callback is None:
            return
        payload = {
            "state": state,
            "connected": self._connected,
            "server": self.config.websocket_url,
            "secure": self.config.secure_transport,
            "started_at": self._started_at,
            "last_error": self._last_error,
            "sessions": self.sessions.active_sessions,
            "file_roots": [str(r) for r in self.config.file_roots],
            "version": __version__,
        }
        try:
            self.status_callback(payload)
        except Exception:  # pragma: no cover - UI must never break the agent
            logger.debug("status callback failed", exc_info=True)

    # ------------------------------------------------------------- sending
    async def send(self, msg_type: str, data: dict, msg_id: str | None = None) -> None:
        ws = self._ws
        if ws is None:
            raise AgentError("not_connected", "The agent is not connected to the backend")
        payload = _envelope(msg_type, data, msg_id)
        text = json.dumps(payload, separators=(",", ":"), default=str)
        async with self._send_lock:
            try:
                await ws.send(text)
            except ConnectionClosed as exc:
                raise AgentError("not_connected", "The connection to the backend was lost") from exc

    async def emit_event(
        self,
        event_type: str,
        severity: str,
        title: str,
        description: str = "",
        data: dict | None = None,
    ) -> None:
        if self._ws is None:
            logger.info("event (offline) %s: %s", event_type, title)
            return
        try:
            await self.send(
                "event",
                {
                    "event_type": event_type[:64],
                    "severity": severity if severity in ("info", "low", "medium", "high", "critical") else "info",
                    "title": title[:160],
                    "description": description[:4000],
                    "data": data or {},
                },
            )
        except AgentError:
            logger.info("event not delivered (disconnected) %s: %s", event_type, title)

    # ---------------------------------------------------------- lifecycle
    def request_stop(self, reason: str = "operator emergency stop") -> None:
        """Thread-safe emergency stop: end sessions and close the socket now."""
        if self._stop_event.is_set():
            return
        self._stop_reason = reason
        self._stop_event.set()
        logger.warning("STOP requested: %s", reason)
        ws = self._ws
        if ws is not None:
            try:
                task = asyncio.create_task(self._close_socket(ws, reason))
            except RuntimeError:
                pass
            else:
                # Keep a strong reference until the close coroutine finishes.
                self._close_tasks.add(task)
                task.add_done_callback(self._close_tasks.discard)

    async def _close_socket(self, ws: Any, reason: str) -> None:
        with contextlib.suppress(Exception):  # pragma: no cover - already closed
            await ws.close(code=1000, reason=reason[:120])

    async def stop(self, reason: str = "stopped") -> None:
        self._stop_reason = reason
        self._stop_event.set()
        ws = self._ws
        if ws is not None:
            await self._close_socket(ws, reason)

    def _hello_payload(self) -> dict:
        uname = platform.uname()
        return {
            "hostname": socket.gethostname()[:128],
            "os_name": (uname.system or "")[:64],
            "os_version": f"{uname.release} {uname.version}".strip()[:128],
            "architecture": (uname.machine or "")[:32],
            "agent_version": __version__,
            "capabilities": CAPABILITIES,
            "consent_required": True,
        }

    async def run(self) -> int:
        """Connect and stay connected until stopped or credentials are rejected."""
        backoff = self.reconnect_initial
        exit_code = 0
        try:
            while not self._stop_event.is_set():
                self._status("connecting")
                try:
                    async with connect(
                        self.config.websocket_url,
                        additional_headers={"X-Agent-Key": self.config.api_key},
                        open_timeout=10,
                        ping_interval=self.config.heartbeat_seconds,
                        ping_timeout=max(5.0, self.config.heartbeat_seconds / 2),
                        close_timeout=5,
                        max_size=2 * 1024 * 1024,
                    ) as ws:
                        self._ws = ws
                        self._connected = True
                        self._last_error = None
                        backoff = self.reconnect_initial
                        self._status("connected")
                        logger.info("connected to %s", self.config.websocket_url)
                        await ws.send(json.dumps(_envelope("hello", self._hello_payload())))
                        self._start_background()
                        try:
                            await self._receive_loop(ws)
                        finally:
                            await self._stop_background()
                            await self.sessions.stop_all(self._stop_reason or "connection closed")
                        if getattr(ws, "close_code", None) in (4401, 4403):
                            raise FatalAuthError(
                                f"backend rejected agent credentials (close code {ws.close_code})"
                            )
                except FatalAuthError as exc:
                    self._last_error = str(exc)
                    logger.error("%s", exc)
                    self._status("auth_rejected")
                    exit_code = 2
                    break
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._last_error = str(exc) or exc.__class__.__name__
                    logger.warning("connection attempt failed: %s", self._last_error)
                finally:
                    self._ws = None
                    self._connected = False
                    await self._stop_background()

                if self._stop_event.is_set():
                    break
                delay = min(self.reconnect_max, backoff) * random.uniform(0.8, 1.2)
                self._status("reconnecting")
                logger.info("reconnecting in %.1fs", delay)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._stop_event.wait(), timeout=delay)
                backoff = min(self.reconnect_max, backoff * 2)
        finally:
            await self.sessions.stop_all(self._stop_reason or "agent shutdown")
            self._connected = False
            self._status("stopped")
        return exit_code

    def _start_background(self) -> None:
        self._background = [
            asyncio.create_task(self._telemetry_loop(), name="telemetry"),
            asyncio.create_task(self._arp_loop(), name="arp-watch"),
        ]

    async def _stop_background(self) -> None:
        tasks, self._background = self._background, []
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        rpc_tasks = list(self._rpc_tasks)
        self._rpc_tasks.clear()
        for task in rpc_tasks:
            task.cancel()
        for task in rpc_tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task

    # --------------------------------------------------------- receive loop
    async def _receive_loop(self, ws: Any) -> None:
        try:
            async for raw in ws:
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8", errors="replace")
                if len(raw) > 2 * 1024 * 1024:
                    logger.warning("dropping oversized frame from backend")
                    continue
                try:
                    message = json.loads(raw)
                except json.JSONDecodeError:
                    logger.warning("dropping non-JSON frame from backend")
                    continue
                if not isinstance(message, dict):
                    continue
                await self._on_message(message)
        except ConnectionClosed as exc:
            logger.info("connection closed: code=%s reason=%s", exc.code, exc.reason)
        if self._stop_event.is_set():
            return
        # Normal iterator end also means the socket closed; raise to trigger reconnect.
        code = getattr(ws, "close_code", None)
        if code in (4401, 4403):
            return
        raise ConnectionError(f"backend closed the connection (code={code})")

    async def _on_message(self, message: dict) -> None:
        msg_type = message.get("type")
        msg_id = message.get("id")
        data = message.get("data") if isinstance(message.get("data"), dict) else {}
        if msg_type == "ping":
            await self.send("pong", {})
            return
        if msg_type == "pong" or msg_type == "hello.ack":
            if msg_type == "hello.ack":
                logger.info(
                    "agent registered as %s (device %s)",
                    data.get("agent_id"),
                    data.get("device_id"),
                )
            return
        if msg_type == "error":
            logger.warning(
                "backend reported error: %s (%s)", data.get("message"), data.get("code")
            )
            return
        if msg_type == "rpc.request":
            if not isinstance(msg_id, str):
                logger.warning("ignoring rpc.request without an id")
                return
            task = asyncio.create_task(
                self._handle_rpc(msg_id, data.get("method"), data.get("params")),
                name=f"rpc-{data.get('method')}",
            )
            self._rpc_tasks.add(task)
            task.add_done_callback(self._rpc_tasks.discard)
            return
        if msg_type == "config.update":
            # Backend envelope: {"config": {...}, "force": bool}
            config = data.get("config", {})
            force = bool(data.get("force", False))
            await self._handle_config_update(config, force)
            return
        logger.debug("ignoring unknown frame type %r", msg_type)

    async def _handle_config_update(self, config: dict, force: bool) -> None:
        """Process a remote configuration update from the backend.

        Supported config keys depend on the agent implementation. Common keys:
        - telemetry_interval_seconds
        - consent_mode
        - screen_fps, screen_quality
        - scan-related settings
        """
        if not isinstance(config, dict):
            config = {}
        allowed = {
            "telemetry_interval_seconds",
            "arp_interval_seconds",
            "heartbeat_seconds",
            "consent_mode",
            "screen_fps",
            "screen_quality",
            "screen_monitor",
            "log_level",
        }
        updates = {k: v for k, v in config.items() if k in allowed}
        ignored = sorted(str(k) for k in config if k not in allowed)
        applied = False
        error: str | None = None
        try:
            if updates:
                new_config = self.config.with_updates(**updates)
                self.config = new_config
                self.telemetry_interval = new_config.telemetry_interval_seconds
                self.arp_interval = new_config.arp_interval_seconds
                applied = bool(updates)
        except Exception as exc:  # validation failure must not break the connection
            error = str(exc)
            logger.warning("rejected remote config update: %s", exc)
        # Acknowledge the update back to the backend
        if self._ws is not None and self._connected:
            try:
                payload: dict[str, Any] = {
                    "config": config,
                    "applied": applied and error is None,
                    "applied_keys": sorted(updates),
                }
                if ignored:
                    payload["ignored_keys"] = ignored
                if error:
                    payload["error"] = error
                await self.send("config.ack", payload)
            except AgentError:
                pass

    async def _handle_rpc(self, msg_id: str, method: Any, params: Any) -> None:
        response = await self.rpc.handle(msg_id, method, params)
        data = response["data"]
        try:
            await self.send("rpc.response", data, msg_id)
        except AgentError:
            logger.warning("could not deliver RPC response for %s", method)
        if method in (
            "session.start",
            "session.stop",
            "terminal.run",
            "file.list",
            "file.read",
            "file.write",
            "process.terminate",
        ):
            self._status("connected" if self._connected else "disconnected")

    # ------------------------------------------------------- background loops
    async def _telemetry_loop(self) -> None:
        try:
            while True:
                started = asyncio.get_running_loop().time()
                stats = await asyncio.to_thread(self.monitor.collect_system)
                await self.send("telemetry", {"stats": stats})
                elapsed = asyncio.get_running_loop().time() - started
                await asyncio.sleep(max(0.2, self.telemetry_interval - elapsed))
        except asyncio.CancelledError:
            raise
        except AgentError as exc:
            logger.info("telemetry stopped: %s", exc.message)
        except Exception:
            logger.exception("telemetry loop failed")

    async def _arp_loop(self) -> None:
        try:
            while True:
                entries = await asyncio.to_thread(self.monitor.read_arp_table)
                if entries:
                    payload = [
                        {"ip": e["ip"], "mac": e["mac"], "vendor": e.get("vendor")}
                        for e in entries
                    ]
                    await self.send("arp.update", {"entries": payload})
                await asyncio.sleep(self.arp_interval)
        except asyncio.CancelledError:
            raise
        except AgentError as exc:
            logger.info("ARP watcher stopped: %s", exc.message)
        except Exception:
            logger.exception("ARP watcher failed")
