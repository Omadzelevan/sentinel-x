"""Remote sessions: on-host consent, screen streaming, terminal and files.

The agent never starts a session without local consent. The flow is:

1. Backend calls ``session.start``. The agent records the request as *pending*
   and replies immediately with ``{"consent_required": true, "consented": false}``
   so the RPC does not time out while a human decides.
2. A background task asks the local user (GUI dialog or console prompt). If the
   host is unattended the request is denied.
3. The decision is sent as a ``session.consent`` frame. Only after consent is
   granted does the session become *active* and start streaming/accepting
   terminal commands or file operations.
4. ``session.stop`` (or an emergency stop / disconnect) cancels the tasks.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import sys
from dataclasses import dataclass, field
from typing import Any, Protocol

from sentinel_agent.config import AgentConfig
from sentinel_agent.errors import AgentError
from sentinel_agent.monitor import Monitor
from sentinel_agent.safety import PathJail, run_allowed_command
from sentinel_agent.screen import capture_jpeg

logger = logging.getLogger("sentinel.agent.sessions")

SESSION_KINDS = ("screen", "terminal", "file")


class Sender(Protocol):
    async def send(self, msg_type: str, data: dict, msg_id: str | None = ...) -> None: ...

    async def emit_event(
        self,
        event_type: str,
        severity: str,
        title: str,
        description: str = "",
        data: dict | None = ...,
    ) -> None: ...


class ConsentProvider(Protocol):
    async def request(self, session_id: str, kind: str, timeout: float) -> bool: ...


class DenyConsentProvider:
    """Safe default: unattended hosts deny every remote session."""

    async def request(self, session_id: str, kind: str, timeout: float) -> bool:
        logger.warning("session %s (%s) denied: unattended host has no consent UI", session_id, kind)
        return False


class ConsoleConsentProvider:
    """Ask on the console when interactive; deny otherwise or with mode='deny'."""

    def __init__(self, mode: str = "prompt") -> None:
        self.mode = mode

    async def request(self, session_id: str, kind: str, timeout: float) -> bool:
        if self.mode != "prompt" or not sys.stdin or not sys.stdin.isatty():
            logger.warning("session %s (%s) denied: no interactive console", session_id, kind)
            return False
        prompt = (
            f"\n[SENTINEL X] Remote '{kind}' session {session_id} requests consent.\n"
            f"Allow? Type 'yes' to approve (anything else denies, {int(timeout)}s timeout): "
        )
        try:
            answer = await asyncio.wait_for(asyncio.to_thread(input, prompt), timeout=timeout)
        except (TimeoutError, EOFError, OSError):
            return False
        return answer.strip().lower() in ("yes", "y")


@dataclass
class Session:
    session_id: str
    kind: str
    options: dict
    state: str = "pending"
    consent_task: asyncio.Task | None = None
    stream_task: asyncio.Task | None = None
    frames_sent: int = 0
    extra: dict[str, Any] = field(default_factory=dict)


class SessionManager:
    def __init__(
        self,
        config: AgentConfig,
        sender: Sender,
        monitor: Monitor,
        jail: PathJail,
        consent_provider: ConsentProvider,
        *,
        screen_capture=capture_jpeg,
    ) -> None:
        self.config = config
        self.sender = sender
        self.monitor = monitor
        self.jail = jail
        self.consent_provider = consent_provider
        self._screen_capture = screen_capture
        self._sessions: dict[str, Session] = {}
        self._idle = asyncio.Event()
        self._idle.set()

    # -------------------------------------------------------------- queries
    @property
    def active_sessions(self) -> list[dict]:
        return [
            {"session_id": s.session_id, "kind": s.kind, "state": s.state, "frames_sent": s.frames_sent}
            for s in self._sessions.values()
        ]

    def session(self, session_id: str) -> Session | None:
        return self._sessions.get(session_id)

    def _require_active(self, session_id: str, kind: str) -> Session:
        session = self._sessions.get(session_id)
        if session is None:
            raise AgentError("session_not_active", "The remote session is not active on this host")
        if session.state != "active":
            raise AgentError("consent_required", "The remote session is waiting for on-host consent")
        if session.kind != kind:
            raise AgentError("wrong_session_kind", f"This operation requires a '{kind}' session")
        return session

    async def _emit(self, *args, **kwargs) -> None:
        try:
            await self.sender.emit_event(*args, **kwargs)
        except Exception as exc:  # pragma: no cover - best effort audit trail
            logger.warning("could not report audit event: %s", exc)

    # --------------------------------------------------------- session RPCs
    async def start(self, session_id: str, kind: str, options: dict | None = None) -> dict:
        if not isinstance(session_id, str) or not session_id or len(session_id) > 128:
            raise AgentError("invalid_session", "session_id is required")
        if kind not in SESSION_KINDS:
            raise AgentError("invalid_session_kind", f"Unsupported session kind '{kind}'")
        if session_id in self._sessions:
            raise AgentError("session_exists", "This session already exists")
        session = Session(session_id=session_id, kind=kind, options=dict(options or {}))
        self._sessions[session_id] = session
        self._idle.clear()
        session.consent_task = asyncio.create_task(
            self._consent_flow(session), name=f"consent-{session_id}"
        )
        return {"session_id": session_id, "kind": kind, "consent_required": True, "consented": False}

    async def _consent_flow(self, session: Session) -> None:
        try:
            granted = await self.consent_provider.request(
                session.session_id, session.kind, self.config.consent_timeout_seconds
            )
        except asyncio.CancelledError:
            return
        except Exception:
            logger.exception("consent prompt failed for %s", session.session_id)
            granted = False

        if self._sessions.get(session.session_id) is not session or session.state != "pending":
            return

        try:
            await self.sender.send(
                "session.consent", {"session_id": session.session_id, "consented": bool(granted)}
            )
        except Exception as exc:
            logger.warning("could not send consent decision: %s", exc)
            self._remove(session.session_id)
            return

        if not granted:
            session.state = "denied"
            logger.info("session %s (%s) denied on host", session.session_id, session.kind)
            self._remove(session.session_id)
            return

        session.state = "active"
        logger.info("session %s (%s) consented on host", session.session_id, session.kind)
        if session.kind == "screen" and session.session_id in self._sessions:
            session.stream_task = asyncio.create_task(
                self._screen_loop(session), name=f"screen-{session.session_id}"
            )

    def _remove(self, session_id: str) -> Session | None:
        session = self._sessions.pop(session_id, None)
        if not self._sessions:
            self._idle.set()
        return session

    async def stop(self, session_id: str, reason: str = "stopped by operator") -> dict:
        session = self._remove(session_id)
        if session is None:
            # Idempotent: the backend may stop a session the agent already dropped.
            return {"session_id": session_id, "stopped": True, "was_active": False}
        was_active = session.state == "active"
        session.state = "stopped"
        await self._cancel_session_tasks(session)
        logger.info("session %s stopped: %s", session_id, reason)
        return {"session_id": session_id, "stopped": True, "was_active": was_active}

    async def stop_all(self, reason: str = "agent stopping") -> int:
        sessions = list(self._sessions.values())
        self._sessions.clear()
        self._idle.set()
        for session in sessions:
            session.state = "stopped"
            await self._cancel_session_tasks(session)
        if sessions:
            logger.info("stopped %d remote session(s): %s", len(sessions), reason)
        return len(sessions)

    async def _cancel_session_tasks(self, session: Session) -> None:
        current = asyncio.current_task()
        tasks = [t for t in (session.consent_task, session.stream_task) if t is not None and t is not current]
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task

    # ----------------------------------------------------------- screen loop
    async def _screen_loop(self, session: Session) -> None:
        options = session.options or {}
        fps = options.get("fps", self.config.screen_fps)
        quality = options.get("quality", self.config.screen_quality)
        monitor_index = options.get("monitor", self.config.screen_monitor)
        try:
            fps = max(1, min(int(fps), 15))
        except (TypeError, ValueError):
            fps = self.config.screen_fps
        try:
            quality = max(20, min(int(quality), 90))
        except (TypeError, ValueError):
            quality = self.config.screen_quality
        try:
            monitor_index = int(monitor_index)
        except (TypeError, ValueError):
            monitor_index = self.config.screen_monitor
        interval = 1.0 / fps
        loop = asyncio.get_running_loop()
        try:
            while session.state == "active" and self._sessions.get(session.session_id) is session:
                started = loop.time()
                try:
                    frame = await asyncio.to_thread(self._screen_capture, monitor_index, quality)
                except AgentError as exc:
                    logger.warning("screen capture failed: %s", exc.message)
                    await self._emit(
                        "remote.screen.failed",
                        "high",
                        "Screen capture stopped",
                        exc.message,
                        {"session_id": session.session_id, "code": exc.code},
                    )
                    break
                except Exception as exc:  # pragma: no cover - unexpected capture failure
                    logger.exception("unexpected screen capture failure")
                    await self._emit(
                        "remote.screen.failed",
                        "high",
                        "Screen capture stopped",
                        str(exc),
                        {"session_id": session.session_id},
                    )
                    break
                session.frames_sent += 1
                payload = {"session_id": session.session_id, "seq": session.frames_sent, **frame}
                await self.sender.send("session.frame", payload)
                elapsed = loop.time() - started
                await asyncio.sleep(max(0.01, interval - elapsed))
        except asyncio.CancelledError:
            raise
        finally:
            if session.state == "active":
                session.state = "streaming_stopped"
                self._remove(session.session_id)

    # -------------------------------------------------------- terminal / file
    async def run_terminal(self, session_id: str, command: str) -> dict:
        self._require_active(session_id, "terminal")
        try:
            result = await run_allowed_command(
                command,
                timeout=self.config.terminal_timeout_seconds,
                max_output_bytes=self.config.max_command_output_bytes,
            )
        except AgentError as exc:
            await self._emit(
                "remote.terminal.refused",
                "medium",
                "Terminal command refused on host",
                exc.message,
                {"session_id": session_id, "command": str(command)[:200], "code": exc.code},
            )
            raise
        await self._emit(
            "remote.terminal.command",
            "info",
            "Terminal command executed on host",
            f"Allowed command '{result['command']}' exited with {result['exit_code']}",
            {
                "session_id": session_id,
                "command": result["command"],
                "exit_code": result["exit_code"],
                "timed_out": result["timed_out"],
                "truncated": result["truncated"],
            },
        )
        return result

    async def list_files(self, session_id: str, path: str = "") -> dict:
        self._require_active(session_id, "file")
        result = await asyncio.to_thread(self.jail.list_dir, path or "")
        await self._emit(
            "remote.file.list",
            "info",
            "File directory listed on host",
            result["path"],
            {"session_id": session_id, "path": result["path"], "entries": len(result["entries"])},
        )
        return result

    async def read_file(self, session_id: str, path: str, max_bytes: int | None = None) -> dict:
        self._require_active(session_id, "file")
        limit = self.config.max_file_read_bytes
        if isinstance(max_bytes, int) and max_bytes > 0:
            limit = max(1024, min(limit, max_bytes))
        result = await asyncio.to_thread(self.jail.read_file, path, max_bytes=limit)
        await self._emit(
            "remote.file.read",
            "info",
            "File read on host",
            result["path"],
            {"session_id": session_id, "path": result["path"], "bytes": result["bytes_returned"]},
        )
        return result

    async def write_file(self, session_id: str, path: str, content_b64: str) -> dict:
        self._require_active(session_id, "file")
        result = await asyncio.to_thread(
            self.jail.write_file,
            path,
            content_b64=content_b64,
            max_bytes=self.config.max_file_write_bytes,
        )
        await self._emit(
            "remote.file.write",
            "medium",
            "File written on host",
            result["path"],
            {"session_id": session_id, "path": result["path"], "size": result["size"]},
        )
        return result

    async def wait_idle(self) -> None:
        await self._idle.wait()
