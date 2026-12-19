"""RPC method dispatch for the Windows agent.

Every method maps to a real implementation. Unknown or not-yet-implemented
methods (for example Phase 6 scan methods) return an error — never a fake
result.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from sentinel_agent.errors import AgentError
from sentinel_agent.monitor import Monitor
from sentinel_agent.scanner import port_scan, vuln_assessment
from sentinel_agent.sessions import SessionManager

logger = logging.getLogger("sentinel.agent.rpc")


class AgentRPC:
    def __init__(self, monitor: Monitor, sessions: SessionManager) -> None:
        self.monitor = monitor
        self.sessions = sessions
        self._handlers = {
            "system.stats": self._system_stats,
            "network.info": self._network_info,
            "process.list": self._process_list,
            "process.terminate": self._process_terminate,
            "arp.snapshot": self._arp_snapshot,
            "scan.port": self._scan_port,
            "scan.vuln": self._scan_vuln,
            "session.start": self._session_start,
            "session.stop": self._session_stop,
            "terminal.run": self._terminal_run,
            "file.list": self._file_list,
            "file.read": self._file_read,
            "file.write": self._file_write,
            "service.start": self._service_start,
            "service.stop": self._service_stop,
            "service.restart": self._service_restart,
            "service.status": self._service_status,
        }

    @property
    def methods(self) -> list[str]:
        return sorted(self._handlers)

    async def handle(self, msg_id: str, method: Any, params: Any) -> dict:
        """Execute a request and return the ``rpc.response`` envelope."""
        if not isinstance(method, str) or method not in self._handlers:
            return self._error(msg_id, "unsupported_method", f"Method '{method}' is not implemented by this agent")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return self._error(msg_id, "invalid_params", "params must be an object")
        try:
            result = await self._handlers[method](params)
            return {"id": msg_id, "type": "rpc.response", "data": {"ok": True, "result": result}}
        except AgentError as exc:
            return self._error(msg_id, exc.code, exc.message)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("RPC method %s failed", method)
            return self._error(msg_id, "internal_error", f"'{method}' failed on the agent")

    @staticmethod
    def _error(msg_id: str, code: str, message: str) -> dict:
        return {
            "id": msg_id,
            "type": "rpc.response",
            "data": {"ok": False, "error": {"code": code, "message": message}},
        }

    # ------------------------------------------------------------- monitoring
    async def _system_stats(self, params: dict) -> dict:
        return await asyncio.to_thread(self.monitor.collect_system)

    async def _network_info(self, params: dict) -> dict:
        return await asyncio.to_thread(self.monitor.collect_network)

    async def _process_list(self, params: dict) -> dict:
        return await asyncio.to_thread(self.monitor.collect_processes)

    async def _process_terminate(self, params: dict) -> dict:
        pid = params.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            raise AgentError("invalid_pid", "pid must be a positive integer")
        if pid <= 4:
            raise AgentError("protected_process", "Critical Windows system processes cannot be terminated")
        force = params.get("force", False)
        if not isinstance(force, bool):
            raise AgentError("invalid_params", "force must be a boolean")
        result = await asyncio.to_thread(self.monitor.terminate_process, pid, force=force)
        logger.info("terminated process %s (%s), forced=%s", pid, result.get("name"), force)
        return result

    async def _arp_snapshot(self, params: dict) -> dict:
        started = time.monotonic()
        entries = await asyncio.to_thread(self.monitor.read_arp_table)
        results = [
            {
                "target": entry["ip"],
                "port": None,
                "protocol": "arp",
                "state": "present",
                "service": None,
                "version": None,
                "risk": "info",
                "detail": f"MAC {entry['mac']}" + (f" via {entry['interface']}" if entry.get("interface") else ""),
                "recommendation": None,
                "mac": entry["mac"],
            }
            for entry in entries
        ]
        return {
            "results": results,
            "hosts_scanned": len({e["ip"] for e in entries}),
            "ports_scanned": 0,
            "duration_ms": round((time.monotonic() - started) * 1000, 1),
        }

    async def _scan_port(self, params: dict) -> dict:
        targets = params.get("targets")
        ports = params.get("ports")
        timeout = self._scan_timeout(params)
        if not isinstance(targets, list) or not isinstance(ports, list):
            raise AgentError("invalid_params", "targets and ports must be lists")
        return await port_scan(targets, ports, timeout)

    async def _scan_vuln(self, params: dict) -> dict:
        targets = params.get("targets")
        ports = params.get("ports")
        timeout = self._scan_timeout(params)
        if not isinstance(targets, list) or not isinstance(ports, list):
            raise AgentError("invalid_params", "targets and ports must be lists")
        return await vuln_assessment(targets, ports, timeout)

    @staticmethod
    def _scan_timeout(params: dict) -> float:
        options = params.get("options")
        if not isinstance(options, dict):
            return 0.75
        timeout = options.get("timeout_seconds", 0.75)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise AgentError("invalid_params", "timeout_seconds must be numeric")
        if not 0.1 <= float(timeout) <= 5.0:
            raise AgentError("invalid_params", "timeout_seconds must be between 0.1 and 5")
        return float(timeout)

    # --------------------------------------------------------------- sessions
    async def _session_start(self, params: dict) -> dict:
        return await self.sessions.start(
            params.get("session_id"), params.get("kind"), params.get("options")
        )

    async def _session_stop(self, params: dict) -> dict:
        session_id = params.get("session_id")
        if not isinstance(session_id, str) or not session_id:
            raise AgentError("invalid_session", "session_id is required")
        reason = str(params.get("reason") or "stopped by operator")[:120]
        return await self.sessions.stop(session_id, reason)

    async def _terminal_run(self, params: dict) -> dict:
        session_id = params.get("session_id")
        command = params.get("command")
        if not isinstance(session_id, str) or not isinstance(command, str):
            raise AgentError("invalid_params", "session_id and command are required")
        return await self.sessions.run_terminal(session_id, command)

    async def _file_list(self, params: dict) -> dict:
        session_id = params.get("session_id")
        path = params.get("path", "")
        if not isinstance(session_id, str) or not isinstance(path, str):
            raise AgentError("invalid_params", "session_id and path are required")
        return await self.sessions.list_files(session_id, path)

    async def _file_read(self, params: dict) -> dict:
        session_id = params.get("session_id")
        path = params.get("path")
        if not isinstance(session_id, str) or not isinstance(path, str):
            raise AgentError("invalid_params", "session_id and path are required")
        return await self.sessions.read_file(session_id, path, params.get("max_bytes"))

    async def _file_write(self, params: dict) -> dict:
        session_id = params.get("session_id")
        path = params.get("path")
        content_b64 = params.get("content_b64")
        if not isinstance(session_id, str) or not isinstance(path, str) or not isinstance(content_b64, str):
            raise AgentError("invalid_params", "session_id, path and content_b64 are required")
        return await self.sessions.write_file(session_id, path, content_b64)

    async def _service_start(self, params: dict) -> dict:
        """Start the Windows Service."""
        if sys.platform != "win32":
            raise AgentError("unsupported_operation", "Service control is only available on Windows")
        try:
            from sentinel_agent.service import start_service
            success, message = start_service()
            if success:
                return {"ok": True, "result": {"message": message}}
            else:
                raise AgentError("service_failed", message)
        except ImportError:
            raise AgentError("service_not_available", "Service module not available")

    async def _service_stop(self, params: dict) -> dict:
        """Stop the Windows Service."""
        if sys.platform != "win32":
            raise AgentError("unsupported_operation", "Service control is only available on Windows")
        try:
            from sentinel_agent.service import stop_service
            success, message = stop_service()
            if success:
                return {"ok": True, "result": {"message": message}}
            else:
                raise AgentError("service_failed", message)
        except ImportError:
            raise AgentError("service_not_available", "Service module not available")

    async def _service_restart(self, params: dict) -> dict:
        """Restart the Windows Service."""
        if sys.platform != "win32":
            raise AgentError("unsupported_operation", "Service control is only available on Windows")
        try:
            from sentinel_agent.service import restart_service
            success, message = restart_service()
            if success:
                return {"ok": True, "result": {"message": message}}
            else:
                raise AgentError("service_failed", message)
        except ImportError:
            raise AgentError("service_not_available", "Service module not available")

    async def _service_status(self, params: dict) -> dict:
        """Get the Windows Service status."""
        if sys.platform != "win32":
            raise AgentError("unsupported_operation", "Service status is only available on Windows")
        try:
            from sentinel_agent.service import get_status
            status = get_status()
            return {"ok": True, "result": status}
        except ImportError:
            raise AgentError("service_not_available", "Service module not available")
