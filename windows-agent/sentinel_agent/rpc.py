"""RPC method dispatch for the Windows agent.

Every method maps to a real implementation. Unknown or not-yet-implemented
methods (for example Phase 6 scan methods) return an error — never a fake
result.
"""

from __future__ import annotations

import asyncio
import logging
import sys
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
            "service.disable": self._service_disable,
            "service.enable": self._service_enable,
            "service.install": self._service_install,
            "service.uninstall": self._service_uninstall,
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

    # ------------------------------------------------------- Windows Service
    _SERVICE_ACTIONS = {
        "start": "start_service",
        "stop": "stop_service",
        "restart": "restart_service",
        "disable": "disable_service",
        "enable": "enable_service",
        "install": "install",
        "uninstall": "uninstall",
    }

    async def _run_service_action(self, action: str, params: dict) -> dict:
        if sys.platform != "win32":
            raise AgentError("unsupported_operation", "Service control is only available on Windows")
        try:
            from sentinel_agent import service as service_module
        except ImportError as exc:
            raise AgentError("service_not_available", "Service module not available") from exc

        function_name = self._SERVICE_ACTIONS[action]
        function = getattr(service_module, function_name)

        # Stopping/restarting the service from the service's own agent process
        # would kill the process before the RPC reply is delivered. Reply first,
        # then apply the action shortly afterwards.
        if action in ("stop", "restart"):
            loop = asyncio.get_running_loop()

            def _later() -> None:
                try:
                    ok, message = function()
                    logger.info("deferred service.%s completed: ok=%s %s", action, ok, message)
                except Exception:
                    logger.exception("deferred service.%s failed", action)

            loop.call_later(1.0, _later)
            return {
                "scheduled": True,
                "action": action,
                "message": f"Service {action} scheduled; the agent will disconnect shortly.",
            }

        success, message = await asyncio.to_thread(function)
        if not success:
            raise AgentError("service_failed", str(message))
        return {"action": action, "message": str(message)}

    async def _service_start(self, params: dict) -> dict:
        return await self._run_service_action("start", params)

    async def _service_stop(self, params: dict) -> dict:
        return await self._run_service_action("stop", params)

    async def _service_restart(self, params: dict) -> dict:
        return await self._run_service_action("restart", params)

    async def _service_disable(self, params: dict) -> dict:
        return await self._run_service_action("disable", params)

    async def _service_enable(self, params: dict) -> dict:
        return await self._run_service_action("enable", params)

    async def _service_install(self, params: dict) -> dict:
        if sys.platform != "win32":
            raise AgentError("unsupported_operation", "Service control is only available on Windows")
        try:
            from sentinel_agent import service as service_module
        except ImportError as exc:
            raise AgentError("service_not_available", "Service module not available") from exc
        start_type = str(params.get("start_type") or "auto")
        success, message = await asyncio.to_thread(
            service_module.install, None, start_type=start_type, start_now=bool(params.get("start_now", False))
        )
        if not success:
            raise AgentError("service_failed", str(message))
        return {"action": "install", "message": str(message)}

    async def _service_uninstall(self, params: dict) -> dict:
        return await self._run_service_action("uninstall", params)

    async def _service_status(self, params: dict) -> dict:
        if sys.platform != "win32":
            raise AgentError("unsupported_operation", "Service control is only available on Windows")
        try:
            from sentinel_agent import service as service_module
        except ImportError as exc:
            raise AgentError("service_not_available", "Service module not available") from exc
        status = await asyncio.to_thread(service_module.get_status)
        return status
