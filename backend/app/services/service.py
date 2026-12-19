"""Optional host-local Windows Service helpers for the backend process.

In the normal deployment the Windows Service runs on the Windows agent host and
is controlled through the authenticated agent RPC endpoint
``POST /api/agents/{agent_id}/service/{action}``. The functions here are kept
for a backend running directly on Windows and delegate to the agent's
``sentinel_agent.service`` module when it is importable.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from pathlib import Path
from typing import Any

logger = logging.getLogger("backend.service")

_module: Any = None
_svc_error: str | None = None
_initialised = False


def _load_module() -> Any:
    global _module, _svc_error, _initialised
    if _initialised:
        return _module
    _initialised = True
    if sys.platform != "win32":
        _svc_error = "Windows service control is only available on Windows"
        return None
    try:
        agent_root = Path(__file__).resolve().parents[3] / "windows-agent"
        module_path = agent_root / "sentinel_agent" / "service.py"
        if not module_path.exists():
            raise FileNotFoundError(str(module_path))
        spec = importlib.util.spec_from_file_location("_sentinel_agent_service", module_path)
        if spec is None or spec.loader is None:
            raise ImportError("cannot load sentinel_agent.service")
        module = importlib.util.module_from_spec(spec)
        # sentinel_agent.service uses absolute imports from the package.
        if str(agent_root) not in sys.path:
            sys.path.insert(0, str(agent_root))
        spec.loader.exec_module(module)
        _module = module
        _svc_error = None
    except Exception as exc:  # pragma: no cover - platform dependent
        _module = None
        _svc_error = str(exc)
        logger.debug("Windows service module not available: %s", exc)
    return _module


def is_available() -> bool:
    return _load_module() is not None


def get_error() -> str | None:
    _load_module()
    return _svc_error


def _call(name: str) -> dict[str, Any]:
    module = _load_module()
    if module is None:
        return {
            "ok": False,
            "error": _svc_error or "Service module not available",
            "status": "not_supported_on_this_platform",
        }
    try:
        result = getattr(module, name)()
    except Exception as exc:  # pragma: no cover - platform dependent
        return {"ok": False, "error": str(exc)}
    if isinstance(result, tuple) and len(result) == 2:
        return {"ok": bool(result[0]), "message": result[1]}
    if isinstance(result, dict):
        return {"ok": True, "status": result}
    return {"ok": True, "status": result}


def install_sync() -> dict[str, Any]:
    return _call("install")


def uninstall_sync() -> dict[str, Any]:
    return _call("uninstall")


def start_service_sync() -> dict[str, Any]:
    return _call("start_service")


def stop_service_sync() -> dict[str, Any]:
    return _call("stop_service")


def restart_service_sync() -> dict[str, Any]:
    return _call("restart_service")


def get_status_sync() -> dict[str, Any]:
    return _call("get_status")


async def install_async() -> dict[str, Any]:
    return install_sync()


async def uninstall_async() -> dict[str, Any]:
    return uninstall_sync()


async def start_service_async() -> dict[str, Any]:
    return start_service_sync()


async def stop_service_async() -> dict[str, Any]:
    return stop_service_sync()


async def restart_service_async() -> dict[str, Any]:
    return restart_service_sync()


async def get_status_async() -> dict[str, Any]:
    return get_status_sync()
