"""Backend services for Sentinel-X Agent Windows Service control.

Provides synchronous and async-compatible interfaces for Windows Service operations.
These wrappers delegate to the sentinel-agent service module when available.
"""

import asyncio
import logging
from typing import Any

from app.core.errors import AppError

logger = logging.getLogger("backend.service")

# Track if the windows-agent service module is available
_svc_available: bool = False
_svc_error: str | None = None


def _init() -> None:
    global _svc_available, _svc_error
    if _svc_available is not None:
        return
    try:
        # Add the windows-agent directory to the path
        import sys
        wa_path = Path(__file__).parent.parent.parent / "windows-agent" / "sentinel_agent"
        if str(wa_path) not in sys.path:
            sys.path.insert(0, str(wa_path))
        from service import install, uninstall, start_service, stop_service, restart_service, get_status  # type: ignore
        # Test that the functions work
        install()
        uninstall()
        _svc_available = True
    except Exception as e:
        _svc_available = False
        _svc_error = str(e)
        logger.debug("Windows service module not available: %s", e)


_init()


def is_available() -> bool:
    """Check if the Windows service module is available."""
    return _svc_available


def get_error() -> str | None:
    """Get the error message if the service module is not available."""
    return _svc_error


async def install_async() -> dict[str, Any]:
    """Async version: Install the Sentinel-X Agent Windows Service."""
    if not _svc_available:
        return {"ok": False, "error": _svc_error or "Service module not available", "status": "not_available"}
    success, message = await asyncio.to_thread(lambda: install())
    return {"ok": success, "message": message}


async def uninstall_async() -> dict[str, Any]:
    """Async version: Uninstall the Sentinel-X Agent Windows Service."""
    if not _svc_available:
        return {"ok": False, "error": _svc_error or "Service module not available", "status": "not_available"}
    success, message = await asyncio.to_thread(lambda: uninstall())
    return {"ok": success, "message": message}


async def start_service_async() -> dict[str, Any]:
    """Async version: Start the Sentinel-X Agent Windows Service."""
    if not _svc_available:
        return {"ok": False, "error": _svc_error or "Service module not available", "status": "not_available"}
    success, message = await asyncio.to_thread(lambda: start_service())
    return {"ok": success, "message": message}


async def stop_service_async() -> dict[str, Any]:
    """Async version: Stop the Sentinel-X Agent Windows Service."""
    if not _svc_available:
        return {"ok": False, "error": _svc_error or "Service module not available", "status": "not_available"}
    success, message = await asyncio.to_thread(lambda: stop_service())
    return {"ok": success, "message": message}


async def restart_service_async() -> dict[str, Any]:
    """Async version: Restart the Sentinel-X Agent Windows Service."""
    if not _svc_available:
        return {"ok": False, "error": _svc_error or "Service module not available", "status": "not_available"}
    success, message = await asyncio.to_thread(lambda: restart_service())
    return {"ok": success, "message": message}


async def get_status_async() -> dict[str, Any]:
    """Async version: Get the Sentinel-X Agent Windows Service status."""
    if not _svc_available:
        return {
            "ok": False,
            "error": _svc_error or "Service module not available",
            "status": "not_supported_on_this_platform",
        }
    status = await asyncio.to_thread(lambda: get_status())
    return {"ok": True, "status": status}


# Synchronous versions for direct use


def install_sync() -> dict[str, Any]:
    """Sync version: Install the Sentinel-X Agent Windows Service."""
    if not _svc_available:
        return {"ok": False, "error": _svc_error or "Service module not available", "status": "not_available"}
    success, message = install()
    return {"ok": success, "message": message}


def uninstall_sync() -> dict[str, Any]:
    """Sync version: Uninstall the Sentinel-X Agent Windows Service."""
    if not _svc_available:
        return {"ok": False, "error": _svc_error or "Service module not available", "status": "not_available"}
    success, message = uninstall()
    return {"ok": success, "message": message}


def start_service_sync() -> dict[str, Any]:
    """Sync version: Start the Sentinel-X Agent Windows Service."""
    if not _svc_available:
        return {"ok": False, "error": _svc_error or "Service module not available", "status": "not_available"}
    success, message = start_service()
    return {"ok": success, "message": message}


def stop_service_sync() -> dict[str, Any]:
    """Sync version: Stop the Sentinel-X Agent Windows Service."""
    if not _svc_available:
        return {"ok": False, "error": _svc_error or "Service module not available", "status": "not_available"}
    success, message = stop_service()
    return {"ok": success, "message": message}


def restart_service_sync() -> dict[str, Any]:
    """Sync version: Restart the Sentinel-X Agent Windows Service."""
    if not _svc_available:
        return {"ok": False, "error": _svc_error or "Service module not available", "status": "not_available"}
    success, message = restart_service()
    return {"ok": success, "message": message}


def get_status_sync() -> dict[str, Any]:
    """Sync version: Get the Sentinel-X Agent Windows Service status."""
    if not _svc_available:
        return {
            "ok": False,
            "error": _svc_error or "Service module not available",
            "status": "not_supported_on_this_platform",
        }
    status = get_status()
    return {"ok": True, "status": status}