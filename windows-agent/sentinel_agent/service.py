"""Windows Service lifecycle for the SENTINEL X Agent.

The service is registered with the standard Windows Service Control Manager
under the clearly visible name ``Sentinel-X Agent`` (service key
``SentinelXAgent``). It runs in the background without a console window, starts
automatically at boot when requested by the user during installation, and is
controlled through ``sc.exe`` / the SCM.

Design notes
------------
* No stealth: the service appears in Services MMC, Task Manager and ``sc query``.
* No AV/Defender bypass, no hiding, no undocumented persistence.
* Remote interactive sessions still require *on-host* consent. Because a
  session-0 service cannot show a Tk window, it asks the active console user
  through ``WTSSendMessageW`` (a standard Windows message box) and denies on
  timeout or when no user is logged in.
* Configuration for the service lives in ``%PROGRAMDATA%\\SentinelX\\agent.json``
  (ACL: SYSTEM + Administrators) and the API key is DPAPI machine-scope
  encrypted so the service can decrypt it; see ``config.py``/``secure_store.py``.
* ``AgentRuntime`` already performs automatic WSS reconnection with capped
  exponential backoff. The service wrapper supervises that runtime and restarts
  it with backoff if it ever exits unexpectedly, while ``sc failure`` adds SCM
  level crash recovery.

All mutating helpers return ``(success: bool, message: str)`` and refuse to do
anything on non-Windows platforms.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger("sentinel.service")

SERVICE_NAME = "SentinelXAgent"
DISPLAY_NAME = "Sentinel-X Agent"
DESCRIPTION = "SENTINEL X Cybersecurity Monitoring & Defense Platform - Windows Agent"
SERVICE_ID = "SentinelXAgent-v1.0"

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _import_win32() -> tuple[Any, Any, Any, Any, Any]:
    """Import pywin32 service modules lazily (available on Windows only)."""
    if sys.platform != "win32":
        return None, None, None, None, None
    try:
        import servicemanager  # type: ignore
        import win32service  # type: ignore
        import win32serviceutil  # type: ignore
        import winerror  # type: ignore
    except ImportError:
        return None, None, None, None, None
    return win32service, win32serviceutil, winerror, servicemanager, win32serviceutil


# ---------------------------------------------------------------------------
# sc.exe helpers (language-independent enough for status queries)
# ---------------------------------------------------------------------------

def _sc(args: list[str], timeout: float = 30.0) -> tuple[int, str]:
    if sys.platform != "win32":
        return 1, "Windows Service control is only available on Windows."
    try:
        completed = subprocess.run(
            ["sc.exe", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)
    output = (completed.stdout or "").strip() or (completed.stderr or "").strip()
    return completed.returncode, output


def _service_binary_path(config_path: Path) -> str:
    """Command line the SCM uses to launch the agent in service mode."""
    config = str(Path(config_path))
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" service --config "{config}"'
    # Source / virtualenv install: run the package with the same interpreter.
    python = Path(sys.executable)
    # Prefer pythonw.exe for background operation when it exists.
    pythonw = python.with_name("pythonw.exe")
    if pythonw.exists():
        python = pythonw
    return f'"{python}" -m sentinel_agent service --config "{config}"'


def _normalise_config(config_path: str | Path | None) -> Path:
    from sentinel_agent.config import default_service_config_path

    return Path(config_path) if config_path else default_service_config_path()


def install(
    config_path: str | Path | None = None,
    *,
    start_type: str = "auto",
    start_now: bool = False,
) -> tuple[bool, str]:
    """Register (or update) the Sentinel-X Agent Windows Service.

    ``start_type`` is ``"auto"`` (start at boot), ``"manual"`` or ``"disabled"``.
    Requires an elevated (Administrator) shell.
    """
    if sys.platform != "win32":
        return False, "Windows Service mode is only available on Windows."
    if start_type not in ("auto", "manual", "disabled"):
        return False, "start_type must be auto, manual or disabled"
    config = _normalise_config(config_path)
    if not config.exists():
        return False, f"Service configuration not found: {config}"
    binary = _service_binary_path(config)

    rc, _ = _sc(["query", SERVICE_NAME])
    if rc == 0:
        rc, out = _sc([
            "config", SERVICE_NAME,
            "binPath=", binary,
            "start=", start_type,
            "DisplayName=", DISPLAY_NAME,
        ])
        if rc != 0:
            return False, f"sc config failed ({rc}): {out}"
        action = "updated"
    else:
        rc, out = _sc([
            "create", SERVICE_NAME,
            "binPath=", binary,
            "start=", start_type,
            "DisplayName=", DISPLAY_NAME,
        ])
        if rc != 0:
            return False, f"sc create failed ({rc}): {out}"
        action = "installed"

    # Non-fatal metadata/recovery settings.
    _sc(["description", SERVICE_NAME, DESCRIPTION])
    # Controlled automatic recovery after crashes (5s, 15s, 60s; reset daily).
    _sc(["failure", SERVICE_NAME, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/60000"])
    _sc(["failureflag", SERVICE_NAME, "1"])

    if start_now and start_type != "disabled":
        ok, message = start_service()
        if not ok and "already running" not in message.lower() and "1056" not in message:
            return False, f"Service {action} but start failed: {message}"
    return True, f"Sentinel-X Agent service {action} successfully (start={start_type})."


def uninstall() -> tuple[bool, str]:
    """Stop and remove the Windows Service. Configuration is preserved."""
    if sys.platform != "win32":
        return False, "Windows Service mode is only available on Windows."
    rc, _ = _sc(["query", SERVICE_NAME])
    if rc != 0:
        return True, "Service is not installed"
    _sc(["stop", SERVICE_NAME])
    for _ in range(15):
        status = get_status()
        if status.get("status") in ("stopped", "not_installed"):
            break
        time.sleep(1.0)
    rc, out = _sc(["delete", SERVICE_NAME])
    if rc != 0:
        return False, f"sc delete failed ({rc}): {out}"
    return True, "Service uninstalled successfully"


def start_service() -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows Service mode is only available on Windows."
    rc, out = _sc(["start", SERVICE_NAME])
    if rc == 0:
        return True, "Service start requested"
    if "1056" in out or "already been started" in out.lower() or "already running" in out.lower():
        return True, "Service is already running"
    if "1060" in out or "does not exist" in out.lower():
        return False, "Service not installed"
    return False, f"sc start failed ({rc}): {out}"


def stop_service() -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows Service mode is only available on Windows."
    rc, _ = _sc(["query", SERVICE_NAME])
    if rc != 0:
        return False, "Service not installed"
    rc, out = _sc(["stop", SERVICE_NAME])
    if rc == 0:
        return True, "Service stop requested"
    if "1062" in out or "not started" in out.lower():
        return True, "Service is already stopped"
    return False, f"sc stop failed ({rc}): {out}"


def restart_service() -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows Service mode is only available on Windows."
    ok, message = stop_service()
    if not ok:
        return False, message
    for _ in range(20):
        status = get_status()
        if status.get("status") in ("stopped", "not_installed"):
            break
        time.sleep(0.5)
    return start_service()


def set_start_type(start_type: str) -> tuple[bool, str]:
    """Change the service start type: ``auto``, ``manual`` or ``disabled``."""
    if sys.platform != "win32":
        return False, "Windows Service mode is only available on Windows."
    if start_type not in ("auto", "manual", "disabled"):
        return False, "start_type must be auto, manual or disabled"
    rc, out = _sc(["config", SERVICE_NAME, "start=", start_type])
    if rc != 0:
        return False, f"sc config failed ({rc}): {out}"
    return True, f"Service start type set to {start_type}"


def disable_service() -> tuple[bool, str]:
    """Disable automatic start (the service keeps running until stopped)."""
    return set_start_type("disabled")


def enable_service() -> tuple[bool, str]:
    """Re-enable automatic start at boot."""
    return set_start_type("auto")


def get_status() -> dict[str, Any]:
    """Return a service status dictionary (never raises)."""
    base = {
        "service_name": SERVICE_NAME,
        "display_name": DISPLAY_NAME,
        "status": "not_supported_on_this_platform",
        "start_type": "unknown",
    }
    if sys.platform != "win32":
        return base

    rc, out = _sc(["query", SERVICE_NAME])
    if rc != 0:
        base["status"] = "not_installed"
        base["start_type"] = "unknown"
        return base
    state_map = {
        "STOPPED": "stopped",
        "START_PENDING": "start_pending",
        "STOP_PENDING": "stop_pending",
        "RUNNING": "running",
        "CONTINUE_PENDING": "continue_pending",
        "PAUSE_PENDING": "pause_pending",
        "PAUSED": "paused",
    }
    status_value = "unknown"
    for token, label in state_map.items():
        if token in out.upper():
            status_value = label
            break
    base["status"] = status_value

    rc2, qc = _sc(["qc", SERVICE_NAME])
    if rc2 == 0:
        upper = qc.upper()
        if "AUTO_START" in upper:
            base["start_type"] = "automatic"
        elif "DEMAND_START" in upper:
            base["start_type"] = "manual"
        elif "DISABLED" in upper:
            base["start_type"] = "disabled"
    return base


# ---------------------------------------------------------------------------
# Windows service framework (pywin32)
# ---------------------------------------------------------------------------

_SERVICE_CONFIG_PATH: Path | None = None
_SERVICE_START_TYPE: str = "auto"


def set_service_runtime_context(config_path: str | Path | None = None, start_type: str = "auto") -> None:
    """Store launch parameters for the SCM-launched service process."""
    global _SERVICE_CONFIG_PATH, _SERVICE_START_TYPE
    if config_path:
        _SERVICE_CONFIG_PATH = Path(config_path)
    _SERVICE_START_TYPE = start_type


class WindowsSessionConsentProvider:
    """Ask the logged-in console user for consent via WTSSendMessageW."""

    async def request(self, session_id: str, kind: str, timeout: float) -> bool:
        if sys.platform != "win32":
            return False
        try:
            return await asyncio.to_thread(self._prompt_blocking, session_id, kind, timeout)
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("consent prompt failed: %s", exc)
            return False

    @staticmethod
    def _prompt_blocking(session_id: str, kind: str, timeout: float) -> bool:
        import ctypes
        from ctypes import wintypes

        wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
        wtsapi32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
        console_session = wtsapi32.WTSGetActiveConsoleSessionId()
        if console_session == 0xFFFFFFFF:
            logger.info("session %s (%s) denied: no interactive console session", session_id, kind)
            return False

        title = "SENTINEL X Agent - Remote Access Request"
        message = (
            f"A remote '{kind}' session ({session_id}) is requesting access to this computer.\n\n"
            "Choose Yes to allow it, No to deny. The request is denied automatically on timeout."
        )
        MB_YESNO = 0x4
        MB_ICONWARNING = 0x30
        MB_SYSTEMMODAL = 0x1000
        MB_SETFOREGROUND = 0x10000
        IDYES = 6
        response = wintypes.DWORD(0)
        wtsapi32.WTSSendMessageW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR,
            wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
            wintypes.DWORD, wintypes.BOOL,
        ]
        wtsapi32.WTSSendMessageW.restype = wintypes.BOOL
        ok = wtsapi32.WTSSendMessageW(
            0,
            console_session,
            title,
            message,
            MB_YESNO | MB_ICONWARNING | MB_SYSTEMMODAL | MB_SETFOREGROUND,
            0,
            ctypes.byref(response),
            max(1, int(timeout)) * 1000,
            True,
        )
        if not ok:
            logger.warning("WTSSendMessageW failed: %s", ctypes.get_last_error())
            return False
        return response.value == IDYES


try:  # pragma: no cover - Windows only
    if sys.platform == "win32":
        import servicemanager  # type: ignore
        import win32event  # type: ignore
        import win32service  # type: ignore
        import win32serviceutil  # type: ignore
        _WIN32_SERVICE = True
    else:
        _WIN32_SERVICE = False
except ImportError:  # pragma: no cover
    _WIN32_SERVICE = False


if _WIN32_SERVICE:

    class SentinelXService(win32serviceutil.ServiceFramework):  # type: ignore[misc]
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = DISPLAY_NAME
        _svc_description_ = DESCRIPTION

        def __init__(self, args: Any = None) -> None:
            win32serviceutil.ServiceFramework.__init__(self, args if args else [SERVICE_NAME])
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self._stop_requested = threading.Event()
            self._runtime_loop: Any = None
            self._runtime: Any = None
            self._lock = threading.Lock()

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self._stop_requested.set()
            with self._lock:
                loop = self._runtime_loop
                runtime = self._runtime
            if loop is not None and runtime is not None:
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(runtime.request_stop, "Windows Service stopped")
            win32event.SetEvent(self.hWaitStop)

        def _load_config(self):
            from sentinel_agent.config import AgentConfig, default_service_config_path

            path = _SERVICE_CONFIG_PATH or default_service_config_path()
            return AgentConfig.from_file(path)

        def _run_runtime_once(self, config: Any, holder: dict[str, Any]) -> int:
            from sentinel_agent.ws_client import AgentRuntime

            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                runtime = AgentRuntime(
                    config,
                    consent_provider=WindowsSessionConsentProvider(),
                    status_callback=lambda s: logger.info("agent status: %s", s.get("state")),
                )
                with self._lock:
                    self._runtime_loop = loop
                    self._runtime = runtime
                holder["loop"] = loop
                holder["runtime"] = runtime
                return loop.run_until_complete(runtime.run())
            finally:
                with self._lock:
                    self._runtime_loop = None
                    self._runtime = None
                with contextlib.suppress(Exception):
                    loop.run_until_complete(loop.shutdown_asyncgens())
                loop.close()

        def SvcDoRun(self) -> None:
            with contextlib.suppress(Exception):
                servicemanager.LogMsg(
                    servicemanager.EVENTLOG_INFORMATION_TYPE,
                    servicemanager.PYS_SERVICE_STARTED,
                    (self._svc_name_, ""),
                )
            self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            backoff = 2.0

            def _target(cfg: Any, hold: dict[str, Any], res: dict[str, Any]) -> None:
                try:
                    res["code"] = self._run_runtime_once(cfg, hold)
                except Exception as exc:  # pragma: no cover - runtime failure
                    res["error"] = str(exc)
                    logger.exception("agent runtime failed inside service")

            while not self._stop_requested.is_set():
                try:
                    config = self._load_config()
                except Exception as exc:
                    logger.error("service configuration error: %s", exc)
                    self._stop_requested.wait(30.0)
                    continue

                holder: dict[str, Any] = {}
                result: dict[str, Any] = {}

                thread = threading.Thread(
                    target=_target,
                    args=(config, holder, result),
                    name="sentinel-agent-runtime",
                    daemon=True,
                )
                thread.start()
                started = time.monotonic()

                # Health monitoring: supervise the runtime thread until stop is requested.
                while thread.is_alive() and not self._stop_requested.is_set():
                    thread.join(timeout=1.0)
                    if time.monotonic() - started > 30.0 and thread.is_alive():
                        # Runtime is long-lived; reset backoff while healthy.
                        backoff = 2.0

                if self._stop_requested.is_set():
                    loop = holder.get("loop")
                    runtime = holder.get("runtime")
                    if loop is not None and runtime is not None:
                        with contextlib.suppress(RuntimeError):
                            loop.call_soon_threadsafe(runtime.request_stop, "Windows Service stopped")
                    thread.join(timeout=20.0)
                    break

                error = result.get("error")
                code = result.get("code")
                logger.warning(
                    "agent runtime exited unexpectedly (code=%s error=%s); restarting in %.1fs",
                    code, error, backoff,
                )
                # Controlled automatic recovery with capped exponential backoff.
                self._stop_requested.wait(backoff)
                backoff = min(60.0, backoff * 2.0)

            with contextlib.suppress(Exception):
                servicemanager.LogMsg(
                    servicemanager.EVENTLOG_INFORMATION_TYPE,
                    servicemanager.PYS_SERVICE_STOPPED,
                    (self._svc_name_, ""),
                )


def run_service_dispatcher() -> int:
    """Entry point used by ``sentinel_agent service`` when started by the SCM."""
    if sys.platform != "win32":
        print("Windows Service mode is only available on Windows.", file=sys.stderr)
        return 1
    if not _WIN32_SERVICE:
        print(
            "pywin32 is required for Windows Service mode (pip install pywin32).",
            file=sys.stderr,
        )
        return 1
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(SentinelXService)
    servicemanager.StartServiceCtrlDispatcher()
    return 0


if not _WIN32_SERVICE:

    class SentinelXService:  # type: ignore[no-redef]
        """Placeholder so imports work on non-Windows platforms."""

        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = DISPLAY_NAME
        _svc_description_ = DESCRIPTION

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise RuntimeError("Windows Service mode is only available on Windows")
