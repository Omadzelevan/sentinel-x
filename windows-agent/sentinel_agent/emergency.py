"""Global emergency hotkey (Ctrl+Alt+End) on Windows.

Uses ``RegisterHotKey`` with a dedicated message-loop thread. If registration
fails (another program owns the combination) the agent logs a warning and the
window's emergency button remains available; it never pretends the hotkey works.
"""

from __future__ import annotations

import contextlib
import ctypes
import logging
import sys
import threading

logger = logging.getLogger("sentinel.agent.hotkey")

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_NOREPEAT = 0x4000
VK_END = 0x23
WM_HOTKEY = 0x0312
WM_QUIT = 0x0012


class HotkeyListener(threading.Thread):
    def __init__(self, callback) -> None:
        super().__init__(name="sentinel-hotkey", daemon=True)
        self.callback = callback
        self.registered = threading.Event()
        self._thread_id: int | None = None
        self._ok = False

    @property
    def ok(self) -> bool:
        return self._ok

    def run(self) -> None:  # pragma: no cover - Windows desktop only
        if sys.platform != "win32":
            self.registered.set()
            return
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        self._thread_id = int(kernel32.GetCurrentThreadId())
        modifiers = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT
        if not user32.RegisterHotKey(None, 1, modifiers, VK_END):
            logger.warning("could not register Ctrl+Alt+End; use the window button")
            self.registered.set()
            return
        self._ok = True
        self.registered.set()
        msg = wintypes.MSG()
        try:
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == WM_HOTKEY:
                    try:
                        self.callback()
                    except Exception:
                        logger.exception("emergency hotkey callback failed")
        finally:
            user32.UnregisterHotKey(None, 1)

    def stop(self) -> None:
        if sys.platform == "win32" and self._thread_id:
            with contextlib.suppress(Exception):  # pragma: no cover
                ctypes.windll.user32.PostThreadMessageW(self._thread_id, WM_QUIT, 0, 0)
        self.join(timeout=2)
