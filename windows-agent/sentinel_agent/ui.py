"""Visible presence window and on-host consent dialog.

The agent must be visibly running: a small always-on-top status window shows the
connection state, active sessions and an emergency disconnect button. Consent
prompts are modal dialogs with an explicit timeout; nothing is approved
silently.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import queue
import threading
from collections.abc import Callable

logger = logging.getLogger("sentinel.agent.ui")


class AgentWindow(threading.Thread):
    def __init__(self, on_disconnect: Callable[[], None]) -> None:
        super().__init__(name="sentinel-agent-ui", daemon=True)
        self.on_disconnect = on_disconnect
        self._queue: queue.Queue = queue.Queue()
        self.ready = threading.Event()
        self.failed: str | None = None
        self._root = None

    # ------------------------------------------------------------- producer
    def post_status(self, status: dict) -> None:
        self._queue.put(("status", status))

    def ask_consent(self, session_id: str, kind: str, timeout: float, resolve: Callable[[bool], None]) -> None:
        self._queue.put(("consent", (session_id, kind, timeout, resolve)))

    def close(self) -> None:
        self._queue.put(("close", None))

    # ---------------------------------------------------------- Tk thread
    def run(self) -> None:  # pragma: no cover - requires a desktop session
        try:
            import tkinter as tk
            from tkinter import messagebox
        except Exception as exc:
            self.failed = f"Tkinter unavailable: {exc}"
            self.ready.set()
            return
        try:
            root = tk.Tk()
        except Exception as exc:
            self.failed = f"could not open status window: {exc}"
            self.ready.set()
            return
        self._root = root
        root.title("SENTINEL X Agent - Active")
        root.geometry("430x320")
        root.minsize(380, 280)
        root.attributes("-topmost", True)
        root.configure(bg="#0b1220")

        fg = "#e5e7eb"
        muted = "#94a3b8"
        accent = "#22d3ee"
        tk.Label(
            root, text="SENTINEL X", font=("Segoe UI", 16, "bold"), fg=accent, bg="#0b1220"
        ).pack(pady=(14, 0))
        tk.Label(
            root,
            text="Monitored lab workstation - remote sessions require your consent",
            font=("Segoe UI", 8),
            fg=muted,
            bg="#0b1220",
            wraplength=390,
        ).pack(pady=(2, 10))

        state_var = tk.StringVar(value="starting")
        server_var = tk.StringVar(value="")
        sessions_var = tk.StringVar(value="no active sessions")
        roots_var = tk.StringVar(value="")
        self._state_var = state_var
        self._server_var = server_var
        self._sessions_var = sessions_var
        self._roots_var = roots_var
        tk.Label(root, textvariable=state_var, font=("Segoe UI", 12, "bold"), fg="#fbbf24", bg="#0b1220").pack()
        tk.Label(root, textvariable=server_var, font=("Consolas", 8), fg=fg, bg="#0b1220").pack(pady=(4, 0))
        tk.Label(root, textvariable=sessions_var, font=("Segoe UI", 9), fg=fg, bg="#0b1220").pack(pady=(4, 0))
        tk.Label(
            root, textvariable=roots_var, font=("Consolas", 7), fg=muted, bg="#0b1220", wraplength=390
        ).pack(pady=(2, 8))

        def emergency() -> None:
            if messagebox.askyesno(
                "Emergency stop",
                "Disconnect the agent now and end every remote session?",
                parent=root,
            ):
                self.on_disconnect()
                state_var.set("stopped - disconnecting")
                root.after(800, root.destroy)

        tk.Button(
            root,
            text="Emergency disconnect (Ctrl+Alt+End)",
            command=emergency,
            bg="#b91c1c",
            fg="white",
            activebackground="#991b1b",
            activeforeground="white",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=8,
        ).pack(pady=6)
        tk.Label(
            root,
            text="Closing this window asks for confirmation. No autostart is installed.",
            font=("Segoe UI", 7),
            fg=muted,
            bg="#0b1220",
        ).pack(side="bottom", pady=6)

        def on_close() -> None:
            if messagebox.askyesno("Disconnect agent?", "Stop the SENTINEL X agent?", parent=root):
                self.on_disconnect()
                root.destroy()

        root.protocol("WM_DELETE_WINDOW", on_close)

        def poll() -> None:
            try:
                while True:
                    kind, payload = self._queue.get_nowait()
                    if kind == "close":
                        root.destroy()
                        return
                    if kind == "status":
                        self._apply_status(payload)
                    elif kind == "consent":
                        self._show_consent(root, *payload)
            except queue.Empty:
                pass
            except Exception:
                logger.exception("agent UI queue error")
            root.after(150, poll)

        self.ready.set()
        root.after(150, poll)
        root.mainloop()

    def _apply_status(self, status: dict) -> None:  # pragma: no cover - desktop only
        state = str(status.get("state") or "unknown")
        if self._root is not None:
            self._state_var.set(state.replace("_", " ").upper())
        self._server_var.set(str(status.get("server") or ""))
        sessions = status.get("sessions") or []
        if sessions:
            self._sessions_var.set(
                "active: " + ", ".join(f"{s.get('kind')} ({s.get('state')})" for s in sessions)
            )
        else:
            self._sessions_var.set("no active sessions")
        roots = status.get("file_roots") or []
        self._roots_var.set("file roots: " + (", ".join(roots) if roots else "none configured"))
        if status.get("last_error"):
            self._sessions_var.set(self._sessions_var.get() + f" | {status['last_error']}")

    def _show_consent(  # pragma: no cover
        self, root, session_id: str, kind: str, timeout: float, resolve: Callable[[bool], None]
    ) -> None:
        import tkinter as tk

        dialog = tk.Toplevel(root)
        dialog.title("Remote session consent")
        dialog.configure(bg="#0b1220")
        dialog.attributes("-topmost", True)
        dialog.resizable(False, False)
        dialog.grab_set()
        title = tk.Label(
            dialog,
            text=f"Remote {kind} session requested",
            font=("Segoe UI", 12, "bold"),
            fg="#fbbf24",
            bg="#0b1220",
        )
        title.pack(padx=20, pady=(16, 6))
        tk.Label(
            dialog,
            text=(
                "An operator is requesting access to this workstation.\n"
                f"Session: {session_id}\n\n"
                "Allow only if you initiated or expect this session."
            ),
            font=("Segoe UI", 9),
            fg="#e5e7eb",
            bg="#0b1220",
            justify="left",
            wraplength=360,
        ).pack(padx=20, pady=6)
        remaining_local = [int(timeout)]
        countdown = tk.StringVar(value=f"Denies automatically in {remaining_local[0]}s")
        tk.Label(
            dialog, textvariable=countdown, font=("Segoe UI", 8), fg="#94a3b8", bg="#0b1220"
        ).pack(pady=(0, 6))
        answered = {"value": False}

        def finish(granted: bool) -> None:
            if answered["value"]:
                return
            answered["value"] = True
            with contextlib.suppress(Exception):
                dialog.destroy()
            resolve(bool(granted))

        row = tk.Frame(dialog, bg="#0b1220")
        row.pack(pady=(4, 16))
        tk.Button(
            row, text="Deny", command=lambda: finish(False), bg="#334155", fg="white", width=10, relief="flat"
        ).pack(side="left", padx=6)
        tk.Button(
            row, text="Allow", command=lambda: finish(True), bg="#0f766e", fg="white", width=10, relief="flat"
        ).pack(side="left", padx=6)
        dialog.protocol("WM_DELETE_WINDOW", lambda: finish(False))

        def tick() -> None:
            if answered["value"]:
                return
            remaining_local[0] -= 1
            if remaining_local[0] <= 0:
                finish(False)
                return
            countdown.set(f"Denies automatically in {remaining_local[0]}s")
            root.after(1000, tick)

        root.after(1000, tick)


class GuiConsentProvider:
    """Consent provider backed by the visible status window."""

    def __init__(self, window: AgentWindow, loop: asyncio.AbstractEventLoop) -> None:
        self.window = window
        self.loop = loop

    async def request(self, session_id: str, kind: str, timeout: float) -> bool:
        if self.window.failed:
            logger.warning("consent denied: %s", self.window.failed)
            return False
        future: asyncio.Future[bool] = self.loop.create_future()

        def resolve(value: bool) -> None:
            if not future.done():
                self.loop.call_soon_threadsafe(_set_future, future, value)

        self.window.ask_consent(session_id, kind, timeout, resolve)
        try:
            return await asyncio.wait_for(future, timeout=timeout + 5)
        except TimeoutError:
            return False


def _set_future(future: asyncio.Future[bool], value: bool) -> None:
    if not future.done():
        future.set_result(value)
