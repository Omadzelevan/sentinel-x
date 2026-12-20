"""Visible, manually opened Windows lab console. USB supplies data only."""

import ctypes
import string
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
MARKER = Path("SentinelX-Demo") / "demo.txt"
TOKEN = b"Sentinel X university demo v1"


def marked(root):
    try:
        with (root / MARKER).open("rb") as stream:
            return stream.read(64).strip() == TOKEN
    except OSError:
        return False


def find_drive():
    kernel = ctypes.windll.kernel32
    mask = kernel.GetLogicalDrives()
    for index, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << index):
            root = letter + ":\\"
            if kernel.GetDriveTypeW(root) == 2 and marked(Path(root)):
                return root
    return None


def agent_config():
    if str(PROJECT) not in sys.path:
        sys.path.insert(0, str(PROJECT))
    from sentinel_agent.config import AgentConfig, default_config_path

    cfg = AgentConfig.from_file(default_config_path())
    if not cfg.gui or cfg.consent_mode != "prompt":
        raise ValueError("Use a visible agent with prompt consent.")
    return cfg.server_url


class Desk:
    def __init__(self, window):
        self.window = window
        self.drive = None
        self.process = None
        self.live = tk.BooleanVar(value="--live" in sys.argv)
        self.status = tk.StringVar(value="შეაერთე სადემონსტრაციო USB")
        window.title("Sentinel X | USB Demo")
        panel = ttk.Frame(window, padding=24)
        panel.pack(fill="both", expand=True)
        ttk.Label(panel, text="SENTINEL X   /   USB", font=("Segoe UI", 16)).pack()
        ttk.Label(panel, textvariable=self.status, wraplength=470).pack(pady=18)
        ttk.Checkbutton(panel, text="რეალური აგენტი (მოითხოვს კონფიგურაციას)",
                        variable=self.live).pack()
        ttk.Label(panel, text="მონიშვნის გარეშე იმუშავებს ოფლაინ რეპეტიცია.").pack(pady=6)
        ttk.Button(panel, text="ხელახლა მოთხოვნა", command=self.ask).pack(pady=8)
        ttk.Button(panel, text="დახურვა", command=self.close).pack()
        window.protocol("WM_DELETE_WINDOW", self.close)

    def close(self):
        if self.process and self.process.poll() is None:
            messagebox.showinfo("Sentinel X", "ჯერ გათიშე აგენტი მისი ფანჯრიდან.")
            return
        self.window.destroy()

    def ask(self):
        if not self.drive or find_drive() != self.drive:
            self.status.set("შეაერთე სადემონსტრაციო USB")
            return
        if self.process and self.process.poll() is None:
            return
        live = self.live.get()
        try:
            description = ("გაეშვას აგენტი და გადაიგზავნოს მონიტორინგის მონაცემები?\n"
                           + agent_config() + "\nდისტანციურ სესიებს ცალკე თანხმობა სჭირდება."
                           if live else "დაიწყოს ოფლაინ რეპეტიცია? ქსელთან კავშირი არ დამყარდება.")
        except Exception as exc:
            messagebox.showerror("Sentinel X", f"შეამოწმე კონფიგურაცია და პაკეტები.\n{exc}")
            return
        if not messagebox.askyesno("Sentinel X", f"USB {self.drive}\n{description}",
                                   parent=self.window, default=messagebox.NO):
            self.status.set("უარი — პროგრამა არ გაშვებულა")
            return
        if find_drive() != self.drive:
            self.status.set("USB გამოერთო. სცადე ხელახლა.")
            return
        if not live:
            self.status.set("ოფლაინ რეპეტიცია წარმატებულია • თანხმობა მიღებულია • აგენტი გამორთულია")
            return
        try:
            self.process = subprocess.Popen(
                [sys.executable, "-m", "sentinel_agent", "run"], cwd=PROJECT
            )
            self.status.set("აგენტი გაშვებულია. კავშირი შეამოწმე აგენტის ფანჯარაში.")
        except OSError as exc:
            messagebox.showerror("Sentinel X", str(exc))

    def poll(self):
        if self.process and self.process.poll() is not None:
            self.status.set(f"აგენტი დასრულდა (კოდი {self.process.returncode})")
            self.process = None
        drive = find_drive()
        if drive != self.drive:
            self.drive = drive
            if drive:
                self.ask()
            elif self.process is None:
                self.status.set("შეაერთე სადემონსტრაციო USB")
        self.window.after(900, self.poll)


if __name__ == "__main__":
    if sys.platform != "win32" or ctypes.windll.kernel32.GetDriveTypeW(HERE.anchor) != 3:
        sys.exit("Copy the demo to the Windows PC and run it from the local disk.")
    root = tk.Tk()
    desk = Desk(root)
    root.after(200, desk.poll)
    root.mainloop()
