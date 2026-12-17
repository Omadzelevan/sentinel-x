"""Host telemetry, network inventory and guarded process control.

Only real observations are returned. When something cannot be measured (no
battery, no load average, ARP unavailable) the corresponding field is ``None``
or omitted rather than invented.
"""

from __future__ import annotations

import logging
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from typing import Any

import psutil

from sentinel_agent.errors import AgentError
from sentinel_agent.safety import is_protected_process

logger = logging.getLogger("sentinel.agent.monitor")


def _iso_now() -> str:
    return datetime.now(UTC).isoformat()


_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5}$")
# Windows: "  192.168.56.1          0a-00-27-00-00-02     dynamic"
_ARP_WIN_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)"
)
# Linux: "? (192.168.56.1) at 0a:00:27:00:00:02 [ether] on eth0"
_ARP_NIX_RE = re.compile(
    r"^\S*\s+\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+.*?\son\s+(\S+)"
)


def _fmt_addr(addr: Any) -> str:
    if not addr:
        return "-"
    ip, port = addr[0], addr[1]
    return f"[{ip}]:{port}" if ":" in str(ip) else f"{ip}:{port}"


def parse_arp_output(output: str) -> list[dict]:
    entries: dict[tuple[str, str], dict] = {}
    interface: str | None = None
    for line in output.splitlines():
        heading = re.search(r"Interface:\s*(\S+)", line)
        if heading:
            interface = heading.group(1)
            continue
        win = _ARP_WIN_RE.match(line)
        if win:
            ip, mac, state = win.group(1), win.group(2), win.group(3)
            key = (ip.lower(), mac.lower())
            entries[key] = {
                "ip": ip,
                "mac": mac.lower(),
                "interface": interface,
                "vendor": None,
                "state": state.lower(),
            }
            continue
        nix = _ARP_NIX_RE.match(line)
        if nix:
            ip, mac, iface = nix.group(1), nix.group(2), nix.group(3)
            key = (ip.lower(), mac.lower())
            entries[key] = {
                "ip": ip,
                "mac": mac.lower(),
                "interface": iface,
                "vendor": None,
                "state": None,
            }
    return list(entries.values())


def read_arp_table() -> list[dict]:
    """Return the OS ARP cache; empty list if the lookup is unavailable."""
    if sys.platform == "win32":
        argv = ["arp", "-a"]
    else:
        argv = ["arp", "-an"]
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            timeout=5,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("ARP lookup failed: %s", exc)
        return []
    if result.returncode != 0:
        return []
    raw = result.stdout.decode("utf-8", errors="replace")
    return parse_arp_output(raw)


class Monitor:
    """Collects real host metrics. Thread-safe; meant to be called off-loop."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_net: tuple[float, int, int] | None = None
        # Prime psutil's interval-based CPU counters so the first sample is useful.
        try:
            psutil.cpu_percent(interval=None)
            psutil.cpu_percent(interval=None, percpu=True)
        except Exception:  # pragma: no cover - defensive
            pass
        self._proc_name_cache: dict[int, str | None] = {}

    # ------------------------------------------------------------- system
    def collect_system(self) -> dict:
        now = time.monotonic()
        cpu = float(psutil.cpu_percent(interval=None))
        try:
            per_core = [float(v) for v in psutil.cpu_percent(interval=None, percpu=True)]
        except Exception:
            per_core = []
        freq = psutil.cpu_freq()
        cpu_freq = round(float(freq.current), 1) if freq and freq.current else None
        try:
            load_avg = [round(float(v), 2) for v in psutil.getloadavg()]
        except (OSError, AttributeError):
            load_avg = None

        vm = psutil.virtual_memory()
        memory = {
            "total": int(vm.total),
            "available": int(vm.available),
            "used": int(vm.used),
            "percent": float(vm.percent),
        }
        sm = psutil.swap_memory()
        swap = {
            "total": int(sm.total),
            "available": int(sm.free),
            "used": int(sm.used),
            "percent": float(sm.percent),
        }

        disks: list[dict] = []
        seen_mounts: set[str] = set()
        for part in psutil.disk_partitions(all=False):
            if part.mountpoint in seen_mounts:
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except (PermissionError, OSError):
                continue
            seen_mounts.add(part.mountpoint)
            disks.append(
                {
                    "device": part.device,
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "total": int(usage.total),
                    "used": int(usage.used),
                    "percent": float(usage.percent),
                }
            )

        net = psutil.net_io_counters()
        sent_bps: float | None = None
        recv_bps: float | None = None
        with self._lock:
            previous = self._last_net
            delta_t = now - previous[0] if previous is not None else 0.0
            if previous is not None and delta_t > 0:
                # Counters can reset when an adapter restarts; clamp at zero.
                sent_bps = max(0.0, (net.bytes_sent - previous[1]) / delta_t)
                recv_bps = max(0.0, (net.bytes_recv - previous[2]) / delta_t)
            self._last_net = (now, int(net.bytes_sent), int(net.bytes_recv))
        try:
            conn_count = len(psutil.net_connections(kind="inet"))
        except Exception:
            conn_count = 0

        boot_time = float(psutil.boot_time())
        uname = platform.uname()
        os_info = {
            "system": uname.system,
            "release": uname.release,
            "version": uname.version,
            "machine": uname.machine,
            "hostname": socket.gethostname(),
            "boot_time": boot_time,
            "uptime_seconds": round(max(0.0, time.time() - boot_time), 1),
        }
        battery = None
        try:
            bat = psutil.sensors_battery()
            if bat is not None:
                battery = {
                    "percent": round(float(bat.percent), 1),
                    "plugged": bool(bat.power_plugged),
                    "seconds_left": (
                        None
                        if bat.secsleft in (psutil.POWER_TIME_UNLIMITED, psutil.POWER_TIME_UNKNOWN)
                        else int(bat.secsleft)
                    ),
                }
        except (AttributeError, NotImplementedError, OSError):
            battery = None

        return {
            "cpu_percent": cpu,
            "cpu_per_core": per_core,
            "cpu_freq_mhz": cpu_freq,
            "load_avg": load_avg,
            "memory": memory,
            "swap": swap,
            "disks": disks,
            "network": {
                "bytes_sent": int(net.bytes_sent),
                "bytes_recv": int(net.bytes_recv),
                "packets_sent": int(net.packets_sent),
                "packets_recv": int(net.packets_recv),
                "connections": conn_count,
                "sent_bps": round(sent_bps, 2) if sent_bps is not None else None,
                "recv_bps": round(recv_bps, 2) if recv_bps is not None else None,
            },
            "os": os_info,
            "process_count": len(psutil.pids()),
            "battery": battery,
            "captured_at": _iso_now(),
        }

    # ------------------------------------------------------------ network
    def read_arp_table(self) -> list[dict]:
        return read_arp_table()

    def _process_name_cached(self, pid: int | None) -> str | None:
        if pid is None:
            return None
        if pid in self._proc_name_cache:
            return self._proc_name_cache[pid]
        name: str | None = None
        try:
            name = psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            name = None
        if len(self._proc_name_cache) > 4096:
            self._proc_name_cache.clear()
        self._proc_name_cache[pid] = name
        return name

    def collect_network(self, *, max_connections: int = 500) -> dict:
        interfaces: list[dict] = []
        try:
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
        except Exception as exc:
            logger.warning("interface enumeration failed: %s", exc)
            addrs, stats = {}, {}
        for name, records in sorted(addrs.items()):
            ipv4: list[str] = []
            ipv6: list[str] = []
            mac: str | None = None
            for rec in records:
                family = getattr(rec.family, "name", str(rec.family))
                if family in ("AF_INET", "2"):
                    ipv4.append(rec.address)
                elif family in ("AF_INET6", "23"):
                    # Strip the zone identifier (%12) for readability.
                    ipv6.append(rec.address.split("%")[0])
                elif (
                    family in ("AF_LINK", "AF_PACKET", "17") or (rec.address and _MAC_RE.match(rec.address))
                ) and rec.address and _MAC_RE.match(rec.address):
                    mac = rec.address.lower()
            stat = stats.get(name)
            interfaces.append(
                {
                    "name": name,
                    "ipv4": ipv4,
                    "ipv6": ipv6,
                    "mac": mac,
                    "is_up": bool(stat.isup) if stat else False,
                    "is_loopback": name.lower().startswith("loopback")
                    or (bool(ipv4) and all(a.startswith("127.") for a in ipv4)),
                    "speed_mbps": int(stat.speed) if stat and stat.speed > 0 else None,
                }
            )

        connections: list[dict] = []
        try:
            raw_conns = psutil.net_connections(kind="inet")
        except Exception as exc:
            logger.warning("net_connections failed: %s", exc)
            raw_conns = []
        for conn in raw_conns[:max_connections]:
            family = getattr(conn.family, "name", str(conn.family))
            connections.append(
                {
                    "laddr": _fmt_addr(conn.laddr),
                    "raddr": _fmt_addr(conn.raddr) if conn.raddr else None,
                    "status": str(conn.status or "NONE").upper(),
                    "pid": conn.pid,
                    "process": self._process_name_cached(conn.pid),
                    "family": "ipv6" if "6" in family else "ipv4",
                }
            )
        return {
            "hostname": socket.gethostname(),
            "interfaces": interfaces,
            "connections": connections,
            "arp": read_arp_table(),
            "captured_at": _iso_now(),
        }

    # ----------------------------------------------------------- processes
    def collect_processes(self, *, limit: int = 500) -> dict:
        items: list[dict] = []
        own_pid = os.getpid()
        for proc in psutil.process_iter(
            ["pid", "name", "username", "status", "cpu_percent", "memory_percent", "memory_info", "exe", "create_time"]
        ):
            info = proc.info
            pid = int(info["pid"])
            if pid < 1:
                # PID 0 (System Idle Process) is not a real process and is not
                # addressable through the API (ProcessInfo requires pid >= 1).
                continue
            name = info.get("name") or ""
            memory_info = info.get("memory_info")
            items.append(
                {
                    "pid": pid,
                    "name": name,
                    "username": info.get("username"),
                    "status": info.get("status"),
                    "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 2),
                    "memory_percent": round(float(info.get("memory_percent") or 0.0), 3),
                    "memory_rss": int(memory_info.rss) if memory_info is not None else 0,
                    "exe": info.get("exe"),
                    "create_time": info.get("create_time"),
                    "critical": is_protected_process(pid, name, own_pid=own_pid),
                }
            )
        items.sort(key=lambda p: (-p["memory_percent"], p["pid"]))
        total = len(items)
        return {
            "items": items[:limit],
            "total": total,
            "captured_at": _iso_now(),
        }

    # ---------------------------------------------------------- terminate
    def terminate_process(self, pid: int, *, force: bool = False) -> dict:
        if not isinstance(pid, int) or pid <= 0:
            raise AgentError("invalid_pid", "pid must be a positive integer")
        if pid <= 4:
            raise AgentError("protected_process", "Critical Windows system processes cannot be terminated")
        try:
            proc = psutil.Process(pid)
            name = proc.name()
        except psutil.NoSuchProcess as exc:
            raise AgentError("process_not_found", f"Process {pid} does not exist") from exc
        except psutil.AccessDenied as exc:
            raise AgentError("permission_denied", f"Cannot inspect process {pid}") from exc
        if is_protected_process(pid, name, own_pid=os.getpid()):
            raise AgentError("protected_process", f"Process '{name}' ({pid}) is on the critical-process denylist")
        try:
            if force:
                proc.kill()
            else:
                proc.terminate()
            try:
                proc.wait(timeout=3)
            except psutil.TimeoutExpired as exc:
                raise AgentError(
                    "process_still_running",
                    f"Process '{name}' ({pid}) did not exit; use force only if appropriate",
                ) from exc
        except psutil.NoSuchProcess:
            pass
        except psutil.AccessDenied as exc:
            raise AgentError("permission_denied", f"Cannot terminate process {pid}") from exc
        return {"pid": pid, "name": name, "terminated": True, "forced": bool(force)}
