"""Safety boundaries enforced on the monitored host.

These checks are independent of the backend: even a compromised or buggy
backend cannot make the agent run an arbitrary command, escape the configured
file roots, or terminate a critical Windows process.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import ipaddress
import mimetypes
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sentinel_agent.errors import AgentError

# ---------------------------------------------------------------------------
# Critical-process denylist
# ---------------------------------------------------------------------------

# Names are compared case-insensitively with the ".exe" suffix removed.
PROTECTED_PROCESS_NAMES = frozenset(
    {
        "system",
        "system idle process",
        "idle",
        "registry",
        "memcompression",
        "smss",
        "csrss",
        "wininit",
        "winlogon",
        "services",
        "lsass",
        "lsaiso",
        "svchost",
        "fontdrvhost",
        "dwm",
        "explorer",
        "sihost",
        "taskhostw",
        "audiodg",
        "spoolsv",
        "securityhealthservice",
        "securityhealthsystray",
        "msmpeng",
        "mpdefenderservice",
        "nissrv",
        "sense",
        "wudfhost",
    }
)
PROTECTED_PIDS = frozenset({0, 4})


def normalize_process_name(name: str | None) -> str:
    if not name:
        return ""
    lowered = name.strip().lower()
    if lowered.endswith(".exe"):
        lowered = lowered[:-4]
    return lowered


def is_protected_process(pid: int, name: str | None, *, own_pid: int | None = None) -> bool:
    if pid <= 4 or pid in PROTECTED_PIDS:
        return True
    if own_pid is not None and pid == own_pid:
        return True
    return normalize_process_name(name) in PROTECTED_PROCESS_NAMES


# ---------------------------------------------------------------------------
# Path jail
# ---------------------------------------------------------------------------


class PathJail:
    """Resolve every path inside one of the configured roots only."""

    def __init__(self, roots: tuple[Path, ...] | list[Path]) -> None:
        resolved: list[Path] = []
        for root in roots:
            try:
                item = Path(root).resolve(strict=True)
            except OSError as exc:
                raise AgentError("invalid_root", f"Configured file root is unavailable: {root}") from exc
            if not item.is_dir():
                raise AgentError("invalid_root", f"Configured file root is not a directory: {root}")
            resolved.append(item)
        self._roots = tuple(resolved)

    @property
    def roots(self) -> tuple[Path, ...]:
        return self._roots

    def _contained(self, candidate: Path) -> bool:
        return any(candidate == root or candidate.is_relative_to(root) for root in self._roots)

    def resolve(self, requested: str, *, must_exist: bool = True) -> Path:
        if not self._roots:
            raise AgentError("no_file_roots", "No file roots are configured on this agent")
        if not isinstance(requested, str) or "\x00" in requested:
            raise AgentError("invalid_path", "Path is invalid")
        raw_text = requested.strip()
        if not raw_text:
            candidate = self._roots[0]
        else:
            if len(raw_text) > 1024:
                raise AgentError("invalid_path", "Path is too long")
            raw = Path(raw_text)
            if any(part == ".." for part in raw.parts):
                raise AgentError("path_traversal", "Parent-directory traversal is not allowed")
            anchor = raw.anchor
            for part in raw.parts:
                if part == anchor:
                    continue
                if ":" in part:
                    raise AgentError("invalid_path", "Alternate data streams are not allowed")
            candidate = raw if raw.is_absolute() else self._roots[0] / raw
        try:
            resolved = candidate.resolve(strict=must_exist)
        except FileNotFoundError as exc:
            raise AgentError("not_found", "The requested path does not exist") from exc
        except OSError as exc:
            raise AgentError("invalid_path", f"Path could not be resolved: {exc}") from exc
        if not self._contained(resolved):
            raise AgentError("path_outside_jail", "The requested path is outside the allowed roots")
        return resolved

    # ------------------------------------------------------------- operations
    def list_dir(self, requested: str = "", *, limit: int = 500) -> dict:
        directory = self.resolve(requested or "", must_exist=True)
        if not directory.is_dir():
            raise AgentError("not_a_directory", "The requested path is not a directory")
        entries: list[dict] = []
        try:
            children = sorted(directory.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except OSError as exc:
            raise AgentError("permission_denied", f"Directory could not be read: {exc}") from exc
        truncated = False
        for child in children:
            if len(entries) >= limit:
                truncated = True
                break
            try:
                resolved_child = child.resolve(strict=False)
                if not self._contained(resolved_child):
                    continue  # symlink/junction escaping the jail
                stat = child.stat()
                is_dir = child.is_dir()
                entries.append(
                    {
                        "name": child.name,
                        "path": str(child),
                        "kind": "directory" if is_dir else "file",
                        "size": None if is_dir else stat.st_size,
                        "modified_at": datetime.fromtimestamp(stat.st_mtime, UTC).isoformat(),
                        "symlink": child.is_symlink(),
                    }
                )
            except OSError:
                continue
        return {
            "path": str(directory),
            "roots": [str(r) for r in self._roots],
            "parent": (
                str(directory.parent)
                if directory.parent != directory and self._contained(directory.parent)
                else None
            ),
            "entries": entries,
            "truncated": truncated,
        }

    def read_file(self, requested: str, *, max_bytes: int) -> dict:
        target = self.resolve(requested, must_exist=True)
        if not target.is_file():
            raise AgentError("not_a_file", "The requested path is not a regular file")
        try:
            size = target.stat().st_size
            with target.open("rb") as handle:
                data = handle.read(max_bytes + 1)
        except PermissionError as exc:
            raise AgentError("permission_denied", "The file could not be read") from exc
        except OSError as exc:
            raise AgentError("read_failed", f"The file could not be read: {exc}") from exc
        truncated = len(data) > max_bytes
        if truncated:
            data = data[:max_bytes]
        mime, _ = mimetypes.guess_type(str(target))
        text: str | None = None
        if b"\x00" not in data:
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = None
        return {
            "path": str(target),
            "name": target.name,
            "size": size,
            "bytes_returned": len(data),
            "truncated": truncated,
            "mime": mime or "application/octet-stream",
            "encoding": "utf-8" if text is not None else "base64",
            "text": text,
            "data_b64": base64.b64encode(data).decode("ascii"),
        }

    def write_file(self, requested: str, *, content_b64: str, max_bytes: int) -> dict:
        if not isinstance(content_b64, str):
            raise AgentError("invalid_content", "content_b64 must be a base64 string")
        try:
            data = base64.b64decode(content_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise AgentError("invalid_content", "content_b64 is not valid base64") from exc
        if len(data) > max_bytes:
            raise AgentError("file_too_large", f"File exceeds the {max_bytes} byte write limit")
        target = self.resolve(requested, must_exist=False)
        if target == target.parent or target.is_dir():
            raise AgentError("invalid_path", "The target is a directory")
        if not target.parent.is_dir():
            raise AgentError("not_found", "The parent directory does not exist")
        tmp = target.with_name(f".{target.name}.sentinel-tmp")
        try:
            with tmp.open("wb") as handle:
                handle.write(data)
            os.replace(tmp, target)
        except OSError as exc:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
            raise AgentError("write_failed", f"The file could not be written: {exc}") from exc
        return {"path": str(target), "size": len(data)}


# ---------------------------------------------------------------------------
# Restricted terminal
# ---------------------------------------------------------------------------

_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9\-\.]{0,251}[A-Za-z0-9])?$")
_SHELL_META_RE = re.compile(r"[&|<>^;`\r\n\x00]")
_WINDOWS_RESERVED = {"con", "prn", "aux", "nul"}


def _looks_like_host(token: str) -> bool:
    if not token or token.startswith("-") or "\\" in token or "/" in token or "@" in token:
        return False
    if _SHELL_META_RE.search(token):
        return False
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        pass
    if token.lower() in _WINDOWS_RESERVED:
        return False
    return bool(_HOST_RE.match(token))


def _allow_no_args(args: list[str]) -> tuple[bool, str]:
    return (not args, "takes no arguments")


def _allow_choice(choices: set[str], *, max_args: int = 1):
    def check(args: list[str]) -> tuple[bool, str]:
        if len(args) > max_args:
            return False, "too many arguments"
        for arg in args:
            if arg not in choices:
                return False, f"argument not allowed: {arg}"
        return True, ""

    return check


def _check_systeminfo(args: list[str]) -> tuple[bool, str]:
    if not args:
        return True, ""
    if len(args) == 2 and args[0].lower() == "/fo" and args[1].lower() in ("table", "list", "csv"):
        return True, ""
    return False, "only optional '/fo table|list|csv' is allowed"


def _check_ping(args: list[str]) -> tuple[bool, str]:
    if not args or not _looks_like_host(args[0]):
        return False, "a hostname or IP address is required"
    i = 1
    while i < len(args):
        flag = args[i].lower()
        if flag in ("-4", "-6"):
            i += 1
        elif flag in ("-n", "-w"):
            if i + 1 >= len(args):
                return False, f"{flag} requires a value"
            try:
                value = int(args[i + 1])
            except ValueError:
                return False, f"{flag} requires an integer"
            if flag == "-n" and not 1 <= value <= 10:
                return False, "-n count must be between 1 and 10"
            if flag == "-w" and not 100 <= value <= 15000:
                return False, "-w timeout must be between 100 and 15000 ms"
            i += 2
        else:
            return False, f"ping flag not allowed: {args[i]}"
    return True, ""


def _check_nslookup(args: list[str]) -> tuple[bool, str]:
    if not 1 <= len(args) <= 2:
        return False, "nslookup requires a hostname and optional DNS server"
    if not all(_looks_like_host(a) for a in args):
        return False, "nslookup arguments must be hostnames or IP addresses"
    return True, ""


_NETSTAT_FLAGS = set("anoesrqb")


def _check_netstat(args: list[str]) -> tuple[bool, str]:
    if not args:
        return True, ""
    if len(args) > 2:
        return False, "too many arguments"
    for arg in args:
        if not re.match(r"^-[anoesrqb]+$", arg):
            return False, f"netstat argument not allowed: {arg}"
    return True, ""


def _check_arp(args: list[str]) -> tuple[bool, str]:
    if not args:
        return True, ""
    if args[0].lower() != "-a" or len(args) > 2:
        return False, "only 'arp -a [ip]' is allowed"
    if len(args) == 2:
        try:
            ipaddress.ip_address(args[1])
        except ValueError:
            return False, "the interface must be an IP address"
    return True, ""


def _check_route(args: list[str]) -> tuple[bool, str]:
    if not args or args[0].lower() != "print":
        return False, "only 'route print' is allowed"
    if len(args) == 1:
        return True, ""
    if len(args) == 2 and args[1] in ("-4", "-6"):
        return True, ""
    return False, "only 'route print [-4|-6]' is allowed"


def _check_tasklist(args: list[str]) -> tuple[bool, str]:
    i = 0
    while i < len(args):
        arg = args[i]
        low = arg.lower()
        if low == "/nh" or low in ("/svc", "/v"):
            i += 1
        elif low == "/fo":
            if i + 1 >= len(args) or args[i + 1].lower() not in ("table", "list", "csv"):
                return False, "/fo requires table, list or csv"
            i += 2
        elif low == "/fi":
            if i + 1 >= len(args) or len(args[i + 1]) > 120:
                return False, "/fi requires a filter expression"
            if not re.match(r"^[A-Za-z0-9 _.\*=/]+$", args[i + 1]):
                return False, "/fi filter contains unsupported characters"
            i += 2
        else:
            return False, f"tasklist argument not allowed: {arg}"
    return True, ""


def _check_getmac(args: list[str]) -> tuple[bool, str]:
    i = 0
    while i < len(args):
        low = args[i].lower()
        if low in ("/v", "/nh"):
            i += 1
        elif low == "/fo":
            if i + 1 >= len(args) or args[i + 1].lower() not in ("table", "list", "csv"):
                return False, "/fo requires table, list or csv"
            i += 2
        else:
            return False, f"getmac argument not allowed: {args[i]}"
    return True, ""


@dataclass(frozen=True)
class CommandSpec:
    executable: str
    validator: object  # Callable[[list[str]], tuple[bool, str]]
    description: str


COMMANDS: dict[str, CommandSpec] = {
    "hostname": CommandSpec("hostname", _allow_no_args, "Print the computer hostname"),
    "whoami": CommandSpec(
        "whoami", _allow_choice({"/user", "/groups", "/priv", "/all"}, max_args=3), "Current user and privileges"
    ),
    "ipconfig": CommandSpec(
        "ipconfig",
        _allow_choice({"/all", "/allcompartments", "/displaydns"}, max_args=2),
        "Network adapter configuration",
    ),
    "systeminfo": CommandSpec("systeminfo", _check_systeminfo, "Operating system summary"),
    "ping": CommandSpec("ping", _check_ping, "Ping a host (count 1-10, timeout 100-15000 ms)"),
    "nslookup": CommandSpec("nslookup", _check_nslookup, "DNS lookup for a hostname"),
    "netstat": CommandSpec("netstat", _check_netstat, "Network connections and listening ports"),
    "arp": CommandSpec("arp", _check_arp, "ARP cache"),
    "route": CommandSpec("route", _check_route, "Routing table"),
    "tasklist": CommandSpec("tasklist", _check_tasklist, "Running processes"),
    "getmac": CommandSpec("getmac", _check_getmac, "Network adapter MAC addresses"),
}


def parse_command(command: str) -> tuple[CommandSpec, list[str]]:
    """Validate ``command`` and return its spec and argument vector (without exe)."""
    if not isinstance(command, str):
        raise AgentError("invalid_command", "Command must be a string")
    text = command.strip()
    if not text or len(text) > 512:
        raise AgentError("invalid_command", "Command is empty or too long")
    if any(ord(ch) < 32 and ch not in "\t" for ch in text):
        raise AgentError("invalid_command", "Command contains control characters")
    if _SHELL_META_RE.search(text):
        raise AgentError("command_not_allowed", "Shell operators and redirection are not allowed")
    try:
        tokens = shlex.split(text, posix=True)
    except ValueError as exc:
        raise AgentError("invalid_command", f"Command could not be parsed: {exc}") from exc
    if not tokens:
        raise AgentError("invalid_command", "Command is empty")
    exe = tokens[0].strip().lower()
    if exe.endswith(".exe"):
        exe = exe[:-4]
    if "/" in exe or "\\" in exe or ":" in exe or exe not in COMMANDS:
        raise AgentError(
            "command_not_allowed",
            "Command is not in the allowlist: " + ", ".join(sorted(COMMANDS)),
        )
    spec = COMMANDS[exe]
    args = tokens[1:]
    validator = spec.validator
    ok, reason = validator(args)  # type: ignore[operator]
    if not ok:
        raise AgentError("command_not_allowed", f"Refused '{exe}': {reason}")
    return spec, args


def _resolve_executable(name: str) -> str | None:
    """Resolve an allowlisted tool without trusting a user-writable PATH.

    On Windows every allowlisted command ships in ``%SystemRoot%\\System32``;
    resolving there prevents a planted ``hostname.exe`` earlier in PATH from
    being executed by the agent.
    """
    if sys.platform == "win32":
        system_root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
        candidate = Path(system_root) / "System32" / f"{name}.exe"
        if candidate.is_file():
            return str(candidate)
        return None
    return shutil.which(name, path=os.environ.get("PATH") or os.defpath)


def resolve_command_argv(command: str) -> list[str]:
    spec, args = parse_command(command)
    found = _resolve_executable(spec.executable)
    if not found:
        raise AgentError("command_unavailable", f"Executable not found on this host: {spec.executable}")
    # Only the allowlisted executable name is resolved, never a user-supplied path.
    return [found, *args]


async def _read_limited(stream: asyncio.StreamReader | None, limit: int) -> tuple[bytes, bool]:
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = await stream.read(4096)
        if not chunk:
            break
        remaining = limit - total
        if remaining > 0:
            take = chunk[:remaining]
            chunks.append(take)
            total += len(take)
            if len(take) < len(chunk):
                truncated = True
        else:
            truncated = True
    return b"".join(chunks), truncated


def _decode(data: bytes) -> str:
    for encoding in ("utf-8", locale_encoding()):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def locale_encoding() -> str:
    import locale

    return locale.getpreferredencoding(False) or "utf-8"


async def run_allowed_command(
    command: str, *, timeout: float = 15.0, max_output_bytes: int = 64 * 1024
) -> dict:
    argv = resolve_command_argv(command)
    started = time.monotonic()
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            creationflags=creationflags,
        )
    except OSError as exc:
        raise AgentError("command_failed", f"Could not start the command: {exc}") from exc

    readers = asyncio.gather(
        _read_limited(process.stdout, max_output_bytes),
        _read_limited(process.stderr, max_output_bytes),
    )
    timed_out = False
    try:
        await asyncio.wait_for(process.wait(), timeout=timeout)
    except TimeoutError:
        timed_out = True
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        await process.wait()
    except asyncio.CancelledError:
        # Never leave an orphaned child behind when the RPC task is cancelled
        # (session stopped, socket dropped, emergency stop).
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        await process.wait()
        readers.cancel()
        raise
    (stdout, out_trunc), (stderr, err_trunc) = await readers
    return {
        "command": command.strip(),
        "exit_code": process.returncode,
        "stdout": _decode(stdout),
        "stderr": _decode(stderr),
        "truncated": out_trunc or err_trunc,
        "timed_out": timed_out,
        "duration_ms": round((time.monotonic() - started) * 1000, 1),
    }
