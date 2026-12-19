"""Agent configuration.

Everything the agent needs lives in one JSON file. The API key inside it is the
only secret the agent stores; the file is created with owner-only permissions
(see :mod:`sentinel_agent.secure_store`).

Safety defaults are deliberately strict:

* TLS is required unless ``allow_insecure_ws`` is explicitly set for a lab;
* file access is empty unless at least one directory root is configured;
* remote sessions always require on-host consent;
* the terminal allowlist is fixed in code, not configurable.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from sentinel_agent.errors import ConfigError
from sentinel_agent.secure_store import (
    DPAPI_MACHINE_PREFIX,
    DPAPI_PREFIX,
    protect_api_key,
    unprotect_api_key,
    write_private_text,
)

API_KEY_RE = re.compile(r"^sxk_[0-9a-f]{12}_[A-Za-z0-9_\-]{16,}$")
DEFAULT_CONFIG_NAME = "agent.json"
logger = logging.getLogger("sentinel.agent.config")


def default_config_path() -> Path:
    import os

    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CONFIG_HOME")
    if base:
        return Path(base) / "SentinelX" / DEFAULT_CONFIG_NAME
    return Path.home() / ".config" / "sentinel-x" / DEFAULT_CONFIG_NAME


def default_service_config_path() -> Path:
    """Config location readable by the Windows Service (SYSTEM)."""
    import os

    if sys.platform == "win32":
        base = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
        return Path(base) / "SentinelX" / DEFAULT_CONFIG_NAME
    return Path.home() / ".config" / "sentinel-x-service" / DEFAULT_CONFIG_NAME


def default_file_root() -> Path:
    return Path.home() / "SentinelXShare"


@dataclass(frozen=True)
class AgentConfig:
    server_url: str
    api_key: str
    file_roots: tuple[Path, ...] = field(default_factory=tuple)
    allow_insecure_ws: bool = False
    telemetry_interval_seconds: float = 5.0
    heartbeat_seconds: float = 20.0
    consent_timeout_seconds: float = 60.0
    consent_mode: str = "prompt"  # prompt | deny (unattended hosts)
    terminal_timeout_seconds: float = 15.0
    max_command_output_bytes: int = 64 * 1024
    max_file_read_bytes: int = 256 * 1024
    max_file_write_bytes: int = 1024 * 1024
    screen_fps: int = 2
    screen_quality: int = 55
    screen_monitor: int = 1
    arp_interval_seconds: float = 60.0
    log_level: str = "INFO"
    gui: bool = True
    key_scope: str = "user"  # user (interactive DPAPI) | machine (Windows Service)

    # ---------------------------------------------------------------- loading
    @classmethod
    def from_file(cls, path: Path) -> AgentConfig:
        path = Path(path)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ConfigError(f"agent config not found: {path}") from exc
        except json.JSONDecodeError as exc:
            raise ConfigError(f"agent config is not valid JSON: {path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError("agent config must be a JSON object")
        config = cls.from_dict(raw)
        stored_key = raw.get("api_key")
        if (
            sys.platform == "win32"
            and isinstance(stored_key, str)
            and not stored_key.startswith((DPAPI_PREFIX, DPAPI_MACHINE_PREFIX))
        ):
            try:
                config.save(path)
            except OSError as exc:
                # Keep legacy configs usable if their directory cannot be rewritten.
                logger.warning("could not migrate legacy API key to DPAPI in %s: %s", path, exc)
        return config

    @classmethod
    def from_dict(cls, raw: dict) -> AgentConfig:
        allowed = {
            "server_url",
            "api_key",
            "file_roots",
            "allow_insecure_ws",
            "telemetry_interval_seconds",
            "heartbeat_seconds",
            "consent_timeout_seconds",
            "consent_mode",
            "terminal_timeout_seconds",
            "max_command_output_bytes",
            "max_file_read_bytes",
            "max_file_write_bytes",
            "screen_fps",
            "screen_quality",
            "screen_monitor",
            "arp_interval_seconds",
            "log_level",
            "gui",
            "key_scope",
        }
        unknown = set(raw) - allowed
        if unknown:
            raise ConfigError(f"unknown config key(s): {', '.join(sorted(unknown))}")
        missing = {"server_url", "api_key"} - set(raw)
        if missing:
            raise ConfigError(f"missing required config key(s): {', '.join(sorted(missing))}")

        roots_raw = raw.get("file_roots") or []
        if not isinstance(roots_raw, list) or not all(isinstance(r, str) for r in roots_raw):
            raise ConfigError("file_roots must be a list of directory paths")
        roots: list[Path] = []
        for entry in roots_raw:
            root = Path(entry).expanduser()
            try:
                resolved = root.resolve(strict=True)
            except OSError as exc:
                raise ConfigError(f"file root does not exist: {entry}") from exc
            if not resolved.is_dir():
                raise ConfigError(f"file root is not a directory: {entry}")
            roots.append(resolved)

        server_url = raw["server_url"]
        if not isinstance(server_url, str) or not server_url.strip():
            raise ConfigError("server_url must be a non-empty string")
        stored_key = raw["api_key"]
        if isinstance(stored_key, str) and stored_key.startswith((DPAPI_PREFIX, DPAPI_MACHINE_PREFIX)):
            try:
                api_key = unprotect_api_key(stored_key)
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                raise ConfigError("api_key cannot be decrypted for this Windows user") from exc
        else:
            api_key = stored_key
        if not isinstance(api_key, str) or not API_KEY_RE.match(api_key):
            raise ConfigError("api_key must look like sxk_<12 hex>_<token>")
        if "key_scope" in raw:
            key_scope = str(raw.get("key_scope"))
        elif isinstance(stored_key, str) and stored_key.startswith(DPAPI_MACHINE_PREFIX):
            key_scope = "machine"
        else:
            key_scope = "user"
        if key_scope not in ("user", "machine"):
            raise ConfigError("key_scope must be 'user' or 'machine'")

        config = cls(
            server_url=server_url.strip(),
            api_key=api_key,
            file_roots=tuple(roots),
            allow_insecure_ws=bool(raw.get("allow_insecure_ws", False)),
            telemetry_interval_seconds=float(raw.get("telemetry_interval_seconds", 5.0)),
            heartbeat_seconds=float(raw.get("heartbeat_seconds", 20.0)),
            consent_timeout_seconds=float(raw.get("consent_timeout_seconds", 60.0)),
            consent_mode=str(raw.get("consent_mode", "prompt")),
            terminal_timeout_seconds=float(raw.get("terminal_timeout_seconds", 15.0)),
            max_command_output_bytes=int(raw.get("max_command_output_bytes", 64 * 1024)),
            max_file_read_bytes=int(raw.get("max_file_read_bytes", 256 * 1024)),
            max_file_write_bytes=int(raw.get("max_file_write_bytes", 1024 * 1024)),
            screen_fps=int(raw.get("screen_fps", 2)),
            screen_quality=int(raw.get("screen_quality", 55)),
            screen_monitor=int(raw.get("screen_monitor", 1)),
            arp_interval_seconds=float(raw.get("arp_interval_seconds", 60.0)),
            log_level=str(raw.get("log_level", "INFO")),
            gui=bool(raw.get("gui", True)),
            key_scope=key_scope,
        )
        config.validate()
        return config

    # ------------------------------------------------------------- validation
    def validate(self) -> None:
        parts = urlsplit(self.server_url)
        if parts.scheme not in ("https", "http", "wss", "ws"):
            raise ConfigError("server_url must use https://, http://, wss:// or ws://")
        if not parts.hostname:
            raise ConfigError("server_url must include a host")
        secure = parts.scheme in ("https", "wss")
        if not secure and not self.allow_insecure_ws:
            raise ConfigError(
                "server_url is not TLS-protected; set allow_insecure_ws=true only for a local lab"
            )
        if parts.username or parts.password:
            raise ConfigError("server_url must not contain credentials")
        if self.consent_mode not in ("prompt", "deny"):
            raise ConfigError("consent_mode must be 'prompt' or 'deny'")
        for name, value, low, high in (
            ("telemetry_interval_seconds", self.telemetry_interval_seconds, 1.0, 300.0),
            ("heartbeat_seconds", self.heartbeat_seconds, 5.0, 120.0),
            ("consent_timeout_seconds", self.consent_timeout_seconds, 5.0, 300.0),
            ("terminal_timeout_seconds", self.terminal_timeout_seconds, 1.0, 120.0),
            ("arp_interval_seconds", self.arp_interval_seconds, 10.0, 3600.0),
        ):
            if not low <= value <= high:
                raise ConfigError(f"{name} must be between {low} and {high}")
        if not 1 <= self.screen_fps <= 15:
            raise ConfigError("screen_fps must be between 1 and 15")
        if not 20 <= self.screen_quality <= 90:
            raise ConfigError("screen_quality must be between 20 and 90")
        if self.screen_monitor < 1:
            raise ConfigError("screen_monitor must be >= 1")
        if not 4096 <= self.max_command_output_bytes <= 4 * 1024 * 1024:
            raise ConfigError("max_command_output_bytes must be between 4 KiB and 4 MiB")
        if not 4096 <= self.max_file_read_bytes <= 16 * 1024 * 1024:
            raise ConfigError("max_file_read_bytes must be between 4 KiB and 16 MiB")
        if not 4096 <= self.max_file_write_bytes <= 16 * 1024 * 1024:
            raise ConfigError("max_file_write_bytes must be between 4 KiB and 16 MiB")
        if self.log_level.upper() not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            raise ConfigError("log_level is invalid")

    # ------------------------------------------------------------- accessors
    @property
    def secure_transport(self) -> bool:
        return urlsplit(self.server_url).scheme in ("https", "wss")

    @property
    def websocket_url(self) -> str:
        parts = urlsplit(self.server_url)
        scheme = "wss" if parts.scheme in ("https", "wss") else "ws"
        path = parts.path.rstrip("/")
        if not path.endswith("/ws/agent"):
            path = f"{path}/ws/agent"
        return urlunsplit((scheme, parts.netloc, path, "", ""))

    def redacted(self) -> dict:
        payload = self.to_dict()
        payload["api_key"] = "sxk_<redacted>"
        return payload

    def to_dict(self) -> dict:
        return {
            "server_url": self.server_url,
            "api_key": protect_api_key(self.api_key, machine=self.key_scope == "machine"),
            "key_scope": self.key_scope,
            "file_roots": [str(p) for p in self.file_roots],
            "allow_insecure_ws": self.allow_insecure_ws,
            "telemetry_interval_seconds": self.telemetry_interval_seconds,
            "heartbeat_seconds": self.heartbeat_seconds,
            "consent_timeout_seconds": self.consent_timeout_seconds,
            "consent_mode": self.consent_mode,
            "terminal_timeout_seconds": self.terminal_timeout_seconds,
            "max_command_output_bytes": self.max_command_output_bytes,
            "max_file_read_bytes": self.max_file_read_bytes,
            "max_file_write_bytes": self.max_file_write_bytes,
            "screen_fps": self.screen_fps,
            "screen_quality": self.screen_quality,
            "screen_monitor": self.screen_monitor,
            "arp_interval_seconds": self.arp_interval_seconds,
            "log_level": self.log_level,
            "gui": self.gui,
        }

    def with_updates(self, **changes) -> AgentConfig:
        updated = replace(self, **changes)
        updated.validate()
        return updated

    def save(self, path: Path) -> None:
        path = Path(path)
        write_private_text(
            path,
            json.dumps(self.to_dict(), indent=2) + "\n",
            machine=self.key_scope == "machine",
        )
