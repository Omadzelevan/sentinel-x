"""Application configuration.

All settings are overridable with ``SENTINEL_``-prefixed environment variables
(see ``.env.example``). List-like settings are comma-separated strings to keep
environment parsing predictable across shells.
"""

from __future__ import annotations

import logging
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("sentinel.config")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- identity -------------------------------------------------------
    app_name: str = "SENTINEL X"
    app_version: str = "0.2.0"
    environment: Literal["development", "test", "production"] = "development"
    debug: bool = False
    api_prefix: str = "/api"

    # --- secrets / tokens ----------------------------------------------
    secret_key: str = ""
    jwt_algorithm: str = "HS256"
    access_token_ttl_minutes: int = 15
    refresh_token_ttl_days: int = 7
    ws_ticket_ttl_seconds: int = 60

    # --- storage --------------------------------------------------------
    database_url: str = "sqlite:///./data/sentinel.db"
    auto_create_schema: bool = True
    data_dir: str = "./data"
    # Optional path to a built dashboard (dashboard/dist). When set, the
    # backend serves the SPA at / with history fallback alongside /api and /ws.
    dashboard_dist: str = ""

    # --- http -----------------------------------------------------------
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    allowed_hosts: str = "*"
    docs_enabled: bool = True
    rate_limit_enabled: bool = True
    login_rate_limit_per_minute: int = 10
    scan_rate_limit_per_minute: int = 3
    trust_proxy_headers: bool = False

    # --- auth policy ----------------------------------------------------
    login_max_attempts: int = 5
    login_lockout_minutes: int = 15
    password_min_length: int = 12

    # --- agents / devices ----------------------------------------------
    agent_rpc_timeout_seconds: float = 5.0
    scan_rpc_timeout_seconds: float = 45.0
    agent_terminal_timeout_seconds: float = 20.0
    ws_heartbeat_seconds: int = 20
    ws_max_message_bytes: int = 8 * 1024 * 1024  # screen frames are base64
    offline_after_seconds: int = 60

    # --- lab safety -----------------------------------------------------
    # Only these networks may be scanned. Loopback + the VirtualBox host-only
    # network are safe defaults for the demonstration lab.
    lab_allowlist: str = "127.0.0.1/32,::1/128,192.168.56.0/24"
    scan_max_targets: int = 16
    scan_max_hosts: int = 256
    scan_max_ports: int = 1024
    scan_max_probes: int = 2048
    scan_min_interval_seconds: int = 15

    # --- retention ------------------------------------------------------
    telemetry_retention_days: int = 7
    event_retention_days: int = 90
    retention_interval_seconds: int = 3600
    retention_enabled: bool = True

    # --- bootstrap / demo ----------------------------------------------
    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str = ""
    bootstrap_admin_email: str = "admin@sentinel.local"
    demo_mode: bool = False

    # --- tls ------------------------------------------------------------
    tls_certfile: str | None = None
    tls_keyfile: str | None = None

    @model_validator(mode="after")
    def _finalise(self) -> Settings:
        if not self.secret_key:
            if self.environment == "production":
                raise ValueError(
                    "SENTINEL_SECRET_KEY must be set in production "
                    "(generate one with: python -c \"import secrets;print(secrets.token_urlsafe(48))\")"
                )
            # Ephemeral key keeps dev friction low but invalidates tokens on restart.
            self.secret_key = secrets.token_urlsafe(48)
            logger.warning("SENTINEL_SECRET_KEY unset - generated an ephemeral development key")
        if self.bootstrap_admin_password and len(self.bootstrap_admin_password) < 10:
            raise ValueError("SENTINEL_BOOTSTRAP_ADMIN_PASSWORD must be at least 10 characters")
        return self

    # --- derived helpers -------------------------------------------------
    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def allowed_host_list(self) -> list[str]:
        return [h.strip() for h in self.allowed_hosts.split(",") if h.strip()]

    @property
    def lab_allowlist_entries(self) -> list[str]:
        return [n.strip() for n in self.lab_allowlist.split(",") if n.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def is_test(self) -> bool:
        return self.environment == "test"

    def data_path(self) -> Path:
        path = Path(self.data_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    return Settings()
