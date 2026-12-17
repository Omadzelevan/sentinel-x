"""Agent-specific errors carrying a stable RPC error code."""

from __future__ import annotations


class AgentError(Exception):
    """An operation was refused or failed; ``code`` is sent to the backend."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ConfigError(Exception):
    """Invalid or unsafe agent configuration (fail closed at startup)."""
