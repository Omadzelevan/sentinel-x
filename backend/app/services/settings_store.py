"""Global runtime settings: defaults, validation and typed accessors.

Editable settings live in the ``settings`` table (scope ``global``) and are
validated on write. Values read back from the database are re-validated so a
hand-edited or legacy row can never inject an out-of-range or wrongly typed
value into a running subsystem; invalid rows fall back to the default.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.models import Setting

logger = logging.getLogger("sentinel.settings")

DEFAULT_SETTINGS: dict[str, Any] = {
    "dashboard.refresh_ms": 5000,
    "dashboard.default_agent": None,
    "security.scan_default_ports": [22, 80, 443, 445, 3389, 5900, 8080],
    "telemetry.retention_days": 7,
    "events.retention_days": 90,
    "agent.screen_fps": 2,
    "agent.screen_quality": 55,
}

# Values that are fixed by server policy. They are surfaced read-only and any
# database row for them is ignored.
READONLY_SETTINGS: dict[str, Any] = {
    "security.require_consent": True,
}

# Keys an operator may see in the settings response but never edit.
READONLY_KEYS = {"security.lab_allowlist", *READONLY_SETTINGS}


def _int_rule(low: int, high: int):
    def validate(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"must be an integer between {low} and {high}")
        if not low <= value <= high:
            raise ValueError(f"must be between {low} and {high}")
        return value

    return validate


def _validate_default_agent(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("must be an agent_id string or null")
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > 64:
        raise ValueError("must be at most 64 characters")
    return cleaned


def _validate_ports(max_ports: int):
    def validate(value: Any) -> list[int]:
        if not isinstance(value, list):
            raise ValueError("must be a list of TCP port numbers")
        if not value:
            raise ValueError("must contain at least one port")
        cleaned: list[int] = []
        for item in value:
            if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
                raise ValueError("ports must be integers between 1 and 65535")
            if item not in cleaned:
                cleaned.append(item)
        if len(cleaned) > max_ports:
            raise ValueError(f"must contain at most {max_ports} ports")
        return sorted(cleaned)

    return validate


_INT_RULES = {
    "dashboard.refresh_ms": _int_rule(1000, 60000),
    "telemetry.retention_days": _int_rule(1, 365),
    "events.retention_days": _int_rule(1, 3650),
    "agent.screen_fps": _int_rule(1, 15),
    "agent.screen_quality": _int_rule(20, 90),
}


def validate_setting_value(key: str, value: Any, *, max_ports: int = 1024) -> Any:
    """Validate and normalise ``value`` for ``key``. Raises AppError(400)."""
    if key not in DEFAULT_SETTINGS:
        raise AppError(400, "unknown_setting", f"Unknown setting '{key}'")
    try:
        if key in _INT_RULES:
            return _INT_RULES[key](value)
        if key == "dashboard.default_agent":
            return _validate_default_agent(value)
        if key == "security.scan_default_ports":
            return _validate_ports(min(max_ports, 1024))(value)
    except ValueError as exc:
        raise AppError(
            400,
            "invalid_setting_value",
            f"Invalid value for '{key}': {exc}",
            details={"key": key},
        ) from exc
    raise AppError(400, "unknown_setting", f"Unknown setting '{key}'")


_INVALID = object()


def _stored_or_default(key: str, value: Any, *, max_ports: int) -> Any:
    try:
        return validate_setting_value(key, value, max_ports=max_ports)
    except AppError:
        logger.warning("Ignoring invalid stored value for setting '%s'; using default", key)
        return _INVALID


def merge_settings(db: Session, *, max_ports: int = 1024) -> dict[str, Any]:
    """Effective settings: defaults overlaid with validated database rows."""
    merged: dict[str, Any] = {
        key: (list(value) if isinstance(value, list) else value)
        for key, value in DEFAULT_SETTINGS.items()
    }
    rows = db.scalars(select(Setting).where(Setting.scope == "global")).all()
    for row in rows:
        if row.key in READONLY_KEYS or row.key not in DEFAULT_SETTINGS:
            continue
        checked = _stored_or_default(row.key, row.value, max_ports=max_ports)
        if checked is not _INVALID:
            merged[row.key] = checked
    return merged


def effective_setting(db: Session, key: str, *, max_ports: int = 1024) -> Any:
    return merge_settings(db, max_ports=max_ports)[key]


def scan_default_ports(db: Session, max_ports: int) -> list[int]:
    return list(effective_setting(db, "security.scan_default_ports", max_ports=max_ports))


def screen_defaults(db: Session) -> dict[str, int]:
    values = merge_settings(db)
    return {"fps": int(values["agent.screen_fps"]), "quality": int(values["agent.screen_quality"])}


def retention_days(db: Session, settings: Any) -> tuple[int, int]:
    """Effective retention windows, preferring validated DB settings."""
    values = merge_settings(db)
    telemetry_days = values["telemetry.retention_days"]
    events_days = values["events.retention_days"]
    # Fall back to the environment-configured values if a DB read failed.
    if not isinstance(telemetry_days, int) or isinstance(telemetry_days, bool):
        telemetry_days = settings.telemetry_retention_days
    if not isinstance(events_days, int) or isinstance(events_days, bool):
        events_days = settings.event_retention_days
    return telemetry_days, events_days
