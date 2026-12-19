from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import joinedload

from app.core.errors import AppError, forbidden, not_found, unauthorized
from app.core.security import KEY_PREFIX_LEN, burn_password_check, verify_api_key
from app.models import Agent, Device, DeviceStatus
from app.models.base import utcnow

logger = logging.getLogger("sentinel.devices")


def key_fingerprint(key: str) -> str:
    return key[:KEY_PREFIX_LEN]


def authenticate_device_key(db, key: str | None) -> tuple[Device, Agent | None]:
    """Resolve a paired device from its API key.

    Uses the stored prefix as a lookup handle and argon2 to verify the secret,
    so a database leak does not yield usable device credentials.
    """
    if not key or not key.startswith("sxk_") or len(key) < KEY_PREFIX_LEN + 8:
        burn_password_check(key or "missing")
        raise unauthorized("Invalid device credentials")

    device = db.scalar(
        select(Device).options(joinedload(Device.agent)).where(Device.api_key_prefix == key_fingerprint(key))
    )
    if device is None:
        burn_password_check(key)
        raise unauthorized("Invalid device credentials")
    if not verify_api_key(key, device.api_key_hash):
        raise unauthorized("Invalid device credentials")
    if device.status == DeviceStatus.DISABLED:
        raise forbidden("This device has been disabled by an administrator")
    return device, device.agent


def resolve_agent(db, agent_id: str | None, *, require_online: bool = False) -> Agent:
    stmt = select(Agent).options(joinedload(Agent.device))
    if agent_id:
        agent = db.scalar(stmt.where(Agent.agent_id == agent_id))
        if agent is None:
            raise not_found("Agent")
    else:
        candidates = db.scalars(stmt.join(Device).where(Device.status == DeviceStatus.ONLINE)).all()
        if len(candidates) == 1:
            agent = candidates[0]
        elif not candidates:
            raise AppError(503, "agent_offline", "No agent is connected")
        else:
            raise AppError(
                400,
                "agent_id_required",
                "Multiple agents are connected; pass ?agent_id= to choose one",
                details={"agents": [a.agent_id for a in candidates]},
            )
    if require_online and agent.device.status != DeviceStatus.ONLINE:
        raise AppError(503, "agent_offline", f"Agent {agent.agent_id} is offline")
    return agent


async def mark_presence(
    db,
    hub,
    device: Device,
    agent: Agent | None,
    *,
    online: bool,
    ip_address: str | None = None,
    commit: bool = True,
) -> dict[str, Any]:
    # An administrator-disabled device must stay disabled even when its socket
    # closes after revocation or a late disconnect cleanup runs.
    if device.status == DeviceStatus.DISABLED:
        status = DeviceStatus.DISABLED
    else:
        status = DeviceStatus.ONLINE if online else DeviceStatus.OFFLINE
    now = utcnow()
    device.status = status
    device.last_seen_at = now
    if ip_address:
        device.ip_address = ip_address
    if agent is not None:
        agent.status = status
        agent.last_seen_at = now
    if commit:
        db.commit()

    payload = {
        "device_id": device.device_id,
        "agent_id": agent.agent_id if agent else None,
        "kind": device.kind.value,
        "name": device.name,
        "status": status.value,
        "at": now.replace(tzinfo=UTC).isoformat(),
    }
    await hub.broadcast_presence(payload)
    return payload


def utc_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()
