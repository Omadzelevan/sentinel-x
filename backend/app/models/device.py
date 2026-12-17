from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UTCDateTime, enum_column
from app.models.enums import DeviceKind, DeviceStatus


def _uuid() -> str:
    return str(uuid.uuid4())


class Device(TimestampMixin, Base):
    """A paired endpoint (ESP32 handheld, Windows agent host or virtual lab node)."""

    __tablename__ = "devices"
    __table_args__ = (Index("ix_devices_kind_status", "kind", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), unique=True, index=True, default=_uuid, nullable=False)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[DeviceKind] = mapped_column(enum_column(DeviceKind, 16), nullable=False)
    status: Mapped[DeviceStatus] = mapped_column(
        enum_column(DeviceStatus, 16), default=DeviceStatus.OFFLINE, nullable=False
    )

    # API key: only prefix (lookup handle) and argon2 hash are stored.
    api_key_prefix: Mapped[str] = mapped_column(String(24), unique=True, index=True, nullable=False)
    api_key_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    owner_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    firmware_version: Mapped[str | None] = mapped_column(String(48), nullable=True)
    platform: Mapped[str | None] = mapped_column(String(80), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    agent: Mapped[Agent | None] = relationship(
        back_populates="device", uselist=False, cascade="all, delete-orphan", passive_deletes=True
    )


class Agent(TimestampMixin, Base):
    """Runtime identity and latest known state of a Windows agent."""

    __tablename__ = "agents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(36), unique=True, index=True, default=_uuid, nullable=False)
    device_pk: Mapped[int] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    hostname: Mapped[str | None] = mapped_column(String(128), nullable=True)
    os_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    architecture: Mapped[str | None] = mapped_column(String(32), nullable=True)
    agent_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[DeviceStatus] = mapped_column(
        enum_column(DeviceStatus, 16), default=DeviceStatus.OFFLINE, nullable=False
    )
    capabilities: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    consent_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_telemetry: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    device: Mapped[Device] = relationship(back_populates="agent")
