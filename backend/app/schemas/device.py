from __future__ import annotations

from typing import Any

from pydantic import Field, field_validator

from app.models.enums import DeviceKind, DeviceStatus
from app.schemas.common import APIModel, ORMModel, UTCDateTime


class DeviceRegisterRequest(APIModel):
    name: str = Field(min_length=2, max_length=64)
    kind: DeviceKind
    platform: str | None = Field(default=None, max_length=80)

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("name must contain visible characters")
        return value


class DeviceUpdateRequest(APIModel):
    name: str | None = Field(default=None, min_length=2, max_length=64)


class AgentOut(ORMModel):
    agent_id: str
    hostname: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    architecture: str | None = None
    agent_version: str | None = None
    status: DeviceStatus
    capabilities: list[str] = []
    consent_required: bool = True
    last_seen_at: UTCDateTime | None = None
    last_telemetry: dict[str, Any] | None = None


class DeviceOut(ORMModel):
    device_id: str
    name: str
    kind: DeviceKind
    status: DeviceStatus
    api_key_prefix: str
    platform: str | None = None
    firmware_version: str | None = None
    ip_address: str | None = None
    last_seen_at: UTCDateTime | None = None
    created_at: UTCDateTime
    attributes: dict[str, Any] = {}
    agent: AgentOut | None = None


class DeviceRegistration(APIModel):
    device: DeviceOut
    agent_id: str | None = None
    api_key: str = Field(description="Shown only once. Store it securely on the device.")
    ws_url: str
    warning: str = "This key cannot be retrieved again. Store it now."


class RotatedKey(APIModel):
    device_id: str
    api_key: str
    warning: str = "This key cannot be retrieved again. Update the device configuration now."
