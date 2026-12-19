from __future__ import annotations

from typing import Any

from pydantic import Field, field_validator, model_validator

from app.models.enums import RemoteKind, RemoteState, ScanKind, ScanStatus, Severity
from app.schemas.common import APIModel, ORMModel, UTCDateTime


class ScanRequest(APIModel):
    kind: ScanKind = ScanKind.PORT
    targets: list[str] = Field(min_length=1, max_length=16, description="IP addresses / CIDRs inside the lab allowlist")
    ports: list[int] | None = Field(default=None, max_length=1024)
    port_range: str | None = Field(default=None, max_length=64, description="e.g. '1-1024' or '22,80,443,8000-8100'")
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("targets")
    @classmethod
    def _clean_targets(cls, values: list[str]) -> list[str]:
        cleaned = []
        for raw in values:
            value = raw.strip()
            if value and value not in cleaned:
                cleaned.append(value)
        if not cleaned:
            raise ValueError("at least one target is required")
        return cleaned

    @field_validator("ports")
    @classmethod
    def _check_ports(cls, values: list[int] | None) -> list[int] | None:
        if values is None:
            return None
        unique = sorted(set(values))
        for port in unique:
            if not 1 <= port <= 65535:
                raise ValueError("ports must be between 1 and 65535")
        return unique

    @model_validator(mode="after")
    def _ports_or_range(self) -> ScanRequest:
        if self.ports and self.port_range:
            raise ValueError("provide either 'ports' or 'port_range', not both")
        return self


class ScanJobOut(ORMModel):
    scan_id: str
    kind: ScanKind
    status: ScanStatus
    targets: list[str]
    ports: list[int]
    options: dict[str, Any] = {}
    summary: dict[str, Any] = {}
    requested_by: int | None = None
    started_at: UTCDateTime | None = None
    finished_at: UTCDateTime | None = None
    error: str | None = None
    created_at: UTCDateTime


class ScanResultOut(ORMModel):
    id: int
    target: str
    port: int | None = None
    protocol: str = "tcp"
    state: str = "open"
    service: str | None = None
    version: str | None = None
    risk: str | None = None
    detail: str | None = None
    recommendation: str | None = None


class ScanDetail(APIModel):
    job: ScanJobOut
    results: list[ScanResultOut] = []


class SecurityEventOut(ORMModel):
    event_id: str
    event_type: str
    severity: Severity
    source: str
    title: str
    description: str
    device_id: str | None = None
    agent_id: str | None = None
    data: dict[str, Any] = {}
    created_at: UTCDateTime
    acknowledged_at: UTCDateTime | None = None
    acknowledged_by: int | None = None


class SecurityEventPage(APIModel):
    items: list[SecurityEventOut]
    total: int
    limit: int
    offset: int
    unacknowledged: int


class NetworkDeviceOut(ORMModel):
    id: int
    ip_address: str
    mac_address: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    device_type: str = "unknown"
    subnet: str | None = None
    is_authorized: bool = False
    first_seen_at: UTCDateTime
    last_seen_at: UTCDateTime


class RemoteSessionCreate(APIModel):
    agent_id: str = Field(min_length=8, max_length=36)
    kind: RemoteKind
    options: dict[str, Any] = Field(default_factory=dict)


class TerminalCommandRequest(APIModel):
    command: str = Field(min_length=1, max_length=512)


class FileReadRequest(APIModel):
    path: str = Field(min_length=1, max_length=1024)
    max_bytes: int | None = Field(default=None, ge=1024, le=16 * 1024 * 1024)


class FileWriteRequest(APIModel):
    path: str = Field(min_length=1, max_length=1024)
    content_b64: str = Field(min_length=1, max_length=24_000_000)


class RemoteSessionOut(ORMModel):
    session_id: str
    agent_id: str | None = None
    kind: RemoteKind
    state: RemoteState
    options: dict[str, Any] = {}
    started_at: UTCDateTime | None = None
    consented_at: UTCDateTime | None = None
    ended_at: UTCDateTime | None = None
    ended_reason: str | None = None
    created_at: UTCDateTime


class SecuritySummary(APIModel):
    unacknowledged: int
    total_events: int
    last_24h: int
    by_severity: dict[str, int] = {}
    scans_total: int
    scans_running: int
    network_devices: int
    last_event_at: UTCDateTime | None = None


class OverviewOut(APIModel):
    devices_total: int
    devices_online: int
    devices_offline: int
    esp32_online: int
    agents_online: int
    active_remote_sessions: int
    unacknowledged_events: int
    events_last_24h: int
    network_devices: int
    wifi_networks_detected: int = 0
    ble_devices_detected: int = 0
    dashboards_connected: int
    recent_events: list[SecurityEventOut] = []
    latest_scan: ScanJobOut | None = None
    server_time: UTCDateTime
    lab_allowlist: list[str] = []
    demo_mode: bool = False


class AuditLogOut(ORMModel):
    id: int
    actor_id: int | None = None
    actor_label: str | None = None
    action: str
    resource_type: str | None = None
    resource_id: str | None = None
    outcome: str
    ip_address: str | None = None
    details: dict[str, Any] = {}
    created_at: UTCDateTime


class SettingOut(ORMModel):
    key: str
    scope: str
    scope_id: str
    value: Any = None
    updated_at: UTCDateTime


class SettingUpdate(APIModel):
    value: Any
