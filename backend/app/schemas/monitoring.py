from __future__ import annotations

from typing import Any

from pydantic import ConfigDict, Field

from app.schemas.common import APIModel, UTCDateTime


class _Flexible(APIModel):
    # Agent telemetry may carry extra OS-specific fields; keep them.
    model_config = ConfigDict(extra="allow")


class MemoryStats(_Flexible):
    total: int = 0
    available: int = 0
    used: int = 0
    percent: float = 0.0


class DiskStats(_Flexible):
    device: str
    mountpoint: str
    fstype: str = ""
    total: int = 0
    used: int = 0
    percent: float = 0.0


class NetworkCounters(_Flexible):
    bytes_sent: int = 0
    bytes_recv: int = 0
    packets_sent: int = 0
    packets_recv: int = 0
    connections: int = 0
    sent_bps: float | None = None
    recv_bps: float | None = None


class OsInfo(_Flexible):
    system: str = ""
    release: str = ""
    version: str = ""
    machine: str = ""
    hostname: str = ""
    boot_time: float | None = None
    uptime_seconds: float = 0.0


class SystemStats(APIModel):
    cpu_percent: float = 0.0
    cpu_per_core: list[float] = Field(default_factory=list)
    cpu_freq_mhz: float | None = None
    load_avg: list[float] | None = None
    memory: MemoryStats = Field(default_factory=MemoryStats)
    swap: MemoryStats | None = None
    disks: list[DiskStats] = Field(default_factory=list)
    network: NetworkCounters = Field(default_factory=NetworkCounters)
    os: OsInfo = Field(default_factory=OsInfo)
    process_count: int = 0
    battery: dict[str, Any] | None = None
    captured_at: UTCDateTime | None = None


class ProcessInfo(APIModel):
    pid: int = Field(ge=1)
    name: str
    username: str | None = None
    status: str | None = None
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    memory_rss: int = 0
    exe: str | None = None
    create_time: float | None = None
    critical: bool = False


class ProcessList(APIModel):
    items: list[ProcessInfo] = Field(default_factory=list)
    total: int = 0
    captured_at: UTCDateTime | None = None


class InterfaceInfo(APIModel):
    name: str
    ipv4: list[str] = Field(default_factory=list)
    ipv6: list[str] = Field(default_factory=list)
    mac: str | None = None
    is_up: bool = False
    is_loopback: bool = False
    speed_mbps: int | None = None


class ConnectionInfo(APIModel):
    laddr: str
    raddr: str | None = None
    status: str
    pid: int | None = None
    process: str | None = None
    family: str = "ipv4"


class ArpEntry(APIModel):
    ip: str
    mac: str
    interface: str | None = None
    vendor: str | None = None
    state: str | None = None


class NetworkInfo(APIModel):
    hostname: str | None = None
    interfaces: list[InterfaceInfo] = Field(default_factory=list)
    connections: list[ConnectionInfo] = Field(default_factory=list)
    arp: list[ArpEntry] = Field(default_factory=list)
    captured_at: UTCDateTime | None = None


class ProcessTerminateRequest(APIModel):
    agent_id: str | None = None
    confirm: bool = Field(default=False, description="Must be true; the UI asks the operator explicitly")
    force: bool = False


class TelemetryPoint(APIModel):
    captured_at: UTCDateTime
    cpu_percent: float | None = None
    memory_percent: float | None = None
    disk_percent: float | None = None
    net_sent_bps: float | None = None
    net_recv_bps: float | None = None
    process_count: int | None = None
