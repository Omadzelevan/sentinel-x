from __future__ import annotations

from app.core.config import Settings
from app.models import Agent, TelemetrySample
from app.models.base import utcnow
from app.schemas.monitoring import NetworkInfo, ProcessList, SystemStats
from app.websocket.hub import ConnectionManager


async def fetch_system(hub: ConnectionManager, agent: Agent, settings: Settings) -> SystemStats:
    raw = await hub.rpc(
        agent.device.device_id, "system.stats", timeout=settings.agent_rpc_timeout_seconds
    )
    return SystemStats.model_validate(raw)


async def fetch_network(hub: ConnectionManager, agent: Agent, settings: Settings) -> NetworkInfo:
    raw = await hub.rpc(
        agent.device.device_id, "network.info", timeout=settings.agent_rpc_timeout_seconds
    )
    return NetworkInfo.model_validate(raw)


async def fetch_processes(hub: ConnectionManager, agent: Agent, settings: Settings) -> ProcessList:
    raw = await hub.rpc(
        agent.device.device_id, "process.list", timeout=settings.agent_rpc_timeout_seconds
    )
    return ProcessList.model_validate(raw)


async def fetch_files(
    hub: ConnectionManager, agent: Agent, settings: Settings, path: str
) -> dict:
    return await hub.rpc(
        agent.device.device_id, "file.list", {"path": path}, timeout=settings.agent_rpc_timeout_seconds
    )


def persist_sample(db, agent: Agent, stats: SystemStats) -> TelemetrySample:
    primary_disk = max((d.percent for d in stats.disks), default=None)
    sample = TelemetrySample(
        agent_pk=agent.id,
        captured_at=stats.captured_at or utcnow(),
        cpu_percent=stats.cpu_percent,
        memory_percent=stats.memory.percent,
        disk_percent=primary_disk,
        net_sent_bps=stats.network.sent_bps,
        net_recv_bps=stats.network.recv_bps,
        process_count=stats.process_count,
    )
    db.add(sample)
    agent.last_telemetry = stats.model_dump(mode="json")
    agent.last_seen_at = utcnow()
    db.commit()
    return sample
