from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AnyAuth, AuthContext, OperatorAuth, client_meta, get_db
from app.core.errors import AppError
from app.models import Severity, TelemetrySample
from app.schemas.monitoring import (
    NetworkInfo,
    ProcessList,
    ProcessTerminateRequest,
    SystemStats,
    TelemetryPoint,
)
from app.services import audit
from app.services.devices import resolve_agent
from app.services.events import emit_event
from app.services.monitor import fetch_network, fetch_processes, fetch_system, persist_sample

router = APIRouter(prefix="/monitor", tags=["monitoring"])


@router.get("/system", response_model=SystemStats)
async def system_stats(
    request: Request,
    agent_id: str | None = Query(default=None),
    persist: bool = Query(default=True),
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> SystemStats:
    settings = request.app.state.settings
    hub = request.app.state.hub
    agent = resolve_agent(db, agent_id, require_online=True)
    stats = await fetch_system(hub, agent, settings)
    if persist:
        persist_sample(db, agent, stats)
    return stats


@router.get("/network", response_model=NetworkInfo)
async def network_info(
    request: Request,
    agent_id: str | None = Query(default=None),
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> NetworkInfo:
    settings = request.app.state.settings
    hub = request.app.state.hub
    agent = resolve_agent(db, agent_id, require_online=True)
    return await fetch_network(hub, agent, settings)


@router.get("/processes", response_model=ProcessList)
async def process_list(
    request: Request,
    agent_id: str | None = Query(default=None),
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> ProcessList:
    settings = request.app.state.settings
    hub = request.app.state.hub
    agent = resolve_agent(db, agent_id, require_online=True)
    return await fetch_processes(hub, agent, settings)


@router.post("/processes/{pid}/terminate")
async def terminate_process(
    pid: int,
    payload: ProcessTerminateRequest,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Request termination of a process on the agent.

    Two independent guards: the backend refuses PID <= 4 (System/Idle and
    friends), and the agent enforces a critical-process denylist by name.
    """
    if not payload.confirm:
        raise AppError(
            400, "confirmation_required", "Process termination requires explicit confirmation"
        )
    if pid <= 4:
        raise AppError(400, "protected_process", "Critical Windows system processes cannot be terminated")

    settings = request.app.state.settings
    hub = request.app.state.hub
    ip, user_agent = client_meta(request)
    agent = resolve_agent(db, payload.agent_id, require_online=True)

    result = await hub.rpc(
        agent.device.device_id,
        "process.terminate",
        {"pid": pid, "force": payload.force},
        timeout=settings.agent_rpc_timeout_seconds,
    )

    audit.record(
        db,
        action="process.terminate",
        actor=ctx.user,
        resource_type="process",
        resource_id=str(pid),
        ip_address=ip,
        user_agent=user_agent,
        details={"agent_id": agent.agent_id, "force": payload.force},
    )
    await emit_event(
        db,
        hub,
        event_type="process.terminated",
        severity=Severity.MEDIUM,
        source="agent",
        title=f"Process {pid} terminated on {agent.device.name}",
        description=f"Requested by {ctx.user.username}",
        agent_id=agent.agent_id,
        device_id=agent.device.device_id,
        data={"pid": pid, "result": result},
        commit=True,
    )
    return {"ok": True, "pid": pid, "result": result}


@router.get("/history", response_model=list[TelemetryPoint])
async def telemetry_history(
    agent_id: str | None = Query(default=None),
    minutes: int = Query(default=60, ge=1, le=1440),
    limit: int = Query(default=300, ge=1, le=2000),
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> list[TelemetryPoint]:
    agent = resolve_agent(db, agent_id)
    since = datetime.now(UTC) - timedelta(minutes=minutes)
    rows = db.scalars(
        select(TelemetrySample)
        .where(TelemetrySample.agent_pk == agent.id, TelemetrySample.captured_at >= since)
        .order_by(TelemetrySample.captured_at.asc())
        .limit(limit)
    ).all()
    return [
        TelemetryPoint(
            captured_at=row.captured_at,
            cpu_percent=row.cpu_percent,
            memory_percent=row.memory_percent,
            disk_percent=row.disk_percent,
            net_sent_bps=row.net_sent_bps,
            net_recv_bps=row.net_recv_bps,
            process_count=row.process_count,
        )
        for row in rows
    ]
