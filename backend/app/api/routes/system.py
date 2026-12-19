from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.api.deps import AnyAuth, AuthContext, OperatorAuth, get_db
from app.models import (
    Agent,
    Device,
    DeviceKind,
    DeviceStatus,
    NetworkDevice,
    RemoteSession,
    RemoteState,
    ScanJob,
    SecurityEvent,
)
from app.models.base import utcnow
from app.schemas.security import OverviewOut, ScanJobOut, SecurityEventOut
from app.services.service import (
    install_sync,
    uninstall_sync,
    start_service_sync,
    stop_service_sync,
    restart_service_sync,
    get_status_sync,
)

router = APIRouter(tags=["system"])


@router.get("/health")
async def health(request: Request, db: Session = Depends(get_db)) -> dict:
    settings = request.app.state.settings
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:  # pragma: no cover - only when the DB file is broken
        db_ok = False
    hub = request.app.state.hub
    return {
        "status": "ok" if db_ok else "degraded",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "database": "ok" if db_ok else "error",
        "connected_agents": len([k for k in hub.online_peers]),
        "dashboards": hub.dashboard_count,
        "time": utcnow().replace(tzinfo=UTC).isoformat(),
    }


@router.get("/overview", response_model=OverviewOut)
async def overview(
    request: Request, ctx: AuthContext = AnyAuth, db: Session = Depends(get_db)
) -> OverviewOut:
    settings = request.app.state.settings
    hub = request.app.state.hub
    now = datetime.now(UTC)
    since = now - timedelta(hours=24)

    devices_total = db.scalar(select(func.count()).select_from(Device)) or 0
    devices_online = (
        db.scalar(
            select(func.count()).select_from(Device).where(Device.status == DeviceStatus.ONLINE)
        )
        or 0
    )
    esp32_online = (
        db.scalar(
            select(func.count())
            .select_from(Device)
            .where(Device.status == DeviceStatus.ONLINE, Device.kind == DeviceKind.ESP32)
        )
        or 0
    )
    agents_online = (
        db.scalar(
            select(func.count()).select_from(Agent).where(Agent.status == DeviceStatus.ONLINE)
        )
        or 0
    )
    active_sessions = (
        db.scalar(
            select(func.count())
            .select_from(RemoteSession)
            .where(RemoteSession.state.in_([RemoteState.ACTIVE, RemoteState.PENDING_CONSENT]))
        )
        or 0
    )
    unack = (
        db.scalar(
            select(func.count())
            .select_from(SecurityEvent)
            .where(SecurityEvent.acknowledged_at.is_(None))
        )
        or 0
    )
    last_24h = (
        db.scalar(
            select(func.count()).select_from(SecurityEvent).where(SecurityEvent.created_at >= since)
        )
        or 0
    )
    network_devices = db.scalar(select(func.count()).select_from(NetworkDevice)) or 0
    recent = db.scalars(
        select(SecurityEvent).order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc()).limit(8)
    ).all()
    last_scan = db.scalar(select(ScanJob).order_by(ScanJob.created_at.desc()).limit(1))

    return OverviewOut(
        devices_total=devices_total,
        devices_online=devices_online,
        devices_offline=devices_total - devices_online,
        esp32_online=esp32_online,
        agents_online=agents_online,
        active_remote_sessions=active_sessions,
        unacknowledged_events=unack,
        events_last_24h=last_24h,
        network_devices=network_devices,
        dashboards_connected=hub.dashboard_count,
        recent_events=[SecurityEventOut.model_validate(e) for e in recent],
        latest_scan=ScanJobOut.model_validate(last_scan) if last_scan else None,
        server_time=utcnow().replace(tzinfo=UTC),
        lab_allowlist=settings.lab_allowlist_entries,
        demo_mode=settings.demo_mode,
    )


@router.post("/service/start", response_model=dict)
async def service_start(request: Request, ctx: AuthContext = OperatorAuth, db: Session = Depends(get_db)) -> dict:
    """Start the Sentinel-X Agent Windows Service."""
    result = install_sync()
    if result["ok"]:
        return {"ok": True, "message": result["message"]}
    raise AppError(400, "service_error", result.get("error", "unknown error"))


@router.post("/service/stop", response_model=dict)
async def service_stop(request: Request, ctx: AuthContext = OperatorAuth, db: Session = Depends(get_db)) -> dict:
    """Stop the Sentinel-X Agent Windows Service."""
    result = stop_service_sync()
    if result["ok"]:
        return {"ok": True, "message": result["message"]}
    raise AppError(400, "service_error", result.get("error", "unknown error"))


@router.post("/service/restart", response_model=dict)
async def service_restart(request: Request, ctx: AuthContext = OperatorAuth, db: Session = Depends(get_db)) -> dict:
    """Restart the Sentinel-X Agent Windows Service."""
    result = restart_service_sync()
    if result["ok"]:
        return {"ok": True, "message": result["message"]}
    raise AppError(400, "service_error", result.get("error", "unknown error"))


@router.post("/service/status", response_model=dict)
async def service_status(request: Request, ctx: AuthContext = AnyAuth, db: Session = Depends(get_db)) -> dict:
    """Get the Sentinel-X Agent Windows Service status."""
    result = get_status_sync()
    if result["ok"]:
        return {"ok": True, "status": result["status"]}
    raise AppError(400, "service_error", result.get("error", "unknown error"))


@router.post("/device/{device_id}/config", response_model=dict)
async def device_config_update(
    device_id: str,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Send a configuration update to a registered device.

    The request body contains the configuration key-value pairs to update.
    The backend forwards the update to the connected device via WebSocket.
    """
    from app.services.service import start_service_async, stop_service_async
    
    hub = request.app.state.hub
    
    # Resolve the device to get its key
    from app.models import Device
    device = db.scalar(select(Device).where(Device.device_id == device_id))
    if device is None:
        raise AppError(404, "device_not_found", f"Device {device_id} not found")
    
    # If the device has an associated agent, send through the agent
    if device.agent is not None and hub.is_online(device.agent.agent_id):
        # Get the config from the request
        body = await request.json()
        config = body.get("config", {})
        force = body.get("force", False)
        
        # Send the config update to the agent
        success = await hub.send_config_update(device.agent.agent_id, config, force=force)
        if success:
            return {"ok": True, "message": "Configuration update sent to device", "device_id": device_id}
        else:
            raise AppError(503, "agent_offline", "Device is not connected")
    
    # If no agent is connected, store the config for later delivery
    # (The device will receive it when it reconnects)
    # For now, return an error if no agent is available
    raise AppError(503, "agent_offline", "No connected agent available for device configuration")
