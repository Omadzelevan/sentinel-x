from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.api.deps import AnyAuth, AuthContext, OperatorAuth, client_meta, get_db
from app.core.errors import AppError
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
from app.services import audit
from app.services.devices import resolve_agent
from app.services.service import (
    get_status_sync,
    restart_service_sync,
    start_service_sync,
    stop_service_sync,
)
from app.websocket.hub import envelope

logger = logging.getLogger("sentinel.system")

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
    handhelds = db.scalars(select(Device).where(Device.kind == DeviceKind.ESP32)).all()
    wifi_networks_detected = sum(
        int((d.attributes or {}).get("wifi_count") or 0) for d in handhelds
    )
    ble_devices_detected = sum(
        int((d.attributes or {}).get("ble_count") or 0) for d in handhelds
    )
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
        wifi_networks_detected=wifi_networks_detected,
        ble_devices_detected=ble_devices_detected,
        dashboards_connected=hub.dashboard_count,
        recent_events=[SecurityEventOut.model_validate(e) for e in recent],
        latest_scan=ScanJobOut.model_validate(last_scan) if last_scan else None,
        server_time=utcnow().replace(tzinfo=UTC),
        lab_allowlist=settings.lab_allowlist_entries,
        demo_mode=settings.demo_mode,
    )


@router.post("/service/start", response_model=dict)
async def service_start(request: Request, ctx: AuthContext = OperatorAuth, db: Session = Depends(get_db)) -> dict:
    """Start the agent service on the backend host (legacy; use /agents/{id}/service/start)."""
    result = start_service_sync()
    if result.get("ok"):
        return {"ok": True, "message": result.get("message", "Service start requested")}
    raise AppError(400, "service_error", result.get("error") or result.get("message") or "unknown error")


@router.post("/service/stop", response_model=dict)
async def service_stop(request: Request, ctx: AuthContext = OperatorAuth, db: Session = Depends(get_db)) -> dict:
    """Stop the agent service on the backend host (legacy; use /agents/{id}/service/stop)."""
    result = stop_service_sync()
    if result.get("ok"):
        return {"ok": True, "message": result.get("message", "Service stop requested")}
    raise AppError(400, "service_error", result.get("error") or result.get("message") or "unknown error")


@router.post("/service/restart", response_model=dict)
async def service_restart(request: Request, ctx: AuthContext = OperatorAuth, db: Session = Depends(get_db)) -> dict:
    """Restart the agent service on the backend host (legacy; use /agents/{id}/service/restart)."""
    result = restart_service_sync()
    if result.get("ok"):
        return {"ok": True, "message": result.get("message", "Service restart requested")}
    raise AppError(400, "service_error", result.get("error") or result.get("message") or "unknown error")


@router.post("/service/status", response_model=dict)
async def service_status(request: Request, ctx: AuthContext = AnyAuth, db: Session = Depends(get_db)) -> dict:
    """Get the agent service status on the backend host (legacy)."""
    result = get_status_sync()
    if result.get("ok"):
        return {"ok": True, "status": result.get("status")}
    raise AppError(400, "service_error", result.get("error") or result.get("message") or "unknown error")


@router.post("/agents/{agent_id}/service/{action}", response_model=dict)
async def agent_service_control(
    agent_id: str,
    action: str,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Start, stop, restart, enable, disable, install or inspect the Sentinel-X Agent
    Windows Service through the connected agent's authenticated RPC channel."""
    allowed = {"install", "uninstall", "start", "stop", "restart", "status", "disable", "enable"}
    if action not in allowed:
        raise AppError(
            400,
            "invalid_service_action",
            f"Unsupported service action '{action}'",
            details={"allowed": sorted(allowed)},
        )
    if action == "status":
        # Read-only inspection is allowed here as well.
        pass
    agent = resolve_agent(db, agent_id, require_online=True)
    hub = request.app.state.hub
    settings = request.app.state.settings
    result = await hub.rpc(
        agent.device.device_id,
        f"service.{action}",
        {},
        timeout=settings.agent_rpc_timeout_seconds,
    )
    if action != "status":
        ip, user_agent = client_meta(request)
        audit.record(
            db,
            action=f"agent.service.{action}",
            actor=ctx.user,
            resource_type="agent",
            resource_id=agent.agent_id,
            ip_address=ip,
            user_agent=user_agent,
            details={"device_id": agent.device.device_id},
        )
        db.commit()
        await hub.broadcast(
            "agent.service",
            {"agent_id": agent.agent_id, "device_id": agent.device.device_id, "action": action},
        )
    return {"ok": True, "agent_id": agent.agent_id, "action": action, "result": result}


@router.post("/device/{device_id}/config", response_model=dict)
async def device_config_update(
    device_id: str,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Send a remote configuration update to a connected agent or ESP32 device."""
    hub = request.app.state.hub
    device = db.scalar(select(Device).where(Device.device_id == device_id))
    if device is None:
        raise AppError(404, "device_not_found", f"Device {device_id} not found")

    try:
        body = await request.json()
    except Exception:
        raise AppError(400, "invalid_json", "Request body must be valid JSON") from None
    if not isinstance(body, dict) or not isinstance(body.get("config"), dict) or not body["config"]:
        raise AppError(400, "invalid_config", "Body must contain a non-empty 'config' object")
    config = body["config"]
    force = body.get("force", False)
    if not isinstance(force, bool):
        raise AppError(400, "invalid_config", "'force' must be a boolean")

    if not hub.is_online(device.device_id):
        raise AppError(503, "device_offline", "Device is not connected")
    success = await hub.send_config_update(device.device_id, config, force=force)
    if not success:
        raise AppError(503, "device_offline", "Device connection dropped while sending configuration")

    ip, user_agent = client_meta(request)
    audit.record(
        db,
        action="device.config_update",
        actor=ctx.user,
        resource_type="device",
        resource_id=device.device_id,
        ip_address=ip,
        user_agent=user_agent,
        details={"keys": sorted(str(k) for k in config), "force": force},
    )
    db.commit()
    return {"ok": True, "message": "Configuration update sent to device", "device_id": device_id}


@router.post("/device/{device_id}/ota", response_model=dict)
async def device_ota_update(
    device_id: str,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Queue a signed firmware update for a connected ESP32-S3 sensor device.

    The backend only relays the manifest. The firmware verifies the HTTPS
    transport, the SHA-256 digest and the digital signature with its embedded
    public key before switching the boot partition.
    """
    device = db.scalar(select(Device).where(Device.device_id == device_id))
    if device is None:
        raise AppError(404, "device_not_found", f"Device {device_id} not found")
    if device.kind != DeviceKind.ESP32:
        raise AppError(400, "ota_unsupported", "OTA is only supported for ESP32 sensor devices")
    try:
        body = await request.json()
    except Exception:
        raise AppError(400, "invalid_json", "Request body must be valid JSON") from None
    if not isinstance(body, dict):
        raise AppError(400, "invalid_ota", "Request body must be a JSON object")
    url = body.get("url")
    sha256 = body.get("sha256")
    signature = body.get("signature")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise AppError(400, "invalid_ota", "'url' must be an https:// URL")
    if not isinstance(sha256, str) or len(sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in sha256):
        raise AppError(400, "invalid_ota", "'sha256' must be 64 hexadecimal characters")
    if (
        not isinstance(signature, str)
        or len(signature) < 64
        or any(c not in "0123456789abcdefABCDEF" for c in signature)
    ):
        raise AppError(400, "invalid_ota", "'signature' must be a hexadecimal signature string")

    hub = request.app.state.hub
    if not hub.is_online(device.device_id):
        raise AppError(503, "device_offline", "Device is not connected")
    sent = await hub.send_peer(
        device.device_id,
        envelope("ota.update", {"url": url, "sha256": sha256.lower(), "signature": signature.lower()}),
    )
    if not sent:
        raise AppError(503, "device_offline", "Device connection dropped while sending the update")

    ip, user_agent = client_meta(request)
    audit.record(
        db,
        action="device.ota_update",
        actor=ctx.user,
        resource_type="device",
        resource_id=device.device_id,
        ip_address=ip,
        user_agent=user_agent,
        details={"url": url[:200], "sha256": sha256.lower()},
    )
    db.commit()
    return {"ok": True, "device_id": device_id, "message": "Signed OTA manifest sent to device"}
