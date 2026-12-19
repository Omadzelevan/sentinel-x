from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import AdminAuth, AnyAuth, AuthContext, client_meta, get_db
from app.core.errors import not_found
from app.core.security import generate_api_key
from app.models import Agent, Device, DeviceKind, DeviceStatus
from app.schemas.device import (
    DeviceOut,
    DeviceRegisterRequest,
    DeviceRegistration,
    DeviceUpdateRequest,
    RotatedKey,
)
from app.services import audit
from app.services.remote import stop_all_for_agent

router = APIRouter(prefix="/devices", tags=["devices"])


def _get_device(db: Session, device_id: str) -> Device:
    device = db.scalar(
        select(Device).options(selectinload(Device.agent)).where(Device.device_id == device_id)
    )
    if device is None:
        raise not_found("Device")
    return device


def _ws_base(request: Request) -> str:
    base = str(request.base_url).rstrip("/")
    if base.startswith("https://"):
        return "wss://" + base[len("https://") :]
    if base.startswith("http://"):
        return "ws://" + base[len("http://") :]
    return base


@router.post("/register", response_model=DeviceRegistration, status_code=201)
async def register_device(
    payload: DeviceRegisterRequest,
    request: Request,
    ctx: AuthContext = AdminAuth,
    db: Session = Depends(get_db),
) -> DeviceRegistration:
    ip, user_agent = client_meta(request)
    generated = generate_api_key()

    device = Device(
        name=payload.name,
        kind=payload.kind,
        status=DeviceStatus.OFFLINE,
        api_key_prefix=generated.prefix,
        api_key_hash=generated.key_hash,
        owner_id=ctx.user.id,
        platform=payload.platform,
    )

    agent: Agent | None = None
    if payload.kind in (DeviceKind.AGENT, DeviceKind.VIRTUAL):
        agent = Agent(capabilities=[], status=DeviceStatus.OFFLINE)
        device.agent = agent

    db.add(device)
    audit.record(
        db,
        action="devices.register",
        actor=ctx.user,
        resource_type="device",
        resource_id=device.device_id,
        ip_address=ip,
        user_agent=user_agent,
        details={"name": device.name, "kind": payload.kind.value},
    )
    db.commit()
    db.refresh(device)

    ws_path = "/ws/agent" if payload.kind == DeviceKind.AGENT else "/ws/device"
    return DeviceRegistration(
        device=DeviceOut.model_validate(device),
        agent_id=device.agent.agent_id if device.agent else None,
        api_key=generated.key,
        ws_url=f"{_ws_base(request)}{ws_path}",
    )


@router.get("", response_model=list[DeviceOut])
async def list_devices(
    ctx: AuthContext = AnyAuth, db: Session = Depends(get_db)
) -> list[DeviceOut]:
    devices = db.scalars(
        select(Device).options(selectinload(Device.agent)).order_by(Device.created_at.desc())
    ).all()
    return [DeviceOut.model_validate(d) for d in devices]


@router.get("/{device_id}", response_model=DeviceOut)
async def get_device(
    device_id: str, ctx: AuthContext = AnyAuth, db: Session = Depends(get_db)
) -> DeviceOut:
    return DeviceOut.model_validate(_get_device(db, device_id))


@router.patch("/{device_id}", response_model=DeviceOut)
async def update_device(
    device_id: str,
    payload: DeviceUpdateRequest,
    request: Request,
    ctx: AuthContext = AdminAuth,
    db: Session = Depends(get_db),
) -> DeviceOut:
    device = _get_device(db, device_id)
    if payload.name:
        device.name = " ".join(payload.name.split())
    ip, user_agent = client_meta(request)
    audit.record(
        db,
        action="devices.update",
        actor=ctx.user,
        resource_type="device",
        resource_id=device.device_id,
        ip_address=ip,
        user_agent=user_agent,
        details={"name": device.name},
    )
    db.commit()
    db.refresh(device)
    return DeviceOut.model_validate(device)


@router.post("/{device_id}/rotate-key", response_model=RotatedKey)
async def rotate_key(
    device_id: str,
    request: Request,
    ctx: AuthContext = AdminAuth,
    db: Session = Depends(get_db),
) -> RotatedKey:
    device = _get_device(db, device_id)
    generated = generate_api_key()
    device.api_key_prefix = generated.prefix
    device.api_key_hash = generated.key_hash

    hub = request.app.state.hub
    # Force the endpoint to re-authenticate with the new key.
    if hub.is_online(device.device_id):
        await hub.close_peer(device.device_id, code=4003, reason="credentials rotated")

    ip, user_agent = client_meta(request)
    audit.record(
        db,
        action="devices.rotate_key",
        actor=ctx.user,
        resource_type="device",
        resource_id=device.device_id,
        ip_address=ip,
        user_agent=user_agent,
    )
    db.commit()
    return RotatedKey(device_id=device.device_id, api_key=generated.key)


@router.post("/{device_id}/revoke-sessions", response_model=dict)
async def revoke_device_sessions(
    device_id: str,
    request: Request,
    ctx: AuthContext = AdminAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Close any live WebSocket connection for this device and stop its remote sessions.

    The device may reconnect with its existing key unless it is disabled or its
    key is rotated; use ``/{device_id}/disable`` for a hard revocation.
    """
    device = _get_device(db, device_id)
    hub = request.app.state.hub
    was_online = hub.is_online(device.device_id)
    if was_online:
        await hub.close_peer(device.device_id, code=4004, reason="sessions revoked by administrator")
    if device.agent is not None:
        await stop_all_for_agent(db, hub, device.agent, "sessions revoked by administrator")
    ip, user_agent = client_meta(request)
    audit.record(
        db,
        action="devices.revoke_sessions",
        actor=ctx.user,
        resource_type="device",
        resource_id=device.device_id,
        ip_address=ip,
        user_agent=user_agent,
        details={"was_online": was_online},
    )
    db.commit()
    return {"ok": True, "device_id": device.device_id, "disconnected": was_online}


@router.post("/{device_id}/disable", response_model=DeviceOut)
async def disable_device(
    device_id: str,
    request: Request,
    ctx: AuthContext = AdminAuth,
    db: Session = Depends(get_db),
) -> DeviceOut:
    """Disable a device and revoke its access immediately (re-authentication fails)."""
    device = _get_device(db, device_id)
    device.status = DeviceStatus.DISABLED
    hub = request.app.state.hub
    if hub.is_online(device.device_id):
        await hub.close_peer(device.device_id, code=4003, reason="device disabled by administrator")
    if device.agent is not None:
        await stop_all_for_agent(db, hub, device.agent, "device disabled by administrator")
    ip, user_agent = client_meta(request)
    audit.record(
        db,
        action="devices.disable",
        actor=ctx.user,
        resource_type="device",
        resource_id=device.device_id,
        ip_address=ip,
        user_agent=user_agent,
    )
    db.commit()
    db.refresh(device)
    return DeviceOut.model_validate(device)


@router.post("/{device_id}/enable", response_model=DeviceOut)
async def enable_device(
    device_id: str,
    request: Request,
    ctx: AuthContext = AdminAuth,
    db: Session = Depends(get_db),
) -> DeviceOut:
    """Re-enable a previously disabled device."""
    device = _get_device(db, device_id)
    if device.status == DeviceStatus.DISABLED:
        device.status = DeviceStatus.OFFLINE
    ip, user_agent = client_meta(request)
    audit.record(
        db,
        action="devices.enable",
        actor=ctx.user,
        resource_type="device",
        resource_id=device.device_id,
        ip_address=ip,
        user_agent=user_agent,
    )
    db.commit()
    db.refresh(device)
    return DeviceOut.model_validate(device)


@router.delete("/{device_id}", status_code=204)
async def delete_device(
    device_id: str,
    request: Request,
    ctx: AuthContext = AdminAuth,
    db: Session = Depends(get_db),
) -> Response:
    device = _get_device(db, device_id)
    hub = request.app.state.hub

    if hub.is_online(device.device_id):
        await hub.close_peer(device.device_id, code=4002, reason="device deleted")
    if device.agent is not None:
        await stop_all_for_agent(db, hub, device.agent, "device deleted")

    ip, user_agent = client_meta(request)
    audit.record(
        db,
        action="devices.delete",
        actor=ctx.user,
        resource_type="device",
        resource_id=device.device_id,
        ip_address=ip,
        user_agent=user_agent,
        details={"name": device.name, "kind": device.kind.value},
    )
    db.delete(device)
    db.commit()
    return Response(status_code=204)
