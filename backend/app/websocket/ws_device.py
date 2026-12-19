"""`/ws/device` - outbound connection from the ESP32-S3 handheld (or virtual device).

Auth: ``X-Device-Key`` header (preferred) or ``?key=`` query parameter.
The handheld pushes scan telemetry and security events; the backend pushes
commands/notifications (e.g. ``scan.request`` for a Wi-Fi sweep) and pings.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import suppress
from datetime import UTC, datetime

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.tasks import spawn
from app.models import AuditOutcome, Device, DeviceKind, Severity
from app.models.base import utcnow
from app.services import audit
from app.services.devices import authenticate_device_key, mark_presence
from app.services.events import emit_event
from app.websocket.hub import envelope

logger = logging.getLogger("sentinel.ws.device")
router = APIRouter()


def _parse_severity(value: object) -> Severity:
    try:
        return Severity(str(value))
    except ValueError:
        return Severity.INFO


@router.websocket("/ws/device")
async def device_socket(websocket: WebSocket, key: str | None = Query(default=None)) -> None:
    app = websocket.app
    settings = app.state.settings
    hub = app.state.hub
    db: Session = app.state.db.session()

    provided = websocket.headers.get("x-device-key") or key
    try:
        device, _ = authenticate_device_key(db, provided)
    except AppError as exc:
        await websocket.close(code=4401, reason=exc.message[:120])
        db.close()
        return

    if device.kind not in (DeviceKind.ESP32, DeviceKind.VIRTUAL):
        await websocket.close(code=4403, reason="this endpoint only accepts handheld devices")
        db.close()
        return

    await websocket.accept()
    client_host = websocket.client.host if websocket.client else None
    device_id = device.device_id
    device_name = device.name

    await hub.register_peer("device", device_id, websocket, {"device_id": device_id, "name": device_name})
    await mark_presence(db, hub, device, None, online=True, ip_address=client_host)
    audit.record(
        db,
        action="device.connected",
        actor_label=device_id,
        resource_type="device",
        resource_id=device_id,
        ip_address=client_host,
    )
    db.commit()
    await emit_event(
        db,
        hub,
        event_type="device.connected",
        severity=Severity.INFO,
        source="device",
        title=f"Device {device_name} connected",
        description=f"{device.kind.value} {device_id} authenticated from {client_host or 'unknown'}",
        device_id=device_id,
        data={"kind": device.kind.value},
        commit=True,
    )
    await hub.send_peer(
        device_id,
        envelope(
            "hello.ack",
            {
                "device_id": device_id,
                "name": device_name,
                "heartbeat_seconds": settings.ws_heartbeat_seconds,
                "server_time": datetime.now(UTC).isoformat(),
            },
        ),
    )

    last_rx = time.monotonic()
    disconnect_reason = "connection closed"
    try:
        while True:
            try:
                raw = await asyncio.wait_for(
                    websocket.receive_text(), timeout=settings.ws_heartbeat_seconds * 3
                )
            except TimeoutError:
                if time.monotonic() - last_rx > settings.ws_heartbeat_seconds * 3:
                    disconnect_reason = "heartbeat timeout"
                    break
                await hub.send_peer(device_id, envelope("ping", {}))
                continue
            last_rx = time.monotonic()

            if len(raw) > 2 * 1024 * 1024:  # scan results are compact; 2 MiB is plenty
                disconnect_reason = "message too large"
                await websocket.close(code=1009, reason="message too large")
                break
            try:
                message = json.loads(raw)
            except json.JSONDecodeError:
                await hub.send_peer(
                    device_id, envelope("error", {"code": "invalid_json", "message": "Frames must be JSON"})
                )
                continue
            if not isinstance(message, dict):
                continue

            msg_type = str(message.get("type", ""))
            data = message.get("data") if isinstance(message.get("data"), dict) else {}
            try:
                if msg_type == "ping":
                    await hub.send_peer(device_id, envelope("pong", {}))
                elif msg_type == "pong":
                    pass
                elif msg_type == "hello":
                    await _on_hello(app, device_id, data)
                elif msg_type == "telemetry":
                    await _on_telemetry(app, hub, device_id, device_name, data)
                elif msg_type == "event":
                    await _on_event(app, device_id, data)
                elif msg_type == "config.ack":
                    logger.info("device %s acknowledged config update: %s", device_id, data.get("applied"))
                    await hub.broadcast("device.config_ack", {"device_id": device_id, **data})
                elif msg_type == "rpc.response":
                    if isinstance(message.get("id"), str):
                        hub.resolve_rpc(
                            message["id"], bool(data.get("ok", True)), data.get("result"), data.get("error")
                        )
                else:
                    await hub.send_peer(
                        device_id,
                        envelope("error", {"code": "unknown_type", "message": f"Unsupported type '{msg_type}'"}),
                    )
            except AppError as exc:
                await hub.send_peer(device_id, envelope("error", {"code": exc.code, "message": exc.message}))
            except Exception:
                logger.exception("failed to process '%s' from device %s", msg_type, device_id)
                await hub.send_peer(
                    device_id, envelope("error", {"code": "internal_error", "message": "Could not process message"})
                )
    except WebSocketDisconnect as exc:
        disconnect_reason = "client disconnected" if exc.code in (1000, 1001, None) else f"code {exc.code}"
    except Exception:  # pragma: no cover - defensive
        logger.exception("device socket crashed for %s", device_id)
        disconnect_reason = "internal error"
    finally:
        # The socket task may be cancelled while closing; run cleanup supervised.
        spawn(
            _finalise_disconnect(app, websocket, device_id, disconnect_reason),
            name=f"device-disconnect-{device_id}",
        )
        with suppress(Exception):  # pragma: no cover
            db.close()


async def _finalise_disconnect(app, websocket, device_id: str, reason: str) -> None:
    hub = app.state.hub
    await hub.unregister_peer(device_id, websocket)
    if hub.is_online(device_id):
        return
    cleanup: Session = app.state.db.session()
    try:
        fresh = cleanup.scalar(select(Device).where(Device.device_id == device_id))
        if fresh is None:
            return
        await mark_presence(cleanup, hub, fresh, None, online=False)
        audit.record(
            cleanup,
            action="device.disconnected",
            actor_label=device_id,
            resource_type="device",
            resource_id=device_id,
            outcome=AuditOutcome.SUCCESS,
            details={"reason": reason},
        )
        await emit_event(
            cleanup,
            hub,
            event_type="device.disconnected",
            severity=Severity.INFO,
            source="device",
            title=f"Device {fresh.name} disconnected",
            description=reason,
            device_id=device_id,
            data={"reason": reason},
            commit=True,
        )
    except Exception:  # pragma: no cover
        cleanup.rollback()
        logger.exception("device disconnect cleanup failed for %s", device_id)
    finally:
        cleanup.close()


async def _on_hello(app, device_id: str, data: dict) -> None:
    hub = app.state.hub
    db: Session = app.state.db.session()
    try:
        device = db.scalar(select(Device).where(Device.device_id == device_id))
        if device is None:
            return
        if isinstance(data.get("firmware_version"), str):
            device.firmware_version = data["firmware_version"].strip()[:48]
        if isinstance(data.get("platform"), str):
            device.platform = data["platform"].strip()[:80]
        attrs = dict(device.attributes or {})
        if isinstance(data.get("board"), str):
            attrs["board"] = data["board"][:48]
        if isinstance(data.get("capabilities"), list):
            attrs["capabilities"] = sorted({str(c)[:32] for c in data["capabilities"] if isinstance(c, str)})[:32]
        device.attributes = attrs
        db.commit()
        await hub.broadcast(
            "device.updated",
            {
                "device_id": device_id,
                "firmware_version": device.firmware_version,
                "platform": device.platform,
                "attributes": attrs,
            },
        )
    finally:
        db.close()


async def _on_telemetry(app, hub, device_id: str, device_name: str, data: dict) -> None:
    """Handheld telemetry: wifi scan, ble scan, battery/status.

    Nothing is persisted except aggregated counts; raw observations are fanned
    out to dashboards so the Wi-Fi/Bluetooth pages can render them live.
    """
    payload: dict = {"device_id": device_id, "name": device_name}
    wifi = data.get("wifi")
    if isinstance(wifi, list):
        networks = []
        for ap in wifi[:128]:
            if not isinstance(ap, dict):
                continue
            networks.append(
                {
                    "ssid": str(ap.get("ssid", ""))[:64],
                    "bssid": str(ap.get("bssid", ""))[:32],
                    "rssi": ap.get("rssi") if isinstance(ap.get("rssi"), (int, float)) else None,
                    "channel": ap.get("channel") if isinstance(ap.get("channel"), int) else None,
                    "auth": str(ap.get("auth", "unknown"))[:24],
                    "hidden": bool(ap.get("hidden", False)),
                }
            )
        payload["wifi"] = networks
    ble = data.get("ble")
    if isinstance(ble, list):
        devices = []
        for item in ble[:128]:
            if not isinstance(item, dict):
                continue
            devices.append(
                {
                    "address": str(item.get("address", ""))[:32],
                    "name": (str(item["name"])[:64] if item.get("name") else None),
                    "rssi": item.get("rssi") if isinstance(item.get("rssi"), (int, float)) else None,
                    "address_type": str(item.get("address_type", "unknown"))[:16],
                    "vendor": (str(item["vendor"])[:64] if item.get("vendor") else None),
                    "type": str(item.get("type", "unknown"))[:24],
                }
            )
        payload["ble"] = devices
    status = data.get("status")
    if isinstance(status, dict):
        payload["status"] = {
            k: status[k]
            for k in (
                "battery_percent",
                "battery_mv",
                "charging",
                "rssi",
                "ip",
                "connected_ssid",
                "uptime_s",
                "free_heap",
            )
            if k in status
        }
    db: Session = app.state.db.session()
    try:
        fresh = db.scalar(select(Device).where(Device.device_id == device_id))
        if fresh is not None:
            fresh.last_seen_at = utcnow()
            attrs = dict(fresh.attributes or {})
            if "status" in payload:
                attrs["status"] = payload["status"]
            attrs["wifi_count"] = len(payload.get("wifi", []))
            attrs["ble_count"] = len(payload.get("ble", []))
            fresh.attributes = attrs
            db.commit()

        from app.services.wireless import get_wireless_analyzer

        alerts = get_wireless_analyzer().analyze(
            device_id, payload.get("wifi", []), payload.get("ble", [])
        )
        for alert in alerts:
            await emit_event(
                db,
                hub,
                event_type=alert["event_type"],
                severity=alert["severity"],
                source="device",
                title=alert["title"],
                description=alert.get("description", ""),
                device_id=device_id,
                data={**alert.get("data", {}), "sensor_device_id": device_id, "sensor_name": device_name},
                commit=True,
            )
    finally:
        db.close()
    await hub.broadcast("device.telemetry", payload)


async def _on_event(app, device_id: str, data: dict) -> None:
    hub = app.state.hub
    event_type = str(data.get("event_type") or "").strip()[:64]
    title = str(data.get("title") or "").strip()[:160]
    if not event_type or not title:
        raise AppError(400, "invalid_event", "event_type and title are required")
    db: Session = app.state.db.session()
    try:
        await emit_event(
            db,
            hub,
            event_type=event_type,
            severity=_parse_severity(data.get("severity")),
            source="device",
            title=title,
            description=str(data.get("description") or "")[:4000],
            device_id=device_id,
            data=data.get("data") if isinstance(data.get("data"), dict) else {},
            commit=True,
        )
    finally:
        db.close()
