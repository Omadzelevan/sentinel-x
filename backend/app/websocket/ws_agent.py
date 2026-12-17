"""`/ws/agent` - outbound connection from the Windows agent.

Auth: ``X-Agent-Key`` header (preferred) or ``?key=`` query parameter.
Envelope: see docs/architecture.md section 4.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import suppress
from datetime import UTC, datetime

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.tasks import spawn
from app.models import Agent, AuditOutcome, Device, DeviceKind, DeviceStatus, RemoteSession, RemoteState, Severity
from app.schemas.monitoring import SystemStats
from app.services import audit
from app.services.devices import authenticate_device_key, mark_presence
from app.services.events import emit_event
from app.services.monitor import persist_sample
from app.services.network_devices import ingest_arp_entries
from app.services.remote import record_consent, stop_all_for_agent
from app.websocket.hub import envelope

logger = logging.getLogger("sentinel.ws.agent")
router = APIRouter()

_VALID_SEVERITIES = {s.value for s in Severity}


def _parse_severity(value: object) -> Severity:
    try:
        return Severity(str(value))
    except ValueError:
        return Severity.INFO


@router.websocket("/ws/agent")
async def agent_socket(websocket: WebSocket, key: str | None = Query(default=None)) -> None:
    app = websocket.app
    settings = app.state.settings
    hub = app.state.hub
    db: Session = app.state.db.session()

    provided = websocket.headers.get("x-agent-key") or key
    try:
        device, agent = authenticate_device_key(db, provided)
    except AppError as exc:
        await websocket.close(code=4401, reason=exc.message[:120])
        db.close()
        return

    if device.kind not in (DeviceKind.AGENT, DeviceKind.VIRTUAL):
        await websocket.close(code=4403, reason="this endpoint only accepts agent devices")
        db.close()
        return

    if agent is None:
        agent = Agent(device_pk=device.id, status=DeviceStatus.OFFLINE)
        db.add(agent)
        db.commit()
        db.refresh(agent)

    await websocket.accept()
    client_host = websocket.client.host if websocket.client else None
    device_id = device.device_id
    agent_pk = agent.id
    agent_id = agent.agent_id

    await hub.register_peer(
        "agent", device_id, websocket, {"device_id": device_id, "agent_id": agent_id}
    )
    await mark_presence(db, hub, device, agent, online=True, ip_address=client_host)
    audit.record(
        db,
        action="agent.connected",
        actor_label=agent_id,
        resource_type="agent",
        resource_id=agent_id,
        ip_address=client_host,
        details={"device_id": device_id},
    )
    db.commit()
    await emit_event(
        db,
        hub,
        event_type="agent.connected",
        severity=Severity.INFO,
        source="agent",
        title=f"Agent {device.name} connected",
        description=f"Agent {agent_id} authenticated from {client_host or 'unknown'}",
        device_id=device_id,
        agent_id=agent_id,
        data={"device_id": device_id},
        commit=True,
    )

    await hub.send_peer(
        device_id,
        envelope(
            "hello.ack",
            {
                "agent_id": agent_id,
                "device_id": device_id,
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

            if len(raw) > settings.ws_max_message_bytes:
                disconnect_reason = "message too large"
                await websocket.close(code=1009, reason="message too large")
                break
            try:
                message = json.loads(raw)
            except json.JSONDecodeError:
                await hub.send_peer(
                    device_id,
                    envelope("error", {"code": "invalid_json", "message": "Frames must be JSON objects"}),
                )
                continue
            if not isinstance(message, dict):
                continue

            await _dispatch(
                app,
                device_id=device_id,
                agent_pk=agent_pk,
                agent_id=agent_id,
                msg_type=str(message.get("type", "")),
                msg_id=message.get("id"),
                data=message.get("data") if isinstance(message.get("data"), dict) else {},
            )
    except WebSocketDisconnect as exc:
        disconnect_reason = "client disconnected" if exc.code in (1000, 1001, None) else f"code {exc.code}"
    except Exception:  # pragma: no cover - defensive
        logger.exception("agent socket crashed for %s", device_id)
        disconnect_reason = "internal error"
    finally:
        # The socket task may be cancelled while closing (uvicorn shutdown,
        # TestClient teardown). Presence/audit cleanup must not be lost.
        spawn(
            _finalise_disconnect(
                app, websocket, device_id, agent_pk, agent_id, disconnect_reason
            ),
            name=f"agent-disconnect-{device_id}",
        )
        with suppress(Exception):  # pragma: no cover
            db.close()


async def _finalise_disconnect(
    app, websocket, device_id: str, agent_pk: int, agent_id: str, reason: str
) -> None:
    hub = app.state.hub
    await hub.unregister_peer(device_id, websocket)
    # If a newer connection replaced this one, the peer is still online.
    if hub.is_online(device_id):
        logger.debug("peer %s already replaced by a newer connection; skipping offline presence", device_id)
        return
    await _handle_disconnect(app, device_id, agent_pk, agent_id, reason)


async def _dispatch(
    app,
    *,
    device_id: str,
    agent_pk: int,
    agent_id: str,
    msg_type: str,
    msg_id: object,
    data: dict,
) -> None:
    hub = app.state.hub
    settings = app.state.settings
    if msg_type == "ping":
        await hub.send_peer(device_id, envelope("pong", {}))
        return
    if msg_type == "pong":
        return
    if msg_type == "rpc.response":
        if not isinstance(msg_id, str):
            return
        ok = bool(data.get("ok", True))
        hub.resolve_rpc(msg_id, ok, data.get("result"), data.get("error"))
        return

    db: Session = app.state.db.session()
    try:
        if msg_type == "hello":
            await _on_hello(db, hub, agent_pk, device_id, data)
        elif msg_type == "telemetry":
            await _on_telemetry(db, hub, agent_pk, agent_id, device_id, data)
        elif msg_type == "event":
            await _on_event(db, hub, agent_id, device_id, data)
        elif msg_type == "arp.update":
            await _on_arp(db, hub, agent_id, device_id, data)
        elif msg_type == "session.frame":
            await _on_frame(db, hub, settings, agent_pk, agent_id, data)
        elif msg_type == "session.consent":
            await _on_consent(db, hub, agent_pk, data)
        else:
            await hub.send_peer(
                device_id,
                envelope("error", {"code": "unknown_type", "message": f"Unsupported type '{msg_type}'"}),
            )
    except ValidationError as exc:
        db.rollback()
        await hub.send_peer(
            device_id,
            envelope(
                "error",
                {
                    "code": "invalid_payload",
                    "message": f"Invalid payload for '{msg_type}'",
                    "details": [
                        {"field": ".".join(str(p) for p in e["loc"]), "message": e["msg"]}
                        for e in exc.errors()
                    ][:10],
                },
            ),
        )
    except AppError as exc:
        db.rollback()
        await hub.send_peer(device_id, envelope("error", {"code": exc.code, "message": exc.message}))
    except Exception:
        db.rollback()
        logger.exception("failed to process '%s' from agent %s", msg_type, agent_id)
        await hub.send_peer(
            device_id, envelope("error", {"code": "internal_error", "message": "Could not process message"})
        )
    finally:
        db.close()


async def _on_hello(db: Session, hub, agent_pk: int, device_id: str, data: dict) -> None:
    agent = db.get(Agent, agent_pk)
    if agent is None:
        return
    for field, max_len in (
        ("hostname", 128),
        ("os_name", 64),
        ("os_version", 128),
        ("architecture", 32),
        ("agent_version", 32),
    ):
        value = data.get(field)
        if isinstance(value, str) and value.strip():
            setattr(agent, field, value.strip()[:max_len])
    caps = data.get("capabilities")
    if isinstance(caps, list):
        agent.capabilities = sorted({str(c)[:48] for c in caps if isinstance(c, str)})[:64]
    if isinstance(data.get("consent_required"), bool):
        agent.consent_required = data["consent_required"]
    db.commit()
    await hub.broadcast(
        "agent.updated",
        {
            "agent_id": agent.agent_id,
            "device_id": device_id,
            "hostname": agent.hostname,
            "os_name": agent.os_name,
            "os_version": agent.os_version,
            "agent_version": agent.agent_version,
            "capabilities": agent.capabilities,
        },
    )


async def _on_telemetry(db: Session, hub, agent_pk: int, agent_id: str, device_id: str, data: dict) -> None:
    stats = SystemStats.model_validate(data.get("stats"))
    agent = db.get(Agent, agent_pk)
    if agent is None:
        return
    persist_sample(db, agent, stats)
    await hub.broadcast(
        "agent.telemetry",
        {"agent_id": agent_id, "device_id": device_id, "stats": stats.model_dump(mode="json")},
    )


async def _on_event(db: Session, hub, agent_id: str, device_id: str, data: dict) -> None:
    event_type = str(data.get("event_type") or "").strip()[:64]
    title = str(data.get("title") or "").strip()[:160]
    if not event_type or not title:
        raise AppError(400, "invalid_event", "event_type and title are required")
    await emit_event(
        db,
        hub,
        event_type=event_type,
        severity=_parse_severity(data.get("severity")),
        source="agent",
        title=title,
        description=str(data.get("description") or "")[:4000],
        device_id=device_id,
        agent_id=agent_id,
        data=data.get("data") if isinstance(data.get("data"), dict) else {},
        commit=True,
    )


async def _on_arp(db: Session, hub, agent_id: str, device_id: str, data: dict) -> None:
    entries = data.get("entries")
    if not isinstance(entries, list):
        raise AppError(400, "invalid_arp", "entries must be a list")
    touched = ingest_arp_entries(db, [e for e in entries if isinstance(e, dict)], device_id=device_id)
    db.commit()
    await hub.broadcast("network.devices", {"updated": len(touched), "agent_id": agent_id})


async def _on_frame(db: Session, hub, settings, agent_pk: int, agent_id: str, data: dict) -> None:
    session_id = data.get("session_id")
    frame = data.get("data_b64")
    if not isinstance(session_id, str) or not isinstance(frame, str) or not frame:
        raise AppError(400, "invalid_frame", "session_id and data_b64 are required")
    if len(frame) > settings.ws_max_message_bytes:
        raise AppError(413, "frame_too_large", "Screen frame exceeds the configured limit")
    session = db.scalar(
        select(RemoteSession).where(
            RemoteSession.session_id == session_id,
            RemoteSession.agent_pk == agent_pk,
            RemoteSession.state == RemoteState.ACTIVE,
        )
    )
    if session is None:
        raise AppError(409, "session_not_active", "Screen frame for an inactive session was rejected")
    # Screen captures are only delivered to roles that may operate sessions;
    # read-only viewers keep receiving metadata but never pixel data.
    await hub.broadcast(
        "session.frame",
        {
            "session_id": session_id,
            "agent_id": agent_id,
            "format": str(data.get("format") or "jpeg")[:16],
            "data_b64": frame,
            "width": data.get("width"),
            "height": data.get("height"),
            "seq": data.get("seq"),
            "monitors": data.get("monitors"),
        },
        roles={"admin", "operator"},
    )


async def _on_consent(db: Session, hub, agent_pk: int, data: dict) -> None:
    session_id = data.get("session_id")
    consented = data.get("consented")
    if not isinstance(session_id, str) or not isinstance(consented, bool):
        raise AppError(400, "invalid_consent", "session_id and consented (bool) are required")
    agent = db.get(Agent, agent_pk)
    if agent is None:
        raise AppError(404, "agent_not_found", "The agent record no longer exists")
    await record_consent(db, hub, agent, session_id, consented=consented)


async def _handle_disconnect(
    app, device_id: str, agent_pk: int, agent_id: str, reason: str
) -> None:
    hub = app.state.hub
    db: Session = app.state.db.session()
    try:
        device = db.scalar(select(Device).where(Device.device_id == device_id))
        agent = db.get(Agent, agent_pk)
        if device is None:
            return
        await mark_presence(db, hub, device, agent, online=False)
        stopped = 0
        if agent is not None:
            stopped = await stop_all_for_agent(db, hub, agent, "agent disconnected")
        audit.record(
            db,
            action="agent.disconnected",
            actor_label=agent_id,
            resource_type="agent",
            resource_id=agent_id,
            outcome=AuditOutcome.SUCCESS,
            details={"reason": reason, "sessions_stopped": stopped},
        )
        await emit_event(
            db,
            hub,
            event_type="agent.disconnected",
            severity=Severity.INFO,
            source="agent",
            title=f"Agent {device.name} disconnected",
            description=reason,
            device_id=device_id,
            agent_id=agent_id,
            data={"reason": reason, "sessions_stopped": stopped},
            commit=True,
        )
    except Exception:  # pragma: no cover - best effort cleanup
        db.rollback()
        logger.exception("disconnect cleanup failed for agent %s", agent_id)
    finally:
        db.close()
