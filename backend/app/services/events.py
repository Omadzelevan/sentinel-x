from __future__ import annotations

from typing import Any

from app.models import SecurityEvent, Severity
from app.models.base import utcnow
from app.schemas.security import SecurityEventOut
from app.websocket.hub import ConnectionManager


async def emit_event(
    db,
    hub: ConnectionManager,
    *,
    event_type: str,
    severity: Severity,
    source: str,
    title: str,
    description: str = "",
    device_id: str | None = None,
    agent_id: str | None = None,
    data: dict[str, Any] | None = None,
    commit: bool = False,
) -> SecurityEvent:
    """Persist a security event and push it to dashboards.

    The caller owns the transaction unless ``commit=True`` (used by WebSocket
    handlers, which do not share an HTTP request scope).
    """
    event = SecurityEvent(
        event_type=event_type[:64],
        severity=severity,
        source=source[:32],
        title=title[:160],
        description=description[:4000],
        device_id=device_id,
        agent_id=agent_id,
        data=data or {},
        created_at=utcnow(),
    )
    db.add(event)
    db.flush()
    # Correlate high-risk events into the incident/defense queue. This is
    # best-effort; a correlation failure must never lose the persisted event.
    try:
        from app.services.threat_detection import register_event_for_incident

        register_event_for_incident(event)
    except Exception:  # pragma: no cover - defensive
        pass
    payload = SecurityEventOut.model_validate(event).model_dump(mode="json")
    if commit:
        db.commit()
    await hub.broadcast("security.event", payload)
    return event
