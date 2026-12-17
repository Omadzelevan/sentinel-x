from __future__ import annotations

import logging

from sqlalchemy import select

from app.core.config import Settings
from app.core.errors import AppError
from app.models import Agent, RemoteKind, RemoteSession, RemoteState, Severity, User
from app.models.base import utcnow
from app.schemas.security import RemoteSessionOut
from app.services import audit
from app.services.events import emit_event
from app.services.settings_store import screen_defaults
from app.websocket.hub import ConnectionManager

logger = logging.getLogger("sentinel.remote")

ALLOWED_SCREEN_OPTIONS = {"fps", "quality", "monitor"}


def normalise_session_options(db, kind: RemoteKind, options: dict | None) -> dict:
    """Validate session options and apply server-configured screen defaults.

    Screen sessions always carry concrete, bounded ``fps``/``quality`` values so
    the agent never depends on client-chosen values. Other session kinds accept
    no options.
    """
    raw = options if isinstance(options, dict) else {}
    if kind != RemoteKind.SCREEN:
        if raw:
            raise AppError(
                400,
                "invalid_session_options",
                f"Session kind '{kind.value}' does not accept options",
            )
        return {}

    unknown = sorted(set(raw) - ALLOWED_SCREEN_OPTIONS)
    if unknown:
        raise AppError(
            400,
            "invalid_session_options",
            f"Unknown screen option(s): {', '.join(unknown)}",
        )

    defaults = screen_defaults(db)
    result: dict[str, int] = {"fps": defaults["fps"], "quality": defaults["quality"]}

    def _bounded(name: str, low: int, high: int) -> None:
        if name not in raw:
            return
        value = raw[name]
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise AppError(
                400,
                "invalid_session_options",
                f"Screen option '{name}' must be an integer between {low} and {high}",
            )
        result[name] = value

    _bounded("fps", 1, 15)
    _bounded("quality", 20, 90)
    _bounded("monitor", 0, 8)
    return result


def session_out(session: RemoteSession, agent: Agent | None = None) -> RemoteSessionOut:
    agent = agent or session.agent
    return RemoteSessionOut(
        session_id=session.session_id,
        agent_id=agent.agent_id if agent else None,
        kind=session.kind,
        state=session.state,
        options=session.options,
        started_at=session.started_at,
        consented_at=session.consented_at,
        ended_at=session.ended_at,
        ended_reason=session.ended_reason,
        created_at=session.created_at,
    )


async def start_session(
    db,
    hub: ConnectionManager,
    settings: Settings,
    user: User,
    agent: Agent,
    *,
    kind,
    options: dict | None,
    ip_address: str | None = None,
) -> RemoteSession:
    effective_options = normalise_session_options(db, kind, options)
    session = RemoteSession(
        agent_pk=agent.id,
        user_id=user.id,
        kind=kind,
        state=RemoteState.PENDING_CONSENT,
        options=effective_options,
    )
    db.add(session)
    audit.record(
        db,
        action="remote.session.start",
        actor=user,
        resource_type="remote_session",
        resource_id=session.session_id,
        ip_address=ip_address,
        details={"agent_id": agent.agent_id, "kind": kind.value, "options": effective_options},
    )
    db.commit()
    db.refresh(session)

    try:
        result = await hub.rpc(
            agent.device.device_id,
            "session.start",
            {"session_id": session.session_id, "kind": kind.value, "options": effective_options},
            timeout=settings.agent_rpc_timeout_seconds,
        )
    except AppError as exc:
        # The agent may refuse immediately (consent withdrawn, policy, busy).
        # Record the terminal state *before* broadcasting so dashboards never
        # see a transient 'failed' that immediately becomes 'denied'.
        if exc.code in ("consent_denied", "not_authorised"):
            session.state = RemoteState.DENIED
            session.ended_reason = "consent denied"
        else:
            session.state = RemoteState.FAILED
            session.ended_reason = exc.message[:120]
        session.ended_at = utcnow()
        db.commit()
        await hub.broadcast("remote.session", session_out(session, agent).model_dump(mode="json"))
        raise AppError(502, "remote_session_failed", exc.message) from exc

    result = result if isinstance(result, dict) else {}
    # Consent can resolve on the agent before the HTTP request resumes (an
    # immediate local decision, or a denial). Re-read the row so we never
    # overwrite a decision that record_consent already persisted.
    db.refresh(session)
    if session.state == RemoteState.PENDING_CONSENT:
        if result.get("consent_required") and not result.get("consented"):
            session.state = RemoteState.PENDING_CONSENT
        else:
            session.state = RemoteState.ACTIVE
            session.started_at = utcnow()
            session.consented_at = utcnow()
        db.commit()
    await hub.broadcast("remote.session", session_out(session, agent).model_dump(mode="json"))
    if session.state in (RemoteState.ACTIVE, RemoteState.PENDING_CONSENT):
        await emit_event(
            db,
            hub,
            event_type="remote.session.started",
            severity=Severity.INFO,
            source="backend",
            title=f"Remote {kind.value} session started on {agent.device.name}",
            description=f"Operator {user.username} opened a remote session",
            agent_id=agent.agent_id,
            device_id=agent.device.device_id,
            data={"session_id": session.session_id, "kind": kind.value},
            commit=True,
        )
    return session


async def record_consent(
    db,
    hub: ConnectionManager,
    agent: Agent,
    session_id: str,
    *,
    consented: bool,
) -> RemoteSession | None:
    """Resolve a session that is waiting for on-host consent.

    Called when the agent reports the local user's decision. A session that is
    no longer pending (stopped by the operator, expired, ...) is left untouched.
    """
    session = db.scalar(
        select(RemoteSession).where(
            RemoteSession.session_id == session_id,
            RemoteSession.agent_pk == agent.id,
        )
    )
    if session is None:
        return None
    if session.state != RemoteState.PENDING_CONSENT:
        return session

    now = utcnow()
    if consented:
        session.state = RemoteState.ACTIVE
        session.consented_at = now
        session.started_at = now
        event_type = "remote.session.consented"
        severity = Severity.INFO
    else:
        session.state = RemoteState.DENIED
        session.ended_at = now
        session.ended_reason = "consent denied on the monitored host"
        event_type = "remote.session.denied"
        severity = Severity.MEDIUM

    audit.record(
        db,
        action=event_type,
        actor_label=agent.agent_id,
        resource_type="remote_session",
        resource_id=session.session_id,
        details={"agent_id": agent.agent_id, "consented": consented},
    )
    db.commit()
    db.refresh(session)
    await hub.broadcast("remote.session", session_out(session, agent).model_dump(mode="json"))
    await emit_event(
        db,
        hub,
        event_type=event_type,
        severity=severity,
        source="agent",
        title=(
            f"Remote {session.kind.value} consent granted on {agent.device.name}"
            if consented
            else f"Remote {session.kind.value} consent denied on {agent.device.name}"
        ),
        description=f"Reported by agent {agent.agent_id}",
        agent_id=agent.agent_id,
        device_id=agent.device.device_id,
        data={"session_id": session.session_id, "consented": consented},
        commit=True,
    )
    return session


async def stop_session(
    db,
    hub: ConnectionManager,
    settings: Settings,
    user: User,
    session: RemoteSession,
    *,
    reason: str = "stopped by operator",
    ip_address: str | None = None,
) -> RemoteSession:
    if session.state in (RemoteState.STOPPED, RemoteState.EXPIRED, RemoteState.DENIED, RemoteState.FAILED):
        return session

    agent = session.agent
    try:
        await hub.rpc(
            agent.device.device_id,
            "session.stop",
            {"session_id": session.session_id, "reason": reason},
            timeout=settings.agent_rpc_timeout_seconds,
        )
    except AppError as exc:
        # The agent may already have dropped the session (or be offline); the
        # backend is authoritative and still records the stop.
        logger.info("stop rpc for %s returned %s: %s", session.session_id, exc.code, exc.message)

    session.state = RemoteState.STOPPED
    session.ended_at = utcnow()
    session.ended_reason = reason[:120]
    audit.record(
        db,
        action="remote.session.stop",
        actor=user,
        resource_type="remote_session",
        resource_id=session.session_id,
        ip_address=ip_address,
        details={"reason": reason},
    )
    db.commit()
    await hub.broadcast("remote.session", session_out(session, agent).model_dump(mode="json"))
    return session


async def stop_all_for_agent(db, hub: ConnectionManager, agent: Agent, reason: str) -> int:
    sessions = db.scalars(
        select(RemoteSession).where(
            RemoteSession.agent_pk == agent.id,
            RemoteSession.state.in_([RemoteState.ACTIVE, RemoteState.PENDING_CONSENT]),
        )
    ).all()
    for session in sessions:
        session.state = RemoteState.STOPPED
        session.ended_at = utcnow()
        session.ended_reason = reason[:120]
    if sessions:
        db.commit()
        for session in sessions:
            await hub.broadcast("remote.session", session_out(session, agent).model_dump(mode="json"))
    return len(sessions)
