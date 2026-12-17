from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import AnyAuth, AuthContext, OperatorAuth, client_meta, get_db
from app.core.errors import AppError, not_found
from app.models import Agent, RemoteSession, RemoteState
from app.schemas.security import (
    FileReadRequest,
    FileWriteRequest,
    RemoteSessionCreate,
    RemoteSessionOut,
    TerminalCommandRequest,
)
from app.services import audit
from app.services.devices import resolve_agent
from app.services.remote import (
    normalise_session_options,
    session_out,
    start_session,
    stop_session,
)

router = APIRouter(prefix="/remote", tags=["remote"])

ACTIVE_STATES = (RemoteState.ACTIVE, RemoteState.PENDING_CONSENT)


@router.post("/sessions", response_model=RemoteSessionOut, status_code=201)
async def create_remote_session(
    payload: RemoteSessionCreate,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> RemoteSessionOut:
    settings = request.app.state.settings
    hub = request.app.state.hub
    ip, _ = client_meta(request)
    # Validate options (and apply server screen defaults) before agent lookup so
    # malformed requests fail with 400 regardless of agent availability.
    options = normalise_session_options(db, payload.kind, payload.options)
    agent = resolve_agent(db, payload.agent_id, require_online=True)
    session = await start_session(
        db,
        hub,
        settings,
        ctx.user,
        agent,
        kind=payload.kind,
        options=options,
        ip_address=ip,
    )
    return session_out(session, agent)


@router.get("/sessions", response_model=list[RemoteSessionOut])
async def list_remote_sessions(
    active: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> list[RemoteSessionOut]:
    stmt = (
        select(RemoteSession)
        .options(joinedload(RemoteSession.agent))
        .order_by(RemoteSession.created_at.desc())
        .limit(limit)
    )
    if active:
        stmt = stmt.where(RemoteSession.state.in_(ACTIVE_STATES))
    sessions = db.scalars(stmt).all()
    return [session_out(s) for s in sessions]


@router.delete("/sessions/{session_id}", response_model=RemoteSessionOut)
async def stop_remote_session(
    session_id: str,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> RemoteSessionOut:
    settings = request.app.state.settings
    hub = request.app.state.hub
    ip, _ = client_meta(request)
    session = db.scalar(
        select(RemoteSession)
        .options(joinedload(RemoteSession.agent).joinedload(Agent.device))
        .where(RemoteSession.session_id == session_id)
    )
    if session is None:
        raise not_found("Remote session")
    session = await stop_session(
        db, hub, settings, ctx.user, session, reason="stopped by operator", ip_address=ip
    )
    return session_out(session)


# ---------------------------------------------------------------------------
# Interactive operations inside an active, consented remote session
# ---------------------------------------------------------------------------


def _operation_session(db: Session, session_id: str, kind: str) -> RemoteSession:
    session = db.scalar(
        select(RemoteSession)
        .options(joinedload(RemoteSession.agent).joinedload(Agent.device))
        .where(RemoteSession.session_id == session_id)
    )
    if session is None:
        raise not_found("Remote session")
    if session.kind.value != kind:
        raise AppError(409, "wrong_session_kind", f"This operation requires a '{kind}' session")
    if session.state == RemoteState.PENDING_CONSENT:
        raise AppError(409, "consent_required", "The local user has not consented yet")
    if session.state != RemoteState.ACTIVE:
        raise AppError(409, "session_not_active", "The remote session is not active")
    return session


def _require_agent_online(request: Request, session: RemoteSession) -> str:
    device_id = session.agent.device.device_id
    if not request.app.state.hub.is_online(device_id):
        raise AppError(503, "agent_offline", "The agent is not connected")
    return device_id


def _audit_remote(
    db: Session,
    ctx: AuthContext,
    session: RemoteSession,
    action: str,
    ip: str,
    user_agent: str | None,
    details: dict,
) -> None:
    audit.record(
        db,
        action=action,
        actor=ctx.user,
        resource_type="remote_session",
        resource_id=session.session_id,
        ip_address=ip,
        user_agent=user_agent,
        details={"agent_id": session.agent.agent_id, **details},
    )


@router.post("/sessions/{session_id}/terminal", response_model=dict)
async def run_terminal_command(
    session_id: str,
    payload: TerminalCommandRequest,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Run an allowlisted diagnostic command inside a consented terminal session.

    The backend forwards to the agent, which independently enforces its command
    allowlist. The command text is audited either way.
    """
    settings = request.app.state.settings
    hub = request.app.state.hub
    ip, user_agent = client_meta(request)
    session = _operation_session(db, session_id, "terminal")
    device_id = _require_agent_online(request, session)
    try:
        result = await hub.rpc(
            device_id,
            "terminal.run",
            {"session_id": session_id, "command": payload.command},
            timeout=settings.agent_terminal_timeout_seconds,
        )
    except AppError as exc:
        _audit_remote(
            db, ctx, session, "remote.terminal.command", ip, user_agent,
            {"command": payload.command[:512], "outcome": "failed", "error": exc.code},
        )
        db.commit()
        raise
    _audit_remote(
        db, ctx, session, "remote.terminal.command", ip, user_agent,
        {
            "command": payload.command[:512],
            "exit_code": result.get("exit_code") if isinstance(result, dict) else None,
        },
    )
    db.commit()
    return {"session_id": session_id, "result": result}


@router.get("/sessions/{session_id}/files", response_model=dict)
async def list_session_files(
    session_id: str,
    request: Request,
    path: str = Query(default="", max_length=1024),
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    settings = request.app.state.settings
    hub = request.app.state.hub
    ip, user_agent = client_meta(request)
    session = _operation_session(db, session_id, "file")
    device_id = _require_agent_online(request, session)
    try:
        result = await hub.rpc(
            device_id,
            "file.list",
            {"session_id": session_id, "path": path},
            timeout=settings.agent_terminal_timeout_seconds,
        )
    except AppError as exc:
        _audit_remote(
            db, ctx, session, "remote.file.list", ip, user_agent,
            {"path": path, "outcome": "failed", "error": exc.code},
        )
        db.commit()
        raise
    _audit_remote(db, ctx, session, "remote.file.list", ip, user_agent, {"path": path})
    db.commit()
    return {"session_id": session_id, "result": result}


@router.post("/sessions/{session_id}/files/read", response_model=dict)
async def read_session_file(
    session_id: str,
    payload: FileReadRequest,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    settings = request.app.state.settings
    hub = request.app.state.hub
    ip, user_agent = client_meta(request)
    session = _operation_session(db, session_id, "file")
    device_id = _require_agent_online(request, session)
    params: dict = {"session_id": session_id, "path": payload.path}
    if payload.max_bytes is not None:
        params["max_bytes"] = payload.max_bytes
    try:
        result = await hub.rpc(
            device_id, "file.read", params, timeout=settings.agent_terminal_timeout_seconds
        )
    except AppError as exc:
        _audit_remote(
            db, ctx, session, "remote.file.read", ip, user_agent,
            {"path": payload.path, "outcome": "failed", "error": exc.code},
        )
        db.commit()
        raise
    _audit_remote(
        db, ctx, session, "remote.file.read", ip, user_agent,
        {
            "path": payload.path,
            "bytes": result.get("bytes_returned") if isinstance(result, dict) else None,
        },
    )
    db.commit()
    return {"session_id": session_id, "result": result}


@router.put("/sessions/{session_id}/files/write", response_model=dict)
async def write_session_file(
    session_id: str,
    payload: FileWriteRequest,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    settings = request.app.state.settings
    hub = request.app.state.hub
    ip, user_agent = client_meta(request)
    session = _operation_session(db, session_id, "file")
    device_id = _require_agent_online(request, session)
    try:
        result = await hub.rpc(
            device_id,
            "file.write",
            {
                "session_id": session_id,
                "path": payload.path,
                "content_b64": payload.content_b64,
            },
            timeout=settings.agent_terminal_timeout_seconds,
        )
    except AppError as exc:
        _audit_remote(
            db, ctx, session, "remote.file.write", ip, user_agent,
            {"path": payload.path, "outcome": "failed", "error": exc.code},
        )
        db.commit()
        raise
    _audit_remote(
        db, ctx, session, "remote.file.write", ip, user_agent,
        {"path": payload.path, "size": result.get("size") if isinstance(result, dict) else None},
    )
    db.commit()
    return {"session_id": session_id, "result": result}
