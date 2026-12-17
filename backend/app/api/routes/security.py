from __future__ import annotations

import time
from datetime import UTC

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import AnyAuth, AuthContext, OperatorAuth, client_meta, get_db
from app.core.errors import AppError, not_found
from app.core.rate_limit import rate_limit
from app.models import (
    NetworkDevice,
    ScanJob,
    ScanStatus,
    SecurityEvent,
    Severity,
)
from app.models.base import utcnow
from app.schemas.security import (
    NetworkDeviceOut,
    ScanDetail,
    ScanJobOut,
    ScanRequest,
    SecurityEventOut,
    SecurityEventPage,
    SecuritySummary,
)
from app.services import audit
from app.services.allowlist import validate_scan_request
from app.services.devices import resolve_agent
from app.services.scan import (
    ensure_supported_kind,
    execute_scan,
    get_job,
    job_results,
    serialise_findings,
)
from app.services.settings_store import scan_default_ports

router = APIRouter(prefix="/security", tags=["security"])

scan_limit = rate_limit("security.scan", lambda s: s.scan_rate_limit_per_minute, 60, by_user=True)


@router.post("/scan", response_model=ScanDetail, status_code=201)
async def create_scan(
    payload: ScanRequest,
    request: Request,
    agent_id: str | None = Query(default=None),
    ctx: AuthContext = OperatorAuth,
    _: None = Depends(scan_limit),
    db: Session = Depends(get_db),
) -> ScanDetail:
    settings = request.app.state.settings
    hub = request.app.state.hub

    # Reject unsupported kinds before scope/cooldown/agent checks so the caller
    # gets a clear 400 instead of a queued job that immediately fails.
    ensure_supported_kind(payload.kind)

    # Validate scope before touching cooldown state so a typo does not lock the operator out.
    validate_scan_request(
        settings,
        payload.targets,
        payload.ports,
        payload.port_range,
        default_ports=scan_default_ports(db, settings.scan_max_ports),
    )

    cooldowns: dict[int, float] = request.app.state.scan_cooldowns
    now = time.monotonic()
    last = cooldowns.get(ctx.user.id)
    if last is not None and now - last < settings.scan_min_interval_seconds:
        retry = int(settings.scan_min_interval_seconds - (now - last)) + 1
        raise AppError(
            429,
            "scan_cooldown",
            f"Please wait {retry}s before starting another scan",
            headers={"Retry-After": str(retry)},
        )

    agent = resolve_agent(db, agent_id, require_online=True)
    cooldowns[ctx.user.id] = now
    ip, _ = client_meta(request)

    job, findings = await execute_scan(
        db, hub, settings, ctx.user, payload, agent, ip_address=ip
    )
    return ScanDetail(
        job=ScanJobOut.model_validate(job), results=serialise_findings(findings)
    )


@router.get("/events", response_model=SecurityEventPage)
async def list_events(
    severity: Severity | None = Query(default=None),
    event_type: str | None = Query(default=None, max_length=64),
    source: str | None = Query(default=None, max_length=32),
    acknowledged: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> SecurityEventPage:
    conditions = []
    if severity is not None:
        conditions.append(SecurityEvent.severity == severity)
    if event_type:
        conditions.append(SecurityEvent.event_type == event_type)
    if source:
        conditions.append(SecurityEvent.source == source)
    if acknowledged is True:
        conditions.append(SecurityEvent.acknowledged_at.is_not(None))
    elif acknowledged is False:
        conditions.append(SecurityEvent.acknowledged_at.is_(None))

    total = db.scalar(select(func.count()).select_from(SecurityEvent).where(*conditions)) or 0
    unacknowledged = (
        db.scalar(
            select(func.count())
            .select_from(SecurityEvent)
            .where(SecurityEvent.acknowledged_at.is_(None))
        )
        or 0
    )
    items = db.scalars(
        select(SecurityEvent)
        .where(*conditions)
        .order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return SecurityEventPage(
        items=[SecurityEventOut.model_validate(e) for e in items],
        total=total,
        limit=limit,
        offset=offset,
        unacknowledged=unacknowledged,
    )


@router.get("/events/{event_id}", response_model=SecurityEventOut)
async def get_event(
    event_id: str, ctx: AuthContext = AnyAuth, db: Session = Depends(get_db)
) -> SecurityEventOut:
    event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
    if event is None:
        raise not_found("Security event")
    return SecurityEventOut.model_validate(event)


@router.post("/events/{event_id}/ack", response_model=SecurityEventOut)
async def acknowledge_event(
    event_id: str,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> SecurityEventOut:
    event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
    if event is None:
        raise not_found("Security event")
    if event.acknowledged_at is None:
        event.acknowledged_at = utcnow()
        event.acknowledged_by = ctx.user.id
        ip, user_agent = client_meta(request)
        audit.record(
            db,
            action="security.event.ack",
            actor=ctx.user,
            resource_type="security_event",
            resource_id=event.event_id,
            ip_address=ip,
            user_agent=user_agent,
        )
        db.commit()
        db.refresh(event)
        await request.app.state.hub.broadcast(
            "security.event.ack",
            {"event_id": event.event_id, "acknowledged_at": event.acknowledged_at.isoformat()},
        )
    return SecurityEventOut.model_validate(event)


@router.get("/scans", response_model=list[ScanJobOut])
async def list_scans(
    limit: int = Query(default=25, ge=1, le=100),
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> list[ScanJobOut]:
    jobs = db.scalars(
        select(ScanJob).order_by(ScanJob.created_at.desc()).limit(limit)
    ).all()
    return [ScanJobOut.model_validate(j) for j in jobs]


@router.get("/scans/{scan_id}", response_model=ScanDetail)
async def get_scan(
    scan_id: str, ctx: AuthContext = AnyAuth, db: Session = Depends(get_db)
) -> ScanDetail:
    job = get_job(db, scan_id)
    return ScanDetail(
        job=ScanJobOut.model_validate(job), results=serialise_findings(job_results(db, job))
    )


@router.get("/network-devices", response_model=list[NetworkDeviceOut])
async def list_network_devices(
    limit: int = Query(default=200, ge=1, le=1000),
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> list[NetworkDeviceOut]:
    devices = db.scalars(
        select(NetworkDevice).order_by(NetworkDevice.last_seen_at.desc()).limit(limit)
    ).all()
    return [NetworkDeviceOut.model_validate(d) for d in devices]


@router.get("/summary", response_model=SecuritySummary)
async def summary(ctx: AuthContext = AnyAuth, db: Session = Depends(get_db)) -> SecuritySummary:
    from datetime import datetime, timedelta

    since = datetime.now(UTC) - timedelta(hours=24)
    total_events = db.scalar(select(func.count()).select_from(SecurityEvent)) or 0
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
    by_severity = {
        row[0].value: row[1]
        for row in db.execute(
            select(SecurityEvent.severity, func.count()).group_by(SecurityEvent.severity)
        ).all()
    }
    scans_total = db.scalar(select(func.count()).select_from(ScanJob)) or 0
    running = (
        db.scalar(
            select(func.count()).select_from(ScanJob).where(ScanJob.status == ScanStatus.RUNNING)
        )
        or 0
    )
    network_devices = db.scalar(select(func.count()).select_from(NetworkDevice)) or 0
    last_event = db.scalar(select(func.max(SecurityEvent.created_at)))
    return SecuritySummary(
        unacknowledged=unack,
        total_events=total_events,
        last_24h=last_24h,
        by_severity=by_severity,
        scans_total=scans_total,
        scans_running=running,
        network_devices=network_devices,
        last_event_at=last_event,
    )
