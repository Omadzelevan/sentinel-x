from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import AdminAuth, AnyAuth, AuthContext, client_meta, get_db
from app.core.errors import AppError
from app.models import ScanJob, SecurityEvent, Setting, User
from app.models.base import utcnow
from app.schemas.security import AuditLogOut, SettingOut, SettingUpdate
from app.services import audit
from app.services.settings_store import (
    DEFAULT_SETTINGS,
    READONLY_KEYS,
    READONLY_SETTINGS,
    merge_settings,
    validate_setting_value,
)

router = APIRouter(tags=["admin"])


# --------------------------------------------------------------------------- audit
@router.get("/audit", response_model=dict)
async def list_audit(
    request: Request,
    action: str | None = Query(default=None, max_length=64),
    actor_id: int | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = AdminAuth,
    db: Session = Depends(get_db),
) -> dict:
    from app.models import AuditLog

    conditions = []
    if action:
        conditions.append(AuditLog.action == action)
    if actor_id is not None:
        conditions.append(AuditLog.actor_id == actor_id)

    total = db.scalar(select(func.count()).select_from(AuditLog).where(*conditions)) or 0
    rows = db.scalars(
        select(AuditLog)
        .where(*conditions)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return {
        "items": [AuditLogOut.model_validate(r).model_dump(mode="json") for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


# --------------------------------------------------------------------------- settings
@router.get("/settings", response_model=dict)
async def get_settings(
    request: Request, ctx: AuthContext = AnyAuth, db: Session = Depends(get_db)
) -> dict:
    settings = request.app.state.settings
    return {
        "values": merge_settings(db, max_ports=settings.scan_max_ports),
        "readonly": {
            "security.lab_allowlist": settings.lab_allowlist_entries,
            "security.scan_max_hosts": settings.scan_max_hosts,
            "security.scan_max_ports": settings.scan_max_ports,
            "security.scan_max_probes": settings.scan_max_probes,
            **READONLY_SETTINGS,
            "auth.access_token_ttl_minutes": settings.access_token_ttl_minutes,
            "environment": settings.environment,
        },
    }


@router.put("/settings/{key}", response_model=SettingOut)
async def update_setting(
    key: str,
    payload: SettingUpdate,
    request: Request,
    ctx: AuthContext = AdminAuth,
    db: Session = Depends(get_db),
) -> SettingOut:
    if key in READONLY_KEYS:
        raise AppError(400, "readonly_setting", f"'{key}' is managed by the server environment")
    if key not in DEFAULT_SETTINGS:
        raise AppError(400, "unknown_setting", f"Unknown setting '{key}'")

    settings = request.app.state.settings
    value = validate_setting_value(key, payload.value, max_ports=settings.scan_max_ports)

    row = db.scalar(
        select(Setting).where(Setting.scope == "global", Setting.scope_id == "", Setting.key == key)
    )
    if row is None:
        row = Setting(scope="global", scope_id="", key=key, value=value, updated_by=ctx.user.id)
        db.add(row)
    else:
        row.value = value
        row.updated_at = utcnow()
        row.updated_by = ctx.user.id
    ip, user_agent = client_meta(request)
    audit.record(
        db,
        action="settings.update",
        actor=ctx.user,
        resource_type="setting",
        resource_id=key,
        ip_address=ip,
        user_agent=user_agent,
        details={"value": value},
    )
    db.commit()
    db.refresh(row)
    await request.app.state.hub.broadcast("settings.updated", {"key": key, "value": value})
    return SettingOut.model_validate(row)


# --------------------------------------------------------------------------- users
@router.get("/users", response_model=list[dict])
async def list_users(ctx: AuthContext = AdminAuth, db: Session = Depends(get_db)) -> list[dict]:
    users = db.scalars(select(User).order_by(User.id.asc())).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "role": u.role.value,
            "is_active": u.is_active,
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            "created_at": u.created_at.isoformat(),
        }
        for u in users
    ]


@router.get("/dashboard/stats", response_model=dict)
async def dashboard_stats(ctx: AuthContext = AnyAuth, db: Session = Depends(get_db)) -> dict:
    """Aggregated counters used by the Overview page header."""
    from app.models import Agent, Device, DeviceStatus, RemoteSession, RemoteState

    device_rows = db.execute(select(Device.status, func.count()).group_by(Device.status)).all()
    devices = {row[0].value: row[1] for row in device_rows}
    agents_online = (
        db.scalar(select(func.count()).select_from(Agent).where(Agent.status == DeviceStatus.ONLINE))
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
    last_scan = db.scalar(select(ScanJob).order_by(ScanJob.created_at.desc()).limit(1))
    return {
        "devices": {
            "online": devices.get("online", 0),
            "offline": devices.get("offline", 0),
            "disabled": devices.get("disabled", 0),
            "total": sum(devices.values()),
        },
        "agents_online": agents_online,
        "active_remote_sessions": active_sessions,
        "unacknowledged_events": unack,
        "last_scan": (
            {
                "scan_id": last_scan.scan_id,
                "kind": last_scan.kind.value,
                "status": last_scan.status.value,
                "created_at": last_scan.created_at.isoformat(),
            }
            if last_scan
            else None
        ),
        "server_time": utcnow().isoformat(),
    }
