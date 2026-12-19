from __future__ import annotations

import logging
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Optional

from fastapi import APIRouter, Body, Depends, Query, Request
from sqlalchemy import String, cast, func, select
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
from app.services.discovery import discover_lan_devices_sync
from app.services.events import emit_event
from app.services.network_devices import normalise_mac
from app.services.threat_detection import (
    ThreatAnalyzer,
    DefenseEngine,
    IncidentManager,
    assess_device_threat,
    get_defense_recommendations,
    create_security_incident,
    get_active_incidents_summary,
    get_incident_manager,
    check_ip_threat,
)
from app.services.scan import (
    ensure_supported_kind,
    execute_scan,
    get_job,
    job_results,
    serialise_findings,
)
from app.services.settings_store import scan_default_ports

logger = logging.getLogger("sentinel.security")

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


@router.get("/threat/device/{mac_address}", response_model=dict)
async def device_threat_assessment(
    mac_address: str,
    request: Request,
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Assess threat level for a specific device.

    Returns risk score, threat level, contributing factors,
    and recommended defense actions.
    """
    mac_normalised = normalise_mac(mac_address)
    if not mac_normalised:
        raise AppError(400, "invalid_mac", "MAC address must look like aa:bb:cc:dd:ee:ff")
    risk_assessment = assess_device_threat(mac_normalised, db)

    # Also get vendor and device type info
    device = db.scalar(
        select(NetworkDevice).where(NetworkDevice.mac_address == mac_normalised)
    )

    result: dict[str, Any] = {
        "mac_address": mac_normalised,
        "risk_score": risk_assessment["risk_score"],
        "threat_level": risk_assessment["level"],
        "confidence": risk_assessment["confidence"],
        "factors": risk_assessment["factors"],
        "recommended_actions": risk_assessment["recommended_actions"],
    }

    if device:
        result.update(
            {
                "device_id": device.device_id,
                "ip_address": device.ip_address,
                "hostname": device.hostname,
                "vendor": device.vendor,
                "device_type": device.device_type,
                "first_seen": device.first_seen_at.isoformat(),
                "last_seen": device.last_seen_at.isoformat(),
            }
        )

    return result


@router.get("/threat/incidents/active", response_model=list[dict])
async def active_incidents(
    request: Request,
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> list[dict]:
    """Get summary of all active security incidents."""
    manager = get_incident_manager()
    return manager.get_active_incidents()


@router.get("/threat/incident/{incident_id}", response_model=dict)
async def incident_detail(
    incident_id: str,
    request: Request,
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Get detailed information about a specific security incident."""
    manager = get_incident_manager()
    incident = manager.get_incident(incident_id)
    if incident is None:
        raise not_found("security incident")
    return incident


@router.post("/threat/incident", response_model=dict)
async def create_incident(
    request: Request,
    title: str = Body(..., embed=True),
    severity: str = Body(..., embed=True),
    event_type: str = Body(default="", embed=True),
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Create a new security incident.

    Initializes an incident with a title, severity level,
    and optional initial event type.
    """
    # Convert event type to title if needed
    event_to_title: dict[str, str] = {
        "evil_twin": "Evil twin network detected",
        "deauth": "Deauthentication event detected",
        "open_network": "Open network detected",
        "unauthorized_device": "Unauthorized device on network",
        "mac_spoofing": "MAC address spoofing detected",
    }
    incident_title = title or event_to_title.get(event_type, "Security incident")

    incident = create_security_incident(
        incident_title,
        severity,
        {"event_type": event_type},
    )
    return incident


@router.get("/threat/ip/{ip_address}", response_model=dict)
async def ip_threat_assessment(
    ip_address: str,
    request: Request,
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Assess threat level for an IP address using threat intelligence."""
    threat_info = check_ip_threat(ip_address)

    # Additional context from the database
    from app.models import SecurityEvent

    # Check if this IP appears in recent security events (JSON payload match).
    recent_events = db.scalar(
        select(func.count(SecurityEvent.id)).where(
            cast(SecurityEvent.data, String).like(f"%{ip_address}%")
        )
    ) or 0

    result: dict[str, Any] = {
        "ip_address": ip_address,
        "threat_intelligence": threat_info,
        "events_associated": recent_events,
    }

    if threat_info and threat_info.get("is_malicious"):
        result["risk_level"] = "high"
        result["categories"] = threat_info.get("categories", [])
    else:
        result["risk_level"] = "low"
        result["categories"] = []

    return result


@router.get("/threat/device/{mac_address}/recommendations", response_model=list[dict])
async def device_threat_recommendations(
    mac_address: str,
    request: Request,
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> list[dict]:
    """Get defense recommendations for a specific device."""
    mac_normalised = normalise_mac(mac_address)
    if not mac_normalised:
        raise AppError(400, "invalid_mac", "MAC address must look like aa:bb:cc:dd:ee:ff")

    # Get device info from DB
    device = db.scalar(
        select(NetworkDevice).where(NetworkDevice.mac_address == mac_normalised)
    )
    since = datetime.now(UTC) - timedelta(hours=24)
    recent_events = db.scalars(
        select(SecurityEvent)
        .where(
            SecurityEvent.created_at >= since,
            cast(SecurityEvent.data, String).like(f"%{mac_normalised}%"),
        )
        .order_by(SecurityEvent.created_at.desc())
        .limit(50)
    ).all()

    device_info: Optional[dict] = None
    if device:
        device_info = {
            "mac_address": mac_normalised,
            "ip_address": device.ip_address,
            "device_type": device.device_type,
        }

    recommendations: list[dict] = []
    seen_actions: set[str] = set()
    for event_type in dict.fromkeys(e.event_type for e in recent_events):
        for rec in get_defense_recommendations(event_type, device_info):
            action = rec.get("action")
            if action and action not in seen_actions:
                seen_actions.add(action)
                rec = {**rec, "event_type": event_type}
                recommendations.append(rec)
    if not recommendations:
        for rec in get_defense_recommendations("", device_info):
            action = rec.get("action")
            if action and action not in seen_actions:
                seen_actions.add(action)
                recommendations.append(rec)
    return recommendations


@router.post("/threat/assign/{incident_id}/{operator_id}", response_model=dict)
async def assign_incident(
    incident_id: str,
    operator_id: str,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Assign a security incident to an operator."""
    manager = get_incident_manager()
    incident = manager.assign_incident(incident_id, operator_id)
    if incident is None:
        raise not_found("security incident")

    return {
        "incident_id": incident_id,
        "assigned_to": operator_id,
        "assigned_at": utcnow().isoformat(),
        "status": "assigned",
    }


@router.post("/threat/resolve/{incident_id}", response_model=dict)
async def resolve_incident_endpoint(
    incident_id: str,
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Resolve a security incident."""
    manager = get_incident_manager()
    incident = manager.resolve_incident(incident_id)
    if incident is None:
        raise not_found("security incident")

    return {
        "incident_id": incident_id,
        "resolved_at": incident.resolved_at.isoformat(),
        "title": incident.title,
        "final_risk_score": incident.risk_score,
        "status": "resolved",
    }


@router.get("/threat/summary", response_model=dict)
async def threat_summary(
    request: Request,
    ctx: AuthContext = AnyAuth,
    db: Session = Depends(get_db),
) -> dict:
    """Get overall threat summary for the dashboard."""
    manager = get_incident_manager()

    devices_at_risk: set[str] = set()
    for incident_id in list(manager.active_incidents):
        incident = manager.incidents.get(incident_id)
        if incident is None:
            continue
        for event in incident.events:
            data = event.data or {}
            for key in ("mac_address", "bssid", "address"):
                mac = normalise_mac(str(data.get(key, "") or ""))
                if mac:
                    devices_at_risk.add(mac)

    since = datetime.now(UTC) - timedelta(hours=24)
    recent_events_24h = (
        db.scalar(
            select(func.count()).select_from(SecurityEvent).where(SecurityEvent.created_at >= since)
        )
        or 0
    )

    return {
        "active_incidents": len(manager.active_incidents),
        "critical_incidents": sum(
            1
            for iid in manager.active_incidents
            if manager.incidents[iid].is_critical()
        ),
        "total_risk_score": sum(
            manager.incidents[iid].risk_score
            for iid in manager.active_incidents
        ),
        "devices_at_risk": len(devices_at_risk),
        "recent_events_24h": recent_events_24h,
        "timestamp": utcnow().isoformat(),
    }


@router.post("/discovery/lan", response_model=list[dict[str, Any]])
async def discover_lan(
    request: Request,
    ctx: AuthContext = OperatorAuth,
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Initiate LAN device discovery using authorized methods.

    Triggers ARP table observation, mDNS queries, SSDP discovery,
    DHCP lease reading, and ICMP ping sweep on the local subnet.

    Returns a list of discovered devices with IP, MAC, hostname,
    vendor, and device type classification.
    """
    import asyncio

    # Run discovery in a thread to avoid blocking the event loop
    loop = asyncio.get_event_loop()

    def _discover() -> list[dict[str, Any]]:
        # Use sync wrapper for single-use discovery
        return discover_lan_devices_sync(timeout=10.0)

    devices = await asyncio.to_thread(_discover)
    logger.info("LAN discovery completed: %d devices", len(devices))

    # Also persist any new devices to the database so the inventory stays current.
    for device in devices:
        mac = normalise_mac(device.get("mac_address"))
        if not mac:
            continue
        existing = db.scalar(
            select(NetworkDevice).where(NetworkDevice.mac_address == mac)
        )
        now = utcnow()
        if existing is None:
            new_dev = NetworkDevice(
                mac_address=mac,
                ip_address=str(device.get("ip_address") or "0.0.0.0"),
                hostname=device.get("hostname"),
                vendor=device.get("vendor"),
                device_type=str(device.get("device_type") or "unknown")[:32],
                first_seen_at=now,
                last_seen_at=now,
                extra={"discovered_via": device.get("source") or "lan_discovery"},
            )
            db.add(new_dev)
            db.commit()
            db.refresh(new_dev)
            await emit_event(
                db,
                request.app.state.hub,
                event_type="network.device.discovered",
                severity=Severity.LOW,
                source="backend",
                title=f"New device discovered: {device.get('ip_address') or mac}",
                description=(
                    f"{device.get('vendor') or 'Unknown vendor'} device {mac} "
                    f"at {device.get('ip_address') or 'unknown IP'} was first observed on the LAN."
                ),
                data={
                    "mac_address": mac,
                    "ip_address": device.get("ip_address"),
                    "vendor": device.get("vendor"),
                    "hostname": device.get("hostname"),
                    "device_type": device.get("device_type"),
                },
                commit=True,
            )
        else:
            existing.last_seen_at = now
            if device.get("ip_address"):
                existing.ip_address = str(device["ip_address"])
            if device.get("hostname"):
                existing.hostname = device["hostname"]
            if device.get("vendor"):
                existing.vendor = device["vendor"]
            db.commit()
            db.refresh(existing)

    await request.app.state.hub.broadcast(
        "network.devices", {"updated": len(devices), "source": "lan_discovery"}
    )
    return devices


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
