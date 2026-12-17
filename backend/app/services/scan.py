from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select

from app.core.config import Settings
from app.core.errors import AppError
from app.models import Agent, ScanJob, ScanKind, ScanResult, ScanStatus, Severity, User
from app.models.base import utcnow
from app.schemas.security import ScanJobOut, ScanRequest, ScanResultOut
from app.services import audit
from app.services.allowlist import validate_scan_request
from app.services.events import emit_event
from app.services.settings_store import scan_default_ports
from app.websocket.hub import ConnectionManager

logger = logging.getLogger("sentinel.scan")

# Only scan kinds the agent actually implements. ``ScanKind.BRUTEFORCE`` exists
# in the enum for historical rows but is deliberately not dispatched: the agent
# ships no credential-audit capability.
_RPC_METHODS = {
    ScanKind.PORT: "scan.port",
    ScanKind.VULN: "scan.vuln",
    ScanKind.ARP: "arp.snapshot",
}

SUPPORTED_SCAN_KINDS = frozenset(_RPC_METHODS)


def ensure_supported_kind(kind: ScanKind) -> None:
    if kind not in _RPC_METHODS:
        supported = ", ".join(sorted(k.value for k in _RPC_METHODS))
        raise AppError(
            400,
            "unsupported_scan",
            f"Scan kind '{kind.value}' is not supported (available: {supported})",
        )

_SEVERITY_BY_RISK = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def _job_payload(job: ScanJob) -> dict[str, Any]:
    return ScanJobOut.model_validate(job).model_dump(mode="json")


async def execute_scan(
    db,
    hub: ConnectionManager,
    settings: Settings,
    user: User,
    request: ScanRequest,
    agent: Agent,
    *,
    ip_address: str | None = None,
) -> tuple[ScanJob, list[ScanResult]]:
    """Validate the lab scope, run the scan on the agent and persist findings."""
    ensure_supported_kind(request.kind)
    validated = validate_scan_request(
        settings,
        request.targets,
        request.ports,
        request.port_range,
        default_ports=scan_default_ports(db, settings.scan_max_ports),
    )

    job = ScanJob(
        kind=request.kind,
        status=ScanStatus.RUNNING,
        targets=validated.targets,
        ports=validated.ports,
        options=request.options,
        requested_by=user.id,
        agent_pk=agent.id,
        started_at=utcnow(),
    )
    db.add(job)
    audit.record(
        db,
        action="security.scan.start",
        actor=user,
        resource_type="scan",
        resource_id=job.scan_id,
        ip_address=ip_address,
        details={
            "kind": request.kind.value,
            "targets": validated.targets,
            "hosts": len(validated.hosts),
            "ports": len(validated.ports),
            "agent_id": agent.agent_id,
        },
    )
    db.commit()
    db.refresh(job)
    await hub.broadcast("scan.update", _job_payload(job))

    method = _RPC_METHODS[request.kind]
    try:
        result = await hub.rpc(
            agent.device.device_id,
            method,
            {
                "targets": validated.hosts,
                "ports": validated.ports,
                "options": request.options,
            },
            timeout=settings.scan_rpc_timeout_seconds,
        )
    except AppError as exc:
        job.status = ScanStatus.FAILED
        job.error = exc.message[:500]
        job.finished_at = utcnow()
        db.commit()
        await hub.broadcast("scan.update", _job_payload(job))
        await emit_event(
            db,
            hub,
            event_type="scan.failed",
            severity=Severity.MEDIUM,
            source="scanner",
            title=f"{request.kind.value} scan failed",
            description=exc.message,
            agent_id=agent.agent_id,
            device_id=agent.device.device_id,
            data={"scan_id": job.scan_id},
            commit=True,
        )
        return job, []

    findings = _persist_results(db, job, result)
    job.status = ScanStatus.COMPLETED
    job.finished_at = utcnow()
    job.summary = _summarise(findings, result)
    db.commit()
    await hub.broadcast("scan.update", _job_payload(job))

    highest = max(
        (_SEVERITY_BY_RISK.get((f.risk or "info").lower(), Severity.INFO) for f in findings),
        default=Severity.INFO,
    )
    await emit_event(
        db,
        hub,
        event_type="scan.completed",
        severity=highest if findings else Severity.INFO,
        source="scanner",
        title=f"{request.kind.value} scan completed: {len(findings)} finding(s)",
        description=f"Targets: {', '.join(validated.targets)}",
        agent_id=agent.agent_id,
        device_id=agent.device.device_id,
        data={"scan_id": job.scan_id, "summary": job.summary},
        commit=True,
    )
    return job, findings


def _persist_results(db, job: ScanJob, result: dict[str, Any]) -> list[ScanResult]:
    raw_results = result.get("results") if isinstance(result, dict) else None
    if not isinstance(raw_results, list):
        return []
    findings: list[ScanResult] = []
    for entry in raw_results[:5000]:
        if not isinstance(entry, dict):
            continue
        port = entry.get("port")
        if port is not None and not (isinstance(port, int) and 1 <= port <= 65535):
            port = None
        finding = ScanResult(
            job_id=job.id,
            target=str(entry.get("target", ""))[:64],
            port=port,
            protocol=str(entry.get("protocol", "tcp"))[:8],
            state=str(entry.get("state", "open"))[:16],
            service=(str(entry["service"])[:64] if entry.get("service") else None),
            version=(str(entry["version"])[:128] if entry.get("version") else None),
            risk=(str(entry["risk"])[:16] if entry.get("risk") else None),
            detail=(str(entry["detail"])[:4000] if entry.get("detail") else None),
            recommendation=(str(entry["recommendation"])[:4000] if entry.get("recommendation") else None),
        )
        db.add(finding)
        findings.append(finding)
    db.flush()
    return findings


def _summarise(findings: list[ScanResult], result: dict[str, Any]) -> dict[str, Any]:
    by_risk: dict[str, int] = {}
    for finding in findings:
        key = (finding.risk or "info").lower()
        by_risk[key] = by_risk.get(key, 0) + 1
    summary = {
        "findings": len(findings),
        "by_risk": by_risk,
    }
    for key in ("hosts_scanned", "ports_scanned", "duration_ms"):
        if isinstance(result, dict) and key in result:
            summary[key] = result[key]
    return summary


def get_job(db, scan_id: str) -> ScanJob:
    from app.core.errors import not_found

    job = db.scalar(select(ScanJob).where(ScanJob.scan_id == scan_id))
    if job is None:
        raise not_found("Scan")
    return job


def job_results(db, job: ScanJob) -> list[ScanResult]:
    return list(
        db.scalars(
            select(ScanResult).where(ScanResult.job_id == job.id).order_by(ScanResult.port.asc())
        ).all()
    )


def serialise_findings(findings: list[ScanResult]) -> list[ScanResultOut]:
    return [ScanResultOut.model_validate(f) for f in findings]
