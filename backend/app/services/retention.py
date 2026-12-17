"""Retention cleanup for telemetry samples and security events.

The windows come from the validated ``telemetry.retention_days`` /
``events.retention_days`` settings. Audit logs are never purged here: they are
the compliance trail and are expected to be exported/archived by the operator.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.models import SecurityEvent, TelemetrySample
from app.models.base import utcnow
from app.services.settings_store import retention_days

logger = logging.getLogger("sentinel.retention")


def purge_expired(
    db: Session,
    *,
    telemetry_days: int,
    event_days: int,
    now: datetime | None = None,
) -> dict[str, int]:
    """Delete rows older than the retention windows and return removed counts."""
    reference = now or utcnow()
    telemetry_cutoff = reference - timedelta(days=max(1, int(telemetry_days)))
    event_cutoff = reference - timedelta(days=max(1, int(event_days)))
    telemetry_result = db.execute(
        delete(TelemetrySample).where(TelemetrySample.captured_at < telemetry_cutoff)
    )
    event_result = db.execute(
        delete(SecurityEvent).where(SecurityEvent.created_at < event_cutoff)
    )
    db.commit()
    return {
        "telemetry_samples": int(telemetry_result.rowcount or 0),
        "security_events": int(event_result.rowcount or 0),
    }


def run_purge(app) -> dict[str, int]:
    """Run one retention pass using the application's database and settings."""
    settings = app.state.settings
    db: Session = app.state.db.session()
    try:
        telemetry_days, event_days = retention_days(db, settings)
        return purge_expired(db, telemetry_days=telemetry_days, event_days=event_days)
    finally:
        db.close()


async def retention_loop(app) -> None:
    """Periodic retention worker started from the application lifespan."""
    settings = app.state.settings
    interval = max(30, int(settings.retention_interval_seconds))
    while True:
        try:
            removed = await asyncio.to_thread(run_purge, app)
            if any(removed.values()):
                logger.info(
                    "retention purge removed %d telemetry sample(s) and %d event(s)",
                    removed["telemetry_samples"],
                    removed["security_events"],
                )
        except asyncio.CancelledError:
            raise
        except Exception:  # pragma: no cover - defensive, keep the worker alive
            logger.exception("retention purge failed; will retry in %ss", interval)
        await asyncio.sleep(interval)
