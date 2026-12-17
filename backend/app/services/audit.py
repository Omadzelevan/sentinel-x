from __future__ import annotations

import logging

from app.models import AuditLog, AuditOutcome, User

logger = logging.getLogger("sentinel.audit")


def record(
    db,
    *,
    action: str,
    actor: User | None = None,
    actor_label: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: dict | None = None,
) -> AuditLog:
    """Add an audit row to the session. The caller commits."""
    entry = AuditLog(
        actor_id=actor.id if actor else None,
        actor_label=actor_label or (actor.username if actor else None),
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        ip_address=ip_address,
        user_agent=(user_agent or "")[:512] or None,
        details=details or {},
    )
    db.add(entry)
    return entry
