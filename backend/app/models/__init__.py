"""SQLAlchemy models. Importing this package registers every table on Base.metadata."""

from app.models.audit import AuditLog
from app.models.base import Base, TimestampMixin, UTCDateTime, as_utc, utcnow
from app.models.device import Agent, Device
from app.models.enums import (
    AuditOutcome,
    DeviceKind,
    DeviceStatus,
    RemoteKind,
    RemoteState,
    Role,
    ScanKind,
    ScanStatus,
    Severity,
)
from app.models.remote import RemoteSession
from app.models.security import NetworkDevice, ScanJob, ScanResult, SecurityEvent
from app.models.settings import Setting, TelemetrySample
from app.models.user import AuthSession, User

__all__ = [
    "Agent",
    "AuditLog",
    "AuditOutcome",
    "AuthSession",
    "Base",
    "Device",
    "DeviceKind",
    "DeviceStatus",
    "NetworkDevice",
    "RemoteKind",
    "RemoteSession",
    "RemoteState",
    "Role",
    "ScanJob",
    "ScanKind",
    "ScanResult",
    "ScanStatus",
    "SecurityEvent",
    "Setting",
    "Severity",
    "TelemetrySample",
    "TimestampMixin",
    "UTCDateTime",
    "User",
    "as_utc",
    "utcnow",
]
