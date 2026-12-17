from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    ADMIN = "admin"
    OPERATOR = "operator"
    VIEWER = "viewer"


class DeviceKind(StrEnum):
    ESP32 = "esp32"
    AGENT = "agent"
    VIRTUAL = "virtual"


class DeviceStatus(StrEnum):
    ONLINE = "online"
    OFFLINE = "offline"
    DISABLED = "disabled"


class RemoteKind(StrEnum):
    SCREEN = "screen"
    TERMINAL = "terminal"
    FILE = "file"


class RemoteState(StrEnum):
    PENDING_CONSENT = "pending_consent"
    ACTIVE = "active"
    STOPPED = "stopped"
    DENIED = "denied"
    EXPIRED = "expired"
    FAILED = "failed"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class ScanKind(StrEnum):
    PORT = "port"
    VULN = "vuln"
    BRUTEFORCE = "bruteforce"
    ARP = "arp"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    REJECTED = "rejected"


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"
