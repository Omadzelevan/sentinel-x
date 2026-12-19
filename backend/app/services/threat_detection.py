"""Threat detection and defense module for Sentinel-X.

Provides centralized threat analysis, risk scoring, event correlation,
and automated defense recommendations based on observed security events.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set

from sqlalchemy import String, and_, cast, func, or_, select

from app.models import (
    NetworkDevice,
    SecurityEvent,
    ScanJob,
    Severity,
)
from app.models.base import utcnow
from app.schemas.security import SecuritySummary
from app.core.errors import AppError
from app.services.discovery import lookup_vendor, classify_device
from app.services.network_devices import normalise_mac

logger = logging.getLogger("backend.threat")


# ---------------------------------------------------------------------------
# Risk scoring constants
# ---------------------------------------------------------------------------

# Base risk scores for various observations
RISK_SCORES = {
    # Wi-Fi security
    "open_network": 15,           # Open Wi-Fi network detected
    "wep_network": 20,            # WEP network (weak encryption)
    "wpa2_network": 5,            # WPA2 (normal)
    "wpa3_network": 2,            # WPA3 (enhanced)
    "evil_twin_indicator": 35,    # Possible evil twin detected
    "deauth_event": 25,           # Deauthentication event
    "suspicious_ap": 30,          # Suspicious access point
    "wpa3_downgrade": 25,         # WPA3 downgrade attempt
    
    # BLE security
    "ble_suspicious_adv": 20,     # Suspicious BLE advertisement
    "ble_impersonation": 30,      # Possible device impersonation
    "ble_unknown_device": 15,     # Unknown BLE device
    
    # LAN security
    "unauthorized_device": 25,    # Unauthorized device on LAN
    "rogue_ap": 35,               # Rogue access point
    "mac_spoofing": 30,           # MAC address spoofing indicator
    
    # General
    "scan_violation": 10,         # Scanner policy violation
    "connection_anomaly": 20,     # Unusual connection pattern
    "credential_anomaly": 35,     # Potential credential issue
}

# Time windows for correlation
RECENT_WINDOW_MINUTES = 15
SUSPICIOUS_THRESHOLD = 50   # Aggregate risk score triggering alert
CRITICAL_THRESHOLD = 80     # Critical risk score


class ThreatAnalyzer:
    """Analyzes security events and computes risk scores."""
    
    def __init__(self, db_session):
        self.db = db_session
        self.device_risk: Dict[str, int] = defaultdict(int)  # mac -> risk score
        self.event_correlation: Dict[str, List[Dict]] = defaultdict(list)
    
    def update_from_event(self, event: SecurityEvent) -> None:
        """Update internal risk state from a security event."""
        event_type = event.event_type
        data = event.data or {}
        
        # Score based on event type
        base_score = RISK_SCORES.get(event_type, 5)
        
        # Adjust based on event severity
        severity = event.severity
        if severity == "critical":
            base_score *= 2
        elif severity == "high":
            base_score *= 1.5
        elif severity == "low":
            base_score *= 0.5
        
        # Extract device info if available
        device_id = data.get("device_id") or data.get("mac_address")
        if device_id:
            mac = normalise_mac(device_id)
            if mac:
                self.device_risk[mac] = min(100, self.device_risk[mac] + int(base_score))
                # Decay risk over time
                self._decay_risk()
    
    def _decay_risk(self) -> None:
        """Decay risk scores over time (older events matter less)."""
        # In a full implementation, this would consider event timestamps
        # For now, simple decay after 30 minutes
        pass
    
    def get_device_risk(self, mac_address: str) -> dict:
        """Get risk assessment for a specific device."""
        mac = normalise_mac(mac_address)
        if not mac:
            return {"risk_score": 0, "level": "unknown", "factors": []}
        
        score = self.device_risk.get(mac, 0)
        
        if score >= CRITICAL_THRESHOLD:
            level = "critical"
        elif score >= SUSPICIOUS_THRESHOLD:
            level = "suspicious"
        elif score >= 25:
            level = "elevated"
        else:
            level = "low"
        
        # Determine contributing factors
        factors = self._determine_factors(mac, score)
        
        return {
            "risk_score": score,
            "level": level,
            "factors": factors,
            "last_updated": utcnow().isoformat(),
        }
    
    def _determine_factors(self, mac: str, score: int) -> List[str]:
        """Determine contributing risk factors."""
        factors = []
        # This would be more sophisticated in a full implementation
        # Based on the types of events associated with the device
        if score >= 50:
            factors.append("multiple_security_events")
        if score >= 75:
            factors.append("high_risk_pattern")
        return factors
    
    def correlate_events(self) -> List[Dict[str, Any]]:
        """Correlate events to identify patterns."""
        correlations = []
        
        # Look for time-based patterns
        now = utcnow()
        recent_cutoff = now - timedelta(minutes=RECENT_WINDOW_MINUTES)
        
        # Group events by type and correlate
        # This is a stub - full implementation would query the DB
        
        # Example correlation patterns:
        # - Multiple deauth events from same AP
        # - Same device appearing on multiple networks
        # - Pattern of scan violations
        
        return correlations
    
    def assess_threat_level(self, mac_address: str) -> dict:
        """Assess overall threat level for a device from observed events."""
        mac = normalise_mac(mac_address)
        risk = self.get_device_risk(mac_address)

        score = int(risk["risk_score"])
        factors: list[str] = list(risk["factors"])
        if mac and self.db is not None:
            since = utcnow() - timedelta(hours=24)
            events = self.db.scalars(
                select(SecurityEvent)
                .where(
                    SecurityEvent.created_at >= since,
                    func.lower(cast(SecurityEvent.data, String)).like(f"%{mac}%"),
                )
                .order_by(SecurityEvent.created_at.desc())
                .limit(100)
            ).all()
            for event in events:
                weight = RISK_SCORES.get(event.event_type, 5)
                if event.severity in ("critical", Severity.CRITICAL):
                    weight *= 2
                elif event.severity in ("high", Severity.HIGH):
                    weight = int(weight * 1.5)
                score += int(weight)
                if event.event_type not in factors:
                    factors.append(event.event_type)
            score = min(100, score)

        if score >= CRITICAL_THRESHOLD:
            level = "critical"
        elif score >= SUSPICIOUS_THRESHOLD:
            level = "suspicious"
        elif score >= 25:
            level = "elevated"
        else:
            level = "low"

        # Determine recommended actions
        actions = []
        if level == "critical":
            actions.extend([
                "immediate_isolation",
                "key_rotation",
                "alert_security_team",
            ])
        elif level == "suspicious":
            actions.extend([
                "enhanced_monitoring",
                "config_update",
                "verify_identity",
            ])
        elif level == "elevated":
            actions.extend([
                "standard_monitoring",
            ])

        return {
            **risk,
            "risk_score": score,
            "level": level,
            "factors": factors,
            "recommended_actions": actions,
            "confidence": min(1.0, score / 100),
        }


# ---------------------------------------------------------------------------
# Defense recommendations
# ---------------------------------------------------------------------------

DEFENSE_RECOMMENDATIONS = {
    "open_network": [
        "Recommend WPA2-PSK or WPA3 encryption",
        "Disable open network mode",
        "Add network to allowlist with authentication",
    ],
    "wep_network": [
        "Immediately replace WEP with WPA2/WPA3",
        "Enable network encryption",
        "Audit connected devices for compromise",
    ],
    "evil_twin_indicator": [
        "Verify AP legitimacy with users",
        "Check BSSID against known legitimate APs",
        "Implement AP fingerprinting",
        "Isolate and investigate suspicious AP",
    ],
    "deauth_event": [
        "Investigate source of deauth frames",
        "Check for legitimate disconnect reasons",
        "Monitor for pattern indicating attack",
        "Consider AP configuration review",
    ],
    "unauthorized_device": [
        "Identify device ownership",
        "Add to allowlist if legitimate",
        "Isolate if unauthorized",
        "Update network access policies",
    ],
    "mac_spoofing": [
        "Verify MAC address authenticity",
        "Implement MAC filtering if appropriate",
        "Monitor for repeated spoofing attempts",
        "Update device authentication",
    ],
    "suspicious_ap": [
        "Verify the access point is authorised",
        "Check the BSSID against known infrastructure",
        "Review channel configuration and placement",
        "Monitor the AP for further anomalies",
    ],
    "channel_change": [
        "Review recent access point configuration changes",
        "Check whether the change was expected (auto-channel)",
        "Monitor for repeated channel hopping",
    ],
    "ble_suspicious_adv": [
        "Review the BLE advertisement details",
        "Identify whether the device belongs to a known asset",
        "Monitor repeated or unusual advertisement patterns",
    ],
    "ble_impersonation": [
        "Compare BLE device names and addresses against known assets",
        "Treat duplicate identities as suspicious until verified",
        "Restrict sensitive BLE operations until the device is identified",
    ],
    "unauthorized_device": [
        "Identify device ownership",
        "Add to allowlist if legitimate",
        "Isolate only through an authorised router or network manager",
        "Review wireless access controls",
    ],
    "open_network": [
        "Recommend WPA2-AES or WPA3 encryption",
        "Disable open network mode where possible",
        "Avoid sending sensitive traffic over open Wi-Fi",
    ],
    "wep_network": [
        "Replace WEP with WPA2-AES or WPA3",
        "Disable WPS on the access point",
        "Audit devices that connect to weak networks",
    ],
}

DEFAULT_RECOMMENDATIONS = [
    "Continue passive monitoring and review new events",
    "Verify device inventory and authorisation status",
]



class DefenseEngine:
    """Generates defense recommendations based on threat analysis."""
    
    @staticmethod
    def get_recommendations(event_type: str, device_info: Optional[dict] = None) -> List[dict]:
        """Get defense recommendations for a given event type."""
        recommendations = DEFENSE_RECOMMENDATIONS.get(event_type, [])
        if not event_type:
            recommendations = ["Review device activity and authorisation status"]

        enhanced = []
        for rec in recommendations:
            enhanced.append({
                "action": rec,
                "priority": "high" if event_type in ("evil_twin_indicator", "mac_spoofing", "ble_impersonation") else "medium",
                "category": "network_security",
                "estimated_effort": "low",
            })

        # Add device-specific recommendations without relying on in-memory risk state.
        if device_info and device_info.get("mac_address"):
            enhanced.append({
                "action": "Verify the device is authorised before allowing network access",
                "priority": "medium",
                "category": "access_control",
                "estimated_effort": "low",
            })

        return enhanced
    
    @staticmethod
    def evaluate_defense_action(
        action: str,
        context: dict,
    ) -> dict:
        """Evaluate a proposed defense action."""
        evaluation = {
            "action": action,
            "feasible": True,
            "risk_of_side_effects": "low",
            "requires_approval": False,
            "expected_impact": "positive",
        }
        
        # Context-dependent checks
        if action == "isolate_device":
            if context.get("device_type") == "gateway":
                evaluation["feasible"] = False
                evaluation["reason"] = "Cannot isolate gateway device"
            elif context.get("is_critical infrastructure"):
                evaluation["requires_approval"] = True
        
        elif action == "key_rotation":
            if not context.get("has_key_manager"):
                evaluation["feasible"] = False
                evaluation["reason"] = "Key manager not available"
        
        return evaluation


# ---------------------------------------------------------------------------
# Incidents and alerting
# ---------------------------------------------------------------------------

class Incident:
    """Represents a security incident with correlated events."""
    
    def __init__(self, incident_id: str, title: str, severity: str):
        self.incident_id = incident_id
        self.title = title
        self.severity = severity
        self.events: List[SecurityEvent] = []
        self.detected_at = utcnow()
        self.resolved_at: Optional[datetime] = None
        self.assigned_to: Optional[str] = None
        self.defense_actions: List[dict] = []
        self.risk_score = 0
        self.correlation_key: str = ""
    
    def add_event(self, event: SecurityEvent) -> None:
        """Add a security event to this incident."""
        self.events.append(event)
        self.risk_score += (
            RISK_SCORES.get(event.event_type, 5)
            * (2 if event.severity in ("high", "critical") else 1)
        )
    
    def add_defense_action(self, action: dict) -> None:
        """Add a recommended defense action."""
        self.defense_actions.append(action)
    
    def is_critical(self) -> bool:
        """Check if incident has reached critical risk level."""
        return self.risk_score >= CRITICAL_THRESHOLD
    
    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "event_count": len(self.events),
            "detected_at": self.detected_at.isoformat(),
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
            "assigned_to": self.assigned_to,
            "correlation_key": self.correlation_key,
            "defense_actions": self.defense_actions,
        }


class IncidentManager:
    """Manages security incidents and alerting."""
    
    def __init__(self):
        self.incidents: Dict[str, Incident] = {}
        self.active_incidents: Set[str] = set()
    
    def create_incident(
        self,
        title: str,
        severity: str,
        initial_event: SecurityEvent,
    ) -> Incident:
        """Create a new security incident."""
        incident_id = f"inc-{int(time.time())}-{len(self.incidents)}"
        incident = Incident(incident_id, title, severity)
        incident.add_event(initial_event)
        self.incidents[incident_id] = incident
        self.active_incidents.add(incident_id)
        
        logger.warning(
            "New security incident created: %s (ID: %s, severity: %s)",
            title,
            incident_id,
            severity,
        )
        return incident
    
    def resolve_incident(self, incident_id: str) -> Optional[Incident]:
        """Mark an incident as resolved."""
        incident = self.incidents.get(incident_id)
        if incident:
            incident.resolved_at = utcnow()
            self.active_incidents.discard(incident_id)
            logger.info(
                "Security incident resolved: %s (ID: %s)",
                incident.title,
                incident_id,
            )
        return incident
    
    def get_active_incidents(self) -> List[dict]:
        """Get all active incidents summarized."""
        summaries = []
        for incident_id in self.active_incidents:
            incident = self.incidents[incident_id]
            summaries.append({
                "incident_id": incident.incident_id,
                "title": incident.title,
                "severity": incident.severity,
                "risk_score": incident.risk_score,
                "event_count": len(incident.events),
                "detected_at": incident.detected_at.isoformat(),
            })
        return summaries
    
    def find_active_by_correlation(self, correlation_key: str) -> Optional[Incident]:
        for incident_id in self.active_incidents:
            incident = self.incidents.get(incident_id)
            if incident is not None and incident.correlation_key == correlation_key:
                return incident
        return None

    def attach_event(self, incident_id: str, event: SecurityEvent) -> Optional[dict]:
        incident = self.incidents.get(incident_id)
        if incident is None:
            return None
        incident.add_event(event)
        return incident.to_dict()

    def get_incident(self, incident_id: str) -> Optional[dict]:
        """Get detailed information about a specific incident."""
        incident = self.incidents.get(incident_id)
        if incident:
            return incident.to_dict()
        return None

    def assign_incident(self, incident_id: str, operator_id: str) -> Optional[dict]:
        """Assign an active incident to an operator."""
        incident = self.incidents.get(incident_id)
        if incident is None:
            return None
        incident.assigned_to = operator_id
        return incident.to_dict()


# ---------------------------------------------------------------------------
# Threat intelligence integration (stub)
# ---------------------------------------------------------------------------

class ThreatIntel:
    """Integration with external threat intelligence feeds."""
    
    @staticmethod
    def check_ip_reputation(ip_address: str) -> Optional[dict]:
        """Check IP address reputation against threat feeds.
        
        Stub implementation - would integrate with:
        - AlienVault OTX
        - AbuseIPDB
        - custom blacklists
        """
        # Placeholder - would make API calls in production
        return {
            "is_malicious": False,
            "confidence": 0.0,
            "categories": [],
            "last_checked": utcnow().isoformat(),
        }
    
    @staticmethod
    def check_domain_reputation(domain: str) -> Optional[dict]:
        """Check domain reputation against threat feeds.
        
        Stub implementation.
        """
        return {
            "is_malicious": False,
            "confidence": 0.0,
            "categories": [],
            "last_checked": utcnow().isoformat(),
        }


# ---------------------------------------------------------------------------
# Singleton instances
# ---------------------------------------------------------------------------

_threat_analyzer: Optional[ThreatAnalyzer] = None
_defense_engine: Optional[DefenseEngine] = None
_incident_manager: Optional[IncidentManager] = None


def get_threat_analyzer(db_session) -> ThreatAnalyzer:
    """Get or create a ThreatAnalyzer instance."""
    global _threat_analyzer
    if _threat_analyzer is None or _threat_analyzer.db != db_session:
        _threat_analyzer = ThreatAnalyzer(db_session)
    return _threat_analyzer


def get_defense_engine() -> DefenseEngine:
    """Get or create a DefenseEngine instance."""
    global _defense_engine
    if _defense_engine is None:
        _defense_engine = DefenseEngine()
    return _defense_engine


def get_incident_manager() -> IncidentManager:
    """Get or create an IncidentManager instance."""
    global _incident_manager
    if _incident_manager is None:
        _incident_manager = IncidentManager()
    return _incident_manager


# Convenience functions for API usage

def assess_device_threat(mac_address: str, db_session) -> dict:
    """Assess threat level for a device given its MAC address."""
    analyzer = get_threat_analyzer(db_session)
    return analyzer.assess_threat_level(mac_address)


def get_defense_recommendations(
    event_type: str,
    device_info: Optional[dict] = None,
) -> List[dict]:
    """Get defense recommendations for an event type."""
    engine = get_defense_engine()
    return engine.get_recommendations(event_type, device_info)


def create_security_incident(
    title: str,
    severity: str,
    initial_event: dict,
) -> dict:
    """Create a new in-memory security incident from event data."""
    manager = get_incident_manager()
    event_type = str(initial_event.get("event_type") or "security_incident")
    try:
        sev = Severity(str(severity).lower())
    except ValueError:
        sev = Severity.MEDIUM
    event = SecurityEvent(
        event_type=event_type,
        severity=sev,
        source="backend",
        title=title[:160],
        description="",
        data=dict(initial_event),
    )
    incident = manager.create_incident(title, sev.value, event)

    # Add recommendations based on event type
    recommendations = DEFENSE_RECOMMENDATIONS.get(event_type, [])
    for rec in recommendations:
        incident.add_defense_action({
            "action": rec,
            "priority": "medium",
            "category": "network_security",
        })

    return incident.to_dict()


INCIDENT_EVENT_TYPES = {
    "evil_twin_indicator",
    "ble_impersonation",
    "wep_network",
    "mac_spoofing",
    "unauthorized_device",
    "suspicious_ap",
    "deauth_event",
}


def register_event_for_incident(event: SecurityEvent) -> Optional[dict]:
    """Correlate an emitted SecurityEvent into the incident manager.

    High/critical events and known wireless risk indicators open an incident
    (or attach to an existing active incident for the same target). Lower
    severity informational events are left as standalone events so the incident
    queue reflects genuine risk. All data originates from persisted events.
    """
    severity_value = str(getattr(event.severity, "value", event.severity) or "").lower()
    event_type = str(event.event_type or "")
    if severity_value not in ("high", "critical") and event_type not in INCIDENT_EVENT_TYPES:
        return None
    data = dict(event.data or {})
    target = (
        data.get("bssid")
        or data.get("address")
        or data.get("mac_address")
        or data.get("ssid")
        or data.get("sensor_device_id")
        or ""
    )
    correlation_key = f"{event_type}:{str(target).lower()}"
    manager = get_incident_manager()
    existing = manager.find_active_by_correlation(correlation_key)
    if existing is not None:
        return manager.attach_event(existing.incident_id, event)

    try:
        sev = Severity(severity_value)
    except ValueError:
        sev = Severity.MEDIUM
    incident = manager.create_incident(event.title or event_type, sev.value, event)
    incident.correlation_key = correlation_key
    for rec in DEFENSE_RECOMMENDATIONS.get(event_type, DEFAULT_RECOMMENDATIONS):
        incident.add_defense_action({
            "action": rec,
            "priority": "high" if severity_value in ("high", "critical") else "medium",
            "category": "network_security",
        })
    return incident.to_dict()


def get_active_incidents_summary() -> List[dict]:
    """Get summary of all active security incidents."""
    manager = get_incident_manager()
    return manager.get_active_incidents()


def check_ip_threat(ip_address: str) -> Optional[dict]:
    """Check IP address against threat intelligence."""
    return ThreatIntel.check_ip_reputation(ip_address)