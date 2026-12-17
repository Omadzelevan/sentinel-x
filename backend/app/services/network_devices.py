"""Persistence for LAN host observations (ARP / discovery results)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from sqlalchemy import select

from app.models import NetworkDevice
from app.models.base import utcnow

_MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.IGNORECASE)


def normalise_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    candidate = mac.strip().replace("-", ":").lower()
    if not _MAC_RE.match(candidate):
        return None
    return candidate


def classify_device(hostname: str | None, vendor: str | None, is_gateway: bool = False) -> str:
    if is_gateway:
        return "gateway"
    haystack = f"{hostname or ''} {vendor or ''}".lower()
    for kind, keywords in (
        ("phone", ("apple", "samsung", "xiaomi", "oneplus", "android", "iphone")),
        ("printer", ("printer", "hewlett", "canon", "epson", "brother")),
        ("camera", ("camera", "hikvision", "dahua", "axis")),
        ("espressif", ("espressif", "esp32")),
        ("virtual", ("virtualbox", "vmware", "qemu", "hyper-v")),
    ):
        if any(k in haystack for k in keywords):
            return kind
    return "unknown"


def ingest_arp_entries(db, entries: list[dict[str, Any]], *, device_id: str | None = None) -> list[NetworkDevice]:
    """Upsert (ip, mac) observations and return the rows touched.

    If an IP is seen with a new MAC, a new row is created (history is kept so
    the dashboard can show the change); callers detect the anomaly by comparing
    with the most recent MAC for that IP.
    """
    touched: list[NetworkDevice] = []
    now = utcnow()
    for entry in entries[:2048]:
        ip = str(entry.get("ip", "")).strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        mac = normalise_mac(entry.get("mac"))
        existing = db.scalar(
            select(NetworkDevice).where(
                NetworkDevice.ip_address == ip,
                NetworkDevice.mac_address == mac if mac else NetworkDevice.mac_address.is_(None),
            )
        )
        if existing is not None:
            existing.last_seen_at = now
            if entry.get("hostname"):
                existing.hostname = str(entry["hostname"])[:128]
            if entry.get("vendor"):
                existing.vendor = str(entry["vendor"])[:96]
            if device_id:
                existing.device_id = device_id
            touched.append(existing)
            continue
        row = NetworkDevice(
            ip_address=ip,
            mac_address=mac,
            hostname=(str(entry["hostname"])[:128] if entry.get("hostname") else None),
            vendor=(str(entry["vendor"])[:96] if entry.get("vendor") else None),
            device_type=classify_device(entry.get("hostname"), entry.get("vendor"), bool(entry.get("is_gateway"))),
            subnet=(str(entry["subnet"])[:64] if entry.get("subnet") else None),
            device_id=device_id,
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(row)
        touched.append(row)
    db.flush()
    return touched
