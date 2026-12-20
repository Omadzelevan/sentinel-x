"""Passive Wi-Fi and BLE telemetry analysis.

The ESP32-S3 is a passive sensor: it reports observed access points and BLE
advertisements. This module correlates those observations over time and turns
genuinely suspicious patterns into security alerts. It never claims to decrypt
traffic or to prove an attack; alerts describe indicators only.

Rules implemented (all derived exclusively from reported observations):
- open / WEP networks  -> ``open_network`` / ``wep_network``
- same SSID seen with a new BSSID (especially if one is open) -> ``evil_twin_indicator``
- same BSSID changing channel between scans -> ``channel_change``
- BLE address advertising a different name, or one name on multiple addresses
  -> ``ble_impersonation``
"""

from __future__ import annotations

import logging
import time
from typing import Any

from app.models import Severity

logger = logging.getLogger("sentinel.wireless")

MAX_TRACKED_APS = 4096
MAX_TRACKED_BLE = 8192


class WirelessAnalyzer:
    """Stateful, in-memory analyzer for one or more ESP32 sensor devices."""

    def __init__(self, alert_cooldown_seconds: float = 900.0) -> None:
        self.alert_cooldown_seconds = alert_cooldown_seconds
        self._aps: dict[str, dict[str, dict[str, Any]]] = {}
        self._ssids: dict[str, dict[str, set[str]]] = {}
        self._ble_devices: dict[str, dict[str, dict[str, Any]]] = {}
        self._ble_names: dict[str, dict[str, set[str]]] = {}
        self._alert_times: dict[tuple[str, str, str], float] = {}

    def reset(self) -> None:
        self._aps.clear()
        self._ssids.clear()
        self._ble_devices.clear()
        self._ble_names.clear()
        self._alert_times.clear()

    def _allow_alert(self, device_id: str, event_type: str, dedupe_key: str) -> bool:
        now = time.monotonic()
        key = (device_id, event_type, dedupe_key)
        last = self._alert_times.get(key)
        if last is not None and now - last < self.alert_cooldown_seconds:
            return False
        self._alert_times[key] = now
        return True

    def analyze(
        self, device_id: str, wifi: list[dict[str, Any]], ble: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        alerts.extend(self._analyze_wifi(device_id, wifi))
        alerts.extend(self._analyze_ble(device_id, ble))
        return alerts

    # ------------------------------------------------------------------ Wi-Fi
    def _analyze_wifi(self, device_id: str, wifi: list[dict[str, Any]]) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        previous = self._aps.setdefault(device_id, {})
        ssid_map = self._ssids.setdefault(device_id, {})
        if len(previous) > MAX_TRACKED_APS:
            previous.clear()
        if len(ssid_map) > MAX_TRACKED_APS:
            ssid_map.clear()

        current: dict[str, dict[str, Any]] = {}
        open_ssids: set[str] = set()
        for raw in wifi[:128]:
            if not isinstance(raw, dict):
                continue
            bssid = str(raw.get("bssid") or "").strip().lower()[:32]
            if not bssid:
                continue
            ssid = str(raw.get("ssid") or "").strip()[:64]
            auth = str(raw.get("auth") or "unknown").strip().lower()[:24]
            hidden = bool(raw.get("hidden", False)) or not ssid
            channel = raw.get("channel") if isinstance(raw.get("channel"), int) else None
            rssi = raw.get("rssi") if isinstance(raw.get("rssi"), (int, float)) else None
            entry = {
                "ssid": ssid,
                "bssid": bssid,
                "auth": auth,
                "channel": channel,
                "rssi": rssi,
                "hidden": hidden,
            }
            current[bssid] = entry
            if auth == "open":
                open_ssids.add(ssid)

            if auth == "open" and self._allow_alert(device_id, "open_network", bssid):
                alerts.append(
                    {
                        "event_type": "open_network",
                        "severity": Severity.LOW,
                        "title": f"Open Wi-Fi network detected: {ssid or '(hidden)'}",
                        "description": (
                            f"Access point {bssid} on channel {channel} advertises no encryption "
                            "as observed passively by the ESP32 sensor."
                        ),
                        "data": {"ssid": ssid, "bssid": bssid, "auth": auth, "channel": channel, "rssi": rssi},
                    }
                )
            elif auth == "wep" and self._allow_alert(device_id, "wep_network", bssid):
                alerts.append(
                    {
                        "event_type": "wep_network",
                        "severity": Severity.MEDIUM,
                        "title": f"WEP network detected: {ssid or '(hidden)'}",
                        "description": (
                            f"Access point {bssid} uses obsolete WEP encryption; "
                            "recommend WPA2-AES or WPA3 configuration."
                        ),
                        "data": {"ssid": ssid, "bssid": bssid, "auth": auth, "channel": channel, "rssi": rssi},
                    }
                )

            old = previous.get(bssid)
            if (
                old is not None
                and old.get("channel") is not None
                and channel is not None
                and old["channel"] != channel
                and self._allow_alert(device_id, "channel_change", bssid)
            ):
                alerts.append(
                        {
                            "event_type": "channel_change",
                            "severity": Severity.LOW,
                            "title": f"Channel change observed for {ssid or bssid}",
                            "description": (
                                f"BSSID {bssid} moved from channel {old['channel']} to {channel}. "
                                "This can be benign auto-channel switching or an AP configuration change."
                            ),
                            "data": {
                                "ssid": ssid,
                                "bssid": bssid,
                                "previous_channel": old["channel"],
                                "channel": channel,
                            },
                        }
                    )

            if not hidden:
                known = ssid_map.setdefault(ssid, set())
                if bssid not in known and known:
                    known_bssids = sorted(known | {bssid})
                    if self._allow_alert(device_id, "evil_twin_indicator", f"{ssid}:{bssid}"):
                        open_variant = ssid in open_ssids or any(
                            current.get(b, previous.get(b, {})).get("auth") == "open"
                            for b in known_bssids
                        )
                        alerts.append(
                            {
                                "event_type": "evil_twin_indicator",
                                "severity": Severity.HIGH if open_variant else Severity.MEDIUM,
                                "title": f"Possible evil twin: SSID '{ssid}' advertised by multiple BSSIDs",
                                "description": (
                                    f"SSID '{ssid}' is now advertised by {bssid} in addition to "
                                    f"{', '.join(b for b in known_bssids if b != bssid)}. "
                                    + (
                                        "One of the access points is open while another is secured, "
                                        "which is a common evil-twin indicator."
                                        if open_variant
                                        else "Duplicate SSIDs with different BSSIDs warrant verification."
                                    )
                                ),
                                "data": {
                                    "ssid": ssid,
                                    "bssid": bssid,
                                    "bssids": known_bssids,
                                    "open_variant": open_variant,
                                    "auth": auth,
                                    "channel": channel,
                                },
                            }
                        )

        for bssid, entry in current.items():
            previous[bssid] = {**previous.get(bssid, {}), **entry}
        for ssid, bssids in ssid_map.items():
            for entry in current.values():
                if entry["ssid"] == ssid and not entry["hidden"]:
                    bssids.add(entry["bssid"])
        return alerts

    # -------------------------------------------------------------------- BLE
    def _analyze_ble(self, device_id: str, ble: list[dict[str, Any]]) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        known = self._ble_devices.setdefault(device_id, {})
        names = self._ble_names.setdefault(device_id, {})
        if len(known) > MAX_TRACKED_BLE:
            known.clear()
        if len(names) > MAX_TRACKED_BLE:
            names.clear()

        for raw in ble[:128]:
            if not isinstance(raw, dict):
                continue
            address = str(raw.get("address") or "").strip().upper()[:32]
            if not address:
                continue
            name = str(raw.get("name") or "").strip()[:64]
            rssi = raw.get("rssi") if isinstance(raw.get("rssi"), (int, float)) else None
            adv_type = str(raw.get("type") or "unknown")[:24]

            record = known.setdefault(address, {"names": set(), "first_seen": time.monotonic()})
            record["rssi"] = rssi
            record["type"] = adv_type
            if not name:
                continue

            if (
                record["names"]
                and name not in record["names"]
                and self._allow_alert(device_id, "ble_impersonation", f"rename:{address}")
            ):
                alerts.append(
                    {
                        "event_type": "ble_impersonation",
                        "severity": Severity.MEDIUM,
                        "title": f"BLE device {address} changed advertised name",
                        "description": (
                            f"BLE address {address} previously advertised "
                            f"'{sorted(record['names'])[0]}' and now advertises '{name}'. "
                            "A changing identity can indicate spoofing or reflashing."
                        ),
                        "data": {
                            "address": address,
                            "name": name,
                            "previous_names": sorted(record["names"]),
                            "rssi": rssi,
                            "advertisement_type": adv_type,
                        },
                    }
                )
            record["names"].add(name)

            addresses = names.setdefault(name, set())
            if (
                address not in addresses
                and addresses
                and self._allow_alert(device_id, "ble_impersonation", f"dupname:{name}")
            ):
                alerts.append(
                        {
                            "event_type": "ble_impersonation",
                            "severity": Severity.MEDIUM,
                            "title": f"Duplicate BLE identity '{name}' on multiple addresses",
                            "description": (
                                f"The BLE name '{name}' is advertised by {address} as well as "
                                f"{', '.join(sorted(a for a in addresses if a != address))}. "
                                "Impersonation indicators require verification."
                            ),
                            "data": {
                                "address": address,
                                "name": name,
                                "addresses": sorted(addresses | {address}),
                                "rssi": rssi,
                                "advertisement_type": adv_type,
                            },
                        }
                    )
            addresses.add(address)
        return alerts


_analyzer = WirelessAnalyzer()


def get_wireless_analyzer() -> WirelessAnalyzer:
    return _analyzer
