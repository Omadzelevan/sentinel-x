from __future__ import annotations

import json
import threading

import pytest
from starlette.websockets import WebSocketDisconnect

from app.models import Severity
from app.services.threat_detection import get_incident_manager
from app.services.wireless import WirelessAnalyzer
from tests.conftest import recv_until, register_device


def _call_in_thread(fn):
    box: dict = {}

    def runner():
        try:
            box["response"] = fn()
        except Exception as exc:  # pragma: no cover - surfaced by caller
            box["error"] = exc

    thread = threading.Thread(target=runner)
    thread.start()
    return thread, box


def _reset_incidents() -> None:
    manager = get_incident_manager()
    manager.incidents.clear()
    manager.active_incidents.clear()


def test_wireless_analyzer_detects_open_evil_twin_channel_change_and_ble_impersonation():
    analyzer = WirelessAnalyzer(alert_cooldown_seconds=900)
    first = [
        {"ssid": "CorpNet", "bssid": "aa:bb:cc:dd:ee:01", "auth": "wpa2", "channel": 6, "rssi": -50}
    ]
    assert analyzer.analyze("sensor-1", first, []) == []

    second = [
        {"ssid": "CorpNet", "bssid": "aa:bb:cc:dd:ee:01", "auth": "wpa2", "channel": 11, "rssi": -52},
        {"ssid": "CorpNet", "bssid": "aa:bb:cc:dd:ee:02", "auth": "open", "channel": 1, "rssi": -70},
    ]
    alerts = analyzer.analyze("sensor-1", second, [])
    kinds = [alert["event_type"] for alert in alerts]
    assert "open_network" in kinds
    assert "evil_twin_indicator" in kinds
    assert "channel_change" in kinds
    evil = next(alert for alert in alerts if alert["event_type"] == "evil_twin_indicator")
    assert evil["severity"] == Severity.HIGH
    assert evil["data"]["open_variant"] is True

    # Same telemetry in the cooldown window must not duplicate alerts.
    assert analyzer.analyze("sensor-1", second, []) == []

    ble_alerts = analyzer.analyze(
        "sensor-1",
        second,
        [
            {"address": "11:22:33:44:55:66", "name": "SmartWatch", "rssi": -60},
            {"address": "11:22:33:44:55:77", "name": "SmartWatch", "rssi": -65},
        ],
    )
    kinds = [alert["event_type"] for alert in ble_alerts]
    assert "ble_impersonation" in kinds
    dup = next(alert for alert in ble_alerts if alert["event_type"] == "ble_impersonation")
    assert dup["data"]["name"] == "SmartWatch"
    assert sorted(dup["data"]["addresses"]) == ["11:22:33:44:55:66", "11:22:33:44:55:77"]

    renamed = analyzer.analyze(
        "sensor-1",
        second,
        [{"address": "11:22:33:44:55:66", "name": "NotAWatch", "rssi": -61}],
    )
    assert [alert["event_type"] for alert in renamed] == ["ble_impersonation"]
    assert renamed[0]["data"]["previous_names"] == ["SmartWatch"]

    wep = analyzer.analyze(
        "sensor-2",
        [{"ssid": "OldNet", "bssid": "aa:bb:cc:dd:ee:99", "auth": "wep", "channel": 3}],
        [],
    )
    assert [alert["event_type"] for alert in wep] == ["wep_network"]


def test_esp32_telemetry_creates_wireless_events_incidents_and_config_rpc(client, admin_headers):
    _reset_incidents()
    created = register_device(client, admin_headers, name="Sensor S3", kind="esp32")
    device_id = created["device"]["device_id"]
    with client.websocket_connect("/ws/device", headers={"X-Device-Key": created["api_key"]}) as ws:
        assert json.loads(ws.receive_text())["type"] == "hello.ack"
        ws.send_json(
            {
                "type": "telemetry",
                "data": {
                    "wifi": [
                        {"ssid": "Lab", "bssid": "aa:bb:cc:00:00:01", "rssi": -40, "channel": 6, "auth": "wpa2", "hidden": False}
                    ],
                    "ble": [{"address": "11:22:33:44:55:66", "name": "Sensor", "rssi": -50, "address_type": "random", "type": "advertisement"}],
                    "status": {"rssi": -40, "ip": "192.168.1.50", "wifi_count": 1, "ble_count": 1},
                },
            }
        )
        # Second scan: same SSID appears on a new open BSSID -> open_network + evil_twin_indicator.
        ws.send_json(
            {
                "type": "telemetry",
                "data": {
                    "wifi": [
                        {"ssid": "Lab", "bssid": "aa:bb:cc:00:00:01", "rssi": -40, "channel": 6, "auth": "wpa2", "hidden": False},
                        {"ssid": "Lab", "bssid": "aa:bb:cc:00:00:02", "rssi": -55, "channel": 11, "auth": "open", "hidden": False},
                    ],
                    "ble": [],
                    "status": {"wifi_count": 2, "ble_count": 0},
                },
            }
        )

        # Remote configuration update is delivered as a config.update frame.
        worker, box = _call_in_thread(
            lambda: client.post(
                f"/api/device/{device_id}/config",
                json={"config": {"telemetry_interval_s": 30}, "force": False},
                headers=admin_headers,
            )
        )
        frame = recv_until(ws, "config.update")
        assert frame["data"]["config"] == {"telemetry_interval_s": 30}
        ws.send_json({"type": "config.ack", "data": {"applied": True, "telemetry_interval_s": 30}})
        worker.join(timeout=10)
        assert box["response"].status_code == 200

        # Signed OTA manifest relay and validation.
        bad = client.post(
            f"/api/device/{device_id}/ota",
            json={"url": "http://insecure.example/fw.bin", "sha256": "a" * 64, "signature": "b" * 64},
            headers=admin_headers,
        )
        assert bad.status_code == 400
        worker, box = _call_in_thread(
            lambda: client.post(
                f"/api/device/{device_id}/ota",
                json={
                    "url": "https://ota.example/fw.bin",
                    "sha256": "a" * 64,
                    "signature": "b" * 128,
                },
                headers=admin_headers,
            )
        )
        ota = recv_until(ws, "ota.update")
        assert ota["data"]["sha256"] == "a" * 64
        assert ota["data"]["url"] == "https://ota.example/fw.bin"
        worker.join(timeout=10)
        assert box["response"].status_code == 200

    events = client.get(
        "/api/security/events", params={"event_type": "evil_twin_indicator"}, headers=admin_headers
    ).json()
    assert events["total"] == 1
    assert events["items"][0]["severity"] == "high"
    assert events["items"][0]["data"]["ssid"] == "Lab"
    open_events = client.get(
        "/api/security/events", params={"event_type": "open_network"}, headers=admin_headers
    ).json()
    assert open_events["total"] == 1

    incidents = client.get("/api/security/threat/incidents/active", headers=admin_headers).json()
    assert any(item["title"].startswith("Possible evil twin") for item in incidents)
    evil_incident = next(item for item in incidents if "evil twin" in item["title"])
    assert evil_incident["risk_score"] >= 20

    detail = client.get(
        f"/api/security/threat/incident/{evil_incident['incident_id']}", headers=admin_headers
    ).json()
    assert detail["correlation_key"] == "evil_twin_indicator:aa:bb:cc:00:00:02"
    assert detail["defense_actions"], "expected defense recommendations on the incident"

    summary = client.get("/api/security/threat/summary", headers=admin_headers).json()
    assert summary["active_incidents"] >= 1
    assert summary["recent_events_24h"] >= 2
    assert summary["devices_at_risk"] >= 1

    resolved = client.post(
        f"/api/security/threat/resolve/{evil_incident['incident_id']}", headers=admin_headers
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"

    device = client.get(f"/api/devices/{device_id}", headers=admin_headers).json()
    assert device["attributes"]["wifi_count"] == 2
    overview = client.get("/api/overview", headers=admin_headers).json()
    assert overview["wifi_networks_detected"] == 2
    assert overview["ble_devices_detected"] == 0


def test_agent_service_rpc_control_and_audit(client, admin_headers, operator_headers, viewer_headers):
    created = register_device(client, admin_headers)
    agent_id = created["agent_id"]

    # Offline / unknown agent and invalid action error paths.
    invalid = client.post(f"/api/agents/{agent_id}/service/explode", headers=operator_headers)
    assert invalid.status_code == 400
    assert invalid.json()["error"]["code"] == "invalid_service_action"
    assert client.post(f"/api/agents/{agent_id}/service/status", headers=viewer_headers).status_code == 403
    offline = client.post(f"/api/agents/{agent_id}/service/status", headers=operator_headers)
    assert offline.status_code == 503

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        assert json.loads(ws.receive_text())["type"] == "hello.ack"

        worker, box = _call_in_thread(
            lambda: client.post(
                f"/api/agents/{agent_id}/service/status", headers=operator_headers
            )
        )
        request = recv_until(ws, "rpc.request")
        assert request["data"]["method"] == "service.status"
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"status": "running", "start_type": "automatic"}},
            }
        )
        worker.join(timeout=15)
        response = box["response"]
        assert response.status_code == 200
        assert response.json()["result"]["status"] == "running"

        worker, box = _call_in_thread(
            lambda: client.post(
                f"/api/agents/{agent_id}/service/restart", headers=operator_headers
            )
        )
        request = recv_until(ws, "rpc.request")
        assert request["data"]["method"] == "service.restart"
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"scheduled": True, "action": "restart"}},
            }
        )
        worker.join(timeout=15)
        response = box["response"]
        assert response.status_code == 200
        assert response.json()["result"]["scheduled"] is True

        # Agent-side error is surfaced as a 502 envelope.
        worker, box = _call_in_thread(
            lambda: client.post(
                f"/api/agents/{agent_id}/service/disable", headers=operator_headers
            )
        )
        request = recv_until(ws, "rpc.request")
        assert request["data"]["method"] == "service.disable"
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": False, "error": {"code": "service_failed", "message": "access denied"}},
            }
        )
        worker.join(timeout=15)
        assert box["response"].status_code == 502
        assert box["response"].json()["error"]["code"] == "service_failed"

    audit = client.get("/api/audit", headers=admin_headers).json()["items"]
    actions = [item["action"] for item in audit]
    assert "agent.service.restart" in actions
    assert "agent.service.status" not in actions


def test_disable_enable_and_revoke_sessions(client, admin_headers):
    created = register_device(client, admin_headers)
    device_id = created["device"]["device_id"]

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        assert json.loads(ws.receive_text())["type"] == "hello.ack"

        revoked = client.post(f"/api/devices/{device_id}/revoke-sessions", headers=admin_headers)
        assert revoked.status_code == 200
        assert revoked.json()["disconnected"] is True
        with pytest.raises(WebSocketDisconnect):
            ws.receive_text()

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        assert json.loads(ws.receive_text())["type"] == "hello.ack"
        disabled = client.post(f"/api/devices/{device_id}/disable", headers=admin_headers)
        assert disabled.status_code == 200
        assert disabled.json()["status"] == "disabled"
        with pytest.raises(WebSocketDisconnect):
            ws.receive_text()

    with pytest.raises((WebSocketDisconnect, Exception)):
        with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as rejected:
            rejected.receive_text()

    enabled = client.post(f"/api/devices/{device_id}/enable", headers=admin_headers)
    assert enabled.status_code == 200
    assert enabled.json()["status"] == "offline"
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        assert json.loads(ws.receive_text())["type"] == "hello.ack"
