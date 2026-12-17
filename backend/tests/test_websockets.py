from __future__ import annotations

import json
import threading

import pytest
from starlette.websockets import WebSocketDisconnect

from tests.conftest import recv_until, register_device


def sample_stats(cpu: float = 12.5) -> dict:
    return {
        "cpu_percent": cpu,
        "cpu_per_core": [10.0, 15.0],
        "memory": {"total": 16_000, "available": 6_000, "used": 10_000, "percent": 62.5},
        "disks": [{"device": "C:\\", "mountpoint": "C:\\", "fstype": "NTFS", "total": 500, "used": 250, "percent": 50.0}],
        "network": {"bytes_sent": 1000, "bytes_recv": 2000, "packets_sent": 10, "packets_recv": 20, "connections": 3, "sent_bps": 12.0, "recv_bps": 34.0},
        "os": {"system": "Windows", "release": "11", "version": "10.0.26100", "machine": "AMD64", "hostname": "LAB-PC", "boot_time": 1.0, "uptime_seconds": 3600.0},
        "process_count": 142,
    }


def _ticket(client, admin_headers) -> str:
    response = client.post("/api/auth/ws-ticket", headers=admin_headers)
    assert response.status_code == 200
    return response.json()["ticket"]


def _dashboard(client, admin_headers):
    return client.websocket_connect(f"/ws/dashboard?ticket={_ticket(client, admin_headers)}")


def test_agent_socket_rejects_bad_credentials(client, admin_headers):
    created = register_device(client, admin_headers)
    for headers in ({}, {"X-Agent-Key": "sxk_000000000000_invalid"}, {"X-Agent-Key": "nonsense"}):
        with pytest.raises(Exception):
            with client.websocket_connect("/ws/agent", headers=headers):
                pass
    # The valid key still works after failed attempts
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        assert json.loads(ws.receive_text())["type"] == "hello.ack"


def test_esp32_key_and_agent_key_are_not_interchangeable(client, admin_headers):
    agent = register_device(client, admin_headers, name="Agent host", kind="agent")
    esp = register_device(client, admin_headers, name="Handheld", kind="esp32")
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/device", headers={"X-Device-Key": agent["api_key"]}):
            pass
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": esp["api_key"]}):
            pass


def test_agent_connect_presence_hello_and_disconnect(client, admin_headers, app):
    created = register_device(client, admin_headers)
    device_id = created["device"]["device_id"]
    agent_id = created["agent_id"]

    with _dashboard(client, admin_headers) as dash:
        hello = json.loads(dash.receive_text())
        assert hello["type"] == "hello.ack"
        assert hello["data"]["role"] == "admin"

        with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
            ack = json.loads(ws.receive_text())
            assert ack["type"] == "hello.ack"
            assert ack["data"]["agent_id"] == agent_id
            assert ack["data"]["device_id"] == device_id

            ws.send_json(
                {
                    "type": "hello",
                    "data": {
                        "hostname": "LAB-PC",
                        "os_name": "Windows",
                        "os_version": "11",
                        "architecture": "AMD64",
                        "agent_version": "0.3.0",
                        "capabilities": ["system", "processes", "screen"],
                        "consent_required": True,
                    },
                }
            )

            online = recv_until(dash, "presence")
            assert online["data"]["status"] == "online"
            assert online["data"]["device_id"] == device_id

            connected_event = recv_until(dash, "security.event")
            assert connected_event["data"]["event_type"] == "agent.connected"

            updated = recv_until(dash, "agent.updated")
            assert updated["data"]["hostname"] == "LAB-PC"
            assert "screen" in updated["data"]["capabilities"]

            device = client.get(f"/api/devices/{device_id}", headers=admin_headers).json()
            assert device["status"] == "online"
            assert device["agent"]["hostname"] == "LAB-PC"
            assert device["agent"]["agent_version"] == "0.3.0"
            assert device["agent"]["capabilities"] == ["processes", "screen", "system"]

        # Socket closed -> dashboard sees offline presence and a disconnect event.
        offline = recv_until(dash, "presence")
        while offline["data"]["status"] != "offline":
            offline = recv_until(dash, "presence")
        assert offline["data"]["device_id"] == device_id

        device = client.get(f"/api/devices/{device_id}", headers=admin_headers).json()
        assert device["status"] == "offline"


def test_revoked_key_disconnects_live_agent(client, admin_headers):
    created = register_device(client, admin_headers)
    device_id = created["device"]["device_id"]
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        assert json.loads(ws.receive_text())["type"] == "hello.ack"
        rotated = client.post(f"/api/devices/{device_id}/rotate-key", headers=admin_headers)
        assert rotated.status_code == 200
        with pytest.raises(WebSocketDisconnect):
            ws.receive_text()
        new_key = rotated.json()["api_key"]
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": new_key}) as ws:
        assert json.loads(ws.receive_text())["type"] == "hello.ack"


def test_agent_telemetry_is_persisted_and_broadcast(client, admin_headers):
    created = register_device(client, admin_headers)
    agent_id = created["agent_id"]
    with _dashboard(client, admin_headers) as dash:
        json.loads(dash.receive_text())  # hello.ack
        with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
            json.loads(ws.receive_text())
            ws.send_json({"type": "telemetry", "data": {"stats": sample_stats(33.0)}})
            telemetry = recv_until(dash, "agent.telemetry")
            assert telemetry["data"]["agent_id"] == agent_id
            assert telemetry["data"]["stats"]["cpu_percent"] == 33.0

    history = client.get("/api/monitor/history", params={"agent_id": agent_id}, headers=admin_headers)
    assert history.status_code == 200
    points = history.json()
    assert len(points) == 1
    assert points[0]["cpu_percent"] == 33.0
    assert points[0]["memory_percent"] == 62.5
    assert points[0]["disk_percent"] == 50.0


def test_agent_rejects_malformed_telemetry_without_dropping_connection(client, admin_headers):
    created = register_device(client, admin_headers)
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())
        ws.send_json({"type": "telemetry", "data": {"stats": {"cpu_percent": "not-a-number"}}})
        error = recv_until(ws, "error")
        assert error["data"]["code"] == "invalid_payload"
        ws.send_json({"type": "nonsense"})
        assert recv_until(ws, "error")["data"]["code"] == "unknown_type"
        ws.send_json({"type": "ping"})
        assert recv_until(ws, "pong")["type"] == "pong"


def test_agent_event_creates_security_event(client, admin_headers):
    created = register_device(client, admin_headers)
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())
        ws.send_json(
            {
                "type": "event",
                "data": {
                    "event_type": "arp.change",
                    "severity": "high",
                    "title": "ARP mapping changed for 192.168.56.20",
                    "description": "Previously aa:bb:cc:dd:ee:ff",
                    "data": {"ip": "192.168.56.20", "old_mac": "aa:bb:cc:dd:ee:ff", "new_mac": "11:22:33:44:55:66"},
                },
            }
        )
        ws.send_json(
            {
                "type": "event",
                "data": {"event_type": "custom.note", "severity": "bogus", "title": "Odd severity"},
            }
        )
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong")  # barrier: both events processed before disconnect

    events = client.get("/api/security/events", params={"event_type": "arp.change"}, headers=admin_headers).json()
    assert events["total"] == 1
    event = events["items"][0]
    assert event["severity"] == "high"
    assert event["source"] == "agent"
    assert event["agent_id"] == created["agent_id"]
    assert event["data"]["new_mac"] == "11:22:33:44:55:66"

    odd = client.get("/api/security/events", params={"event_type": "custom.note"}, headers=admin_headers).json()
    assert odd["items"][0]["severity"] == "info"


def test_monitor_rpc_roundtrip(client, admin_headers):
    created = register_device(client, admin_headers)
    result: dict = {}

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())

        def call_api():
            result["response"] = client.get("/api/monitor/system", headers=admin_headers)

        worker = threading.Thread(target=call_api)
        worker.start()
        request = recv_until(ws, "rpc.request")
        assert request["data"]["method"] == "system.stats"
        ws.send_json(
            {"id": request["id"], "type": "rpc.response", "data": {"ok": True, "result": sample_stats(48.0)}}
        )
        worker.join(timeout=15)

    assert "response" in result, "REST call did not complete"
    assert result["response"].status_code == 200, result["response"].text
    body = result["response"].json()
    assert body["cpu_percent"] == 48.0
    assert body["process_count"] == 142
    assert body["os"]["hostname"] == "LAB-PC"


def test_monitor_rpc_error_is_propagated(client, admin_headers):
    created = register_device(client, admin_headers)
    result: dict = {}

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())

        def call_api():
            result["response"] = client.get("/api/monitor/processes", headers=admin_headers)

        worker = threading.Thread(target=call_api)
        worker.start()
        request = recv_until(ws, "rpc.request")
        assert request["data"]["method"] == "process.list"
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": False, "error": {"code": "access_denied", "message": "Consent withdrawn"}},
            }
        )
        worker.join(timeout=15)

    assert result["response"].status_code == 502
    assert result["response"].json()["error"]["code"] == "access_denied"


def test_dashboard_ticket_is_single_use(client, admin_headers):
    ticket = _ticket(client, admin_headers)
    with client.websocket_connect(f"/ws/dashboard?ticket={ticket}") as dash:
        assert json.loads(dash.receive_text())["type"] == "hello.ack"
        dash.send_json({"type": "ping"})
        assert recv_until(dash, "pong")["type"] == "pong"
    with pytest.raises(Exception):
        with client.websocket_connect(f"/ws/dashboard?ticket={ticket}"):
            pass
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/dashboard?ticket=made-up-ticket"):
            pass
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/dashboard"):
            pass


def test_esp32_device_flow(client, admin_headers):
    created = register_device(client, admin_headers, name="Handheld-01", kind="esp32")
    device_id = created["device"]["device_id"]
    with _dashboard(client, admin_headers) as dash:
        json.loads(dash.receive_text())
        with client.websocket_connect("/ws/device", headers={"X-Device-Key": created["api_key"]}) as ws:
            ack = json.loads(ws.receive_text())
            assert ack["type"] == "hello.ack"
            assert ack["data"]["device_id"] == device_id
            ws.send_json(
                {
                    "type": "hello",
                    "data": {"firmware_version": "0.5.0", "platform": "esp32s3", "board": "none", "capabilities": ["wifi_scan", "ble_scan"]},
                }
            )
            ws.send_json(
                {
                    "type": "telemetry",
                    "data": {
                        "wifi": [
                            {"ssid": "LabNet", "bssid": "aa:bb:cc:dd:ee:ff", "rssi": -47, "channel": 6, "auth": "WPA2_PSK"},
                            {"ssid": "<script>", "bssid": "11:22:33:44:55:66", "rssi": -80, "channel": 11, "auth": "OPEN", "hidden": False},
                        ],
                        "ble": [{"address": "c0:ff:ee:00:00:01", "name": "Mi Band", "rssi": -62, "address_type": "random", "type": "wearable"}],
                        "status": {"battery_percent": 87, "rssi": -51, "connected_ssid": "LabNet", "ip": "192.168.56.42"},
                    },
                }
            )
            telemetry = recv_until(dash, "device.telemetry")
            assert telemetry["data"]["device_id"] == device_id
            assert len(telemetry["data"]["wifi"]) == 2
            assert telemetry["data"]["wifi"][0]["ssid"] == "LabNet"
            assert telemetry["data"]["status"]["battery_percent"] == 87

            ws.send_json(
                {
                    "type": "event",
                    "data": {"event_type": "ble.unknown_device", "severity": "low", "title": "New BLE device observed"},
                }
            )
            ws.send_json({"type": "ping"})
            recv_until(ws, "pong")

    device = client.get(f"/api/devices/{device_id}", headers=admin_headers).json()
    assert device["firmware_version"] == "0.5.0"
    assert device["platform"] == "esp32s3"
    assert device["attributes"]["wifi_count"] == 2
    assert device["attributes"]["ble_count"] == 1
    events = client.get("/api/security/events", params={"event_type": "ble.unknown_device"}, headers=admin_headers).json()
    assert events["total"] == 1
    assert events["items"][0]["source"] == "device"
    assert events["items"][0]["severity"] == "low"


def test_arp_update_ingests_network_devices(client, admin_headers):
    created = register_device(client, admin_headers)
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())
        ws.send_json(
            {
                "type": "arp.update",
                "data": {
                    "entries": [
                        {"ip": "192.168.56.1", "mac": "0A-00-27-00-00-01", "vendor": "VirtualBox", "is_gateway": True},
                        {"ip": "192.168.56.20", "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Espressif Inc."},
                        {"ip": "not-an-ip", "mac": "zz:zz"},
                    ]
                },
            }
        )
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong")

    devices = client.get("/api/security/network-devices", headers=admin_headers).json()
    assert len(devices) == 2
    by_ip = {d["ip_address"]: d for d in devices}
    assert by_ip["192.168.56.1"]["mac_address"] == "0a:00:27:00:00:01"
    assert by_ip["192.168.56.1"]["device_type"] == "gateway"
    assert by_ip["192.168.56.20"]["device_type"] == "espressif"
