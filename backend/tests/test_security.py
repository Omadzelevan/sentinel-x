from __future__ import annotations

import json
import threading

from app.core.rate_limit import reset_all_limiters
from tests.conftest import recv_until, register_device

SCAN_RESULTS = {
    "results": [
        {
            "target": "127.0.0.1",
            "port": 22,
            "protocol": "tcp",
            "state": "open",
            "service": "ssh",
            "version": "OpenSSH 9.6",
            "risk": "low",
        },
        {
            "target": "127.0.0.1",
            "port": 80,
            "protocol": "tcp",
            "state": "open",
            "service": "http",
            "risk": "info",
        },
    ],
    "hosts_scanned": 1,
    "ports_scanned": 2,
    "duration_ms": 42,
}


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


def test_port_scan_roundtrip(client, admin_headers, operator_headers):
    created = register_device(client, admin_headers)

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())

        worker, box = _call_in_thread(
            lambda: client.post(
                "/api/security/scan",
                json={"kind": "port", "targets": ["127.0.0.1"], "ports": [80, 22]},
                headers=operator_headers,
            )
        )
        request = recv_until(ws, "rpc.request")
        assert request["data"]["method"] == "scan.port"
        params = request["data"]["params"]
        assert params["targets"] == ["127.0.0.1"]
        assert params["ports"] == [22, 80]

        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": SCAN_RESULTS},
            }
        )
        worker.join(timeout=15)

    assert "response" in box, box.get("error")
    response = box["response"]
    assert response.status_code == 201, response.text
    body = response.json()
    job = body["job"]
    assert job["kind"] == "port"
    assert job["status"] == "completed"
    assert job["targets"] == ["127.0.0.1"]
    assert job["ports"] == [22, 80]
    assert job["summary"]["findings"] == 2
    assert job["summary"]["by_risk"] == {"low": 1, "info": 1}
    assert job["summary"]["hosts_scanned"] == 1
    assert job["finished_at"] is not None

    results = body["results"]
    assert [(r["port"], r["service"], r["risk"]) for r in results] == [
        (22, "ssh", "low"),
        (80, "http", "info"),
    ]
    scan_id = job["scan_id"]

    fetched = client.get(f"/api/security/scans/{scan_id}", headers=operator_headers)
    assert fetched.status_code == 200
    assert len(fetched.json()["results"]) == 2

    listed = client.get("/api/security/scans", headers=operator_headers).json()
    assert [j["scan_id"] for j in listed] == [scan_id]

    events = client.get(
        "/api/security/events", params={"event_type": "scan.completed"}, headers=admin_headers
    ).json()
    assert events["total"] == 1
    assert events["items"][0]["severity"] == "low"
    assert events["items"][0]["data"]["scan_id"] == scan_id

    summary = client.get("/api/security/summary", headers=admin_headers).json()
    assert summary["scans_total"] == 1
    assert summary["scans_running"] == 0

    audit = client.get("/api/audit", headers=admin_headers).json()["items"]
    start_entry = next(item for item in audit if item["action"] == "security.scan.start")
    assert start_entry["details"]["hosts"] == 1
    assert start_entry["details"]["ports"] == 2
    assert start_entry["details"]["agent_id"] == created["agent_id"]


def test_scan_agent_error_marks_job_failed_and_keeps_rest(client, admin_headers, operator_headers):
    created = register_device(client, admin_headers)

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())

        worker, box = _call_in_thread(
            lambda: client.post(
                "/api/security/scan",
                json={"kind": "vuln", "targets": ["127.0.0.1"], "ports": [80]},
                headers=operator_headers,
            )
        )
        request = recv_until(ws, "rpc.request")
        assert request["data"]["method"] == "scan.vuln"
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": False, "error": {"code": "scan_refused", "message": "Target unreachable"}},
            }
        )
        worker.join(timeout=15)

        # The agent socket must remain usable after the failed scan.
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong")

    response = box["response"]
    assert response.status_code == 201
    body = response.json()
    assert body["job"]["status"] == "failed"
    assert body["job"]["error"] == "Target unreachable"
    assert body["results"] == []

    events = client.get(
        "/api/security/events", params={"event_type": "scan.failed"}, headers=admin_headers
    ).json()
    assert events["total"] == 1
    assert events["items"][0]["severity"] == "medium"


def test_scan_cooldown_enforced_per_user(client, admin_headers, operator_headers):
    client.app.state.settings.scan_min_interval_seconds = 60
    created = register_device(client, admin_headers)

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())

        worker, box = _call_in_thread(
            lambda: client.post(
                "/api/security/scan",
                json={"kind": "port", "targets": ["127.0.0.1"], "ports": [80]},
                headers=operator_headers,
            )
        )
        request = recv_until(ws, "rpc.request")
        ws.send_json(
            {"id": request["id"], "type": "rpc.response", "data": {"ok": True, "result": {"results": []}}}
        )
        worker.join(timeout=15)
        assert box["response"].status_code == 201

        second = client.post(
            "/api/security/scan",
            json={"kind": "port", "targets": ["127.0.0.1"], "ports": [80]},
            headers=operator_headers,
        )
        assert second.status_code == 429
        assert second.json()["error"]["code"] == "scan_cooldown"
        assert int(second.headers["Retry-After"]) > 0

        # Admin is a different user, so their bucket is unaffected. The agent is
        # connected but this test does not answer the admin's RPC, so the scan
        # times out and is recorded as a failed job.
        admin_scan = client.post(
            "/api/security/scan",
            json={"kind": "port", "targets": ["127.0.0.1"], "ports": [80]},
            headers=admin_headers,
        )
        assert admin_scan.status_code == 201
        assert admin_scan.json()["job"]["status"] == "failed"
        assert "did not answer" in admin_scan.json()["job"]["error"]


def test_scan_rate_limit_enforced(client, operator_headers):
    client.app.state.settings.rate_limit_enabled = True
    client.app.state.settings.scan_rate_limit_per_minute = 2
    reset_all_limiters()

    for _ in range(2):
        response = client.post(
            "/api/security/scan",
            json={"kind": "port", "targets": ["127.0.0.1"], "ports": [80]},
            headers=operator_headers,
        )
        # Passes rate limiting and scope validation, then finds no agent.
        assert response.status_code == 503

    limited = client.post(
        "/api/security/scan",
        json={"kind": "port", "targets": ["127.0.0.1"], "ports": [80]},
        headers=operator_headers,
    )
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limited"
    assert int(limited.headers["Retry-After"]) > 0
    reset_all_limiters()


def test_login_rate_limit_enforced(client):
    client.app.state.settings.rate_limit_enabled = True
    client.app.state.settings.login_rate_limit_per_minute = 3
    client.app.state.settings.login_max_attempts = 100
    reset_all_limiters()

    for _ in range(3):
        response = client.post("/api/auth/login", json={"username": "nobody", "password": "wrong-pass"})
        assert response.status_code == 401

    limited = client.post("/api/auth/login", json={"username": "nobody", "password": "wrong-pass"})
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limited"
    assert limited.json()["error"]["details"]["retry_after_seconds"] > 0
    reset_all_limiters()


def test_security_event_ack_flow(client, admin_headers, operator_headers, viewer_headers):
    created = register_device(client, admin_headers)
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())
        ws.send_json(
            {
                "type": "event",
                "data": {
                    "event_type": "rogue.ap",
                    "severity": "critical",
                    "title": "Rogue access point detected",
                    "description": "SSID matches corporate network from unknown BSSID",
                    "data": {"bssid": "de:ad:be:ef:00:01"},
                },
            }
        )
        ws.send_json(
            {
                "type": "event",
                "data": {"event_type": "info.note", "severity": "info", "title": "Routine note"},
            }
        )
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong")

    page = client.get("/api/security/events", headers=admin_headers).json()
    # agent.connected + agent.disconnected? Disconnected is emitted on close, so at
    # least the two agent events are present here.
    types = [item["event_type"] for item in page["items"]]
    assert "rogue.ap" in types and "info.note" in types
    assert page["total"] >= 2

    critical = client.get(
        "/api/security/events", params={"severity": "critical"}, headers=admin_headers
    ).json()
    assert critical["total"] == 1
    event = critical["items"][0]
    assert event["severity"] == "critical"
    assert event["source"] == "agent"
    assert event["acknowledged_at"] is None
    event_id = event["event_id"]

    assert (
        client.get(f"/api/security/events/{event_id}", headers=viewer_headers).status_code == 200
    )
    assert (
        client.post(f"/api/security/events/{event_id}/ack", headers=viewer_headers).status_code == 403
    )

    before = client.get("/api/security/events", headers=admin_headers).json()["unacknowledged"]
    acked = client.post(f"/api/security/events/{event_id}/ack", headers=operator_headers)
    assert acked.status_code == 200
    assert acked.json()["acknowledged_at"] is not None
    assert acked.json()["acknowledged_by"] == client.get("/api/auth/me", headers=operator_headers).json()["id"]

    after = client.get("/api/security/events", headers=admin_headers).json()["unacknowledged"]
    assert after == before - 1

    # Idempotent.
    again = client.post(f"/api/security/events/{event_id}/ack", headers=operator_headers)
    assert again.status_code == 200
    assert again.json()["acknowledged_at"] == acked.json()["acknowledged_at"]

    ack_only = client.get(
        "/api/security/events", params={"acknowledged": True}, headers=admin_headers
    ).json()
    assert [item["event_id"] for item in ack_only["items"]] == [event_id]
    unack_only = client.get(
        "/api/security/events", params={"acknowledged": False}, headers=admin_headers
    ).json()
    assert all(item["acknowledged_at"] is None for item in unack_only["items"])

    summary = client.get("/api/security/summary", headers=admin_headers).json()
    assert summary["unacknowledged"] == after
    assert summary["by_severity"]["critical"] == 1

    assert client.post("/api/security/events/nope/ack", headers=operator_headers).status_code == 404
    assert client.get("/api/security/events/nope", headers=operator_headers).status_code == 404

    audit_actions = {
        item["action"] for item in client.get("/api/audit", headers=admin_headers).json()["items"]
    }
    assert "security.event.ack" in audit_actions
