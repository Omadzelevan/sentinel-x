from __future__ import annotations

import json

from tests.conftest import register_device


def test_health_is_public(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"
    assert body["environment"] == "test"
    assert body["connected_agents"] == 0
    assert body["dashboards"] == 0


def test_root_describes_service(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["service"] == "SENTINEL X"
    assert response.json()["docs"] == "/docs"


def test_security_headers_and_request_id(client):
    response = client.get("/api/health", headers={"X-Request-ID": "trace-abc"})
    assert response.headers["X-Request-ID"] == "trace-abc"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Cache-Control"] == "no-store"

    generated = client.get("/api/health")
    assert len(generated.headers["X-Request-ID"]) == 32


def test_error_envelope_for_unknown_route(client):
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    error = response.json()["error"]
    assert error["code"] == "not_found"
    assert "request_id" in error


def test_method_not_allowed_uses_error_envelope(client):
    response = client.delete("/api/health")
    assert response.status_code == 405
    assert response.json()["error"]["code"] in ("method_not_allowed", "not_found")


def test_overview_requires_auth_and_reports_real_state(client, admin_headers):
    assert client.get("/api/overview").status_code == 401

    register_device(client, admin_headers, name="Handheld", kind="esp32")

    response = client.get("/api/overview", headers=admin_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["devices_total"] == 1
    assert body["devices_online"] == 0
    assert body["devices_offline"] == 1
    assert body["agents_online"] == 0
    assert body["active_remote_sessions"] == 0
    assert body["dashboards_connected"] == 0
    assert body["lab_allowlist"] == ["127.0.0.1/32", "::1/128", "192.168.56.0/24"]
    assert body["demo_mode"] is False
    assert body["latest_scan"] is None
    assert body["recent_events"] == []


def test_overview_reflects_connected_agent(client, admin_headers):
    created = register_device(client, admin_headers)

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())
        body = client.get("/api/overview", headers=admin_headers).json()
        assert body["devices_online"] == 1
        assert body["agents_online"] == 1
        # agent.connected is emitted and visible in the overview feed.
        assert any(e["event_type"] == "agent.connected" for e in body["recent_events"])
        assert body["unacknowledged_events"] >= 1

        health = client.get("/api/health").json()
        assert health["connected_agents"] == 1


def test_openapi_disabled_in_production_like_settings(settings):
    from fastapi.testclient import TestClient

    from app.core.rate_limit import reset_all_limiters
    from app.main import create_app

    settings.docs_enabled = False
    reset_all_limiters()
    with TestClient(create_app(settings)) as prod_like:
        assert prod_like.get("/docs").status_code == 404
        assert prod_like.get("/openapi.json").status_code == 404
        assert prod_like.get("/api/health").status_code == 200


def test_trusted_host_enforced(settings):
    from fastapi.testclient import TestClient

    from app.core.rate_limit import reset_all_limiters
    from app.main import create_app

    settings.allowed_hosts = "sentinel.lab"
    reset_all_limiters()
    with TestClient(create_app(settings), base_url="http://sentinel.lab") as strict:
        assert strict.get("/api/health").status_code == 200
        assert strict.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_cors_preflight_for_configured_origin(client):
    response = client.options(
        "/api/auth/login",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"

    other = client.options(
        "/api/auth/login",
        headers={
            "Origin": "http://evil.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert other.headers.get("access-control-allow-origin") != "http://evil.example"


def test_production_requires_secret_key():
    import pytest
    from pydantic import ValidationError

    from app.core.config import Settings

    with pytest.raises(ValidationError):
        Settings(environment="production", secret_key="", _env_file=None)
