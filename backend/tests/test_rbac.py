from __future__ import annotations

from app.models import Role
from tests.conftest import create_user, login, register_device


def test_viewer_is_read_only(client, admin_headers, viewer_headers):
    register_device(client, admin_headers)

    assert client.get("/api/devices", headers=viewer_headers).status_code == 200
    assert client.get("/api/security/events", headers=viewer_headers).status_code == 200
    assert client.get("/api/security/summary", headers=viewer_headers).status_code == 200
    assert client.get("/api/audit", headers=viewer_headers).status_code == 403

    scan = client.post(
        "/api/security/scan",
        json={"kind": "port", "targets": ["127.0.0.1"], "ports": [80]},
        headers=viewer_headers,
    )
    assert scan.status_code == 403
    assert scan.json()["error"]["code"] == "forbidden"


def test_operator_can_scan_and_run_remote_ops(client, operator_headers):
    # No agent is connected, so the scope check passes and the agent lookup 503s.
    scan = client.post(
        "/api/security/scan",
        json={"kind": "port", "targets": ["127.0.0.1"], "ports": [80]},
        headers=operator_headers,
    )
    assert scan.status_code == 503
    assert scan.json()["error"]["code"] == "agent_offline"


def test_operator_cannot_manage_devices_or_settings(client, operator_headers, admin_headers):
    register_device(client, admin_headers)
    assert (
        client.post(
            "/api/devices/register", json={"name": "Nope", "kind": "agent"}, headers=operator_headers
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/api/settings/dashboard.refresh_ms", json={"value": 1000}, headers=operator_headers
        ).status_code
        == 403
    )
    assert client.get("/api/audit", headers=operator_headers).status_code == 403
    assert client.get("/api/users", headers=operator_headers).status_code == 403


def test_admin_can_manage_settings_and_read_audit(client, admin_headers):
    updated = client.put(
        "/api/settings/dashboard.refresh_ms", json={"value": 2500}, headers=admin_headers
    )
    assert updated.status_code == 200
    assert updated.json()["value"] == 2500

    settings = client.get("/api/settings", headers=admin_headers).json()
    assert settings["values"]["dashboard.refresh_ms"] == 2500
    assert "security.lab_allowlist" in settings["readonly"]

    readonly = client.put(
        "/api/settings/security.lab_allowlist", json={"value": "0.0.0.0/0"}, headers=admin_headers
    )
    assert readonly.status_code == 400
    assert readonly.json()["error"]["code"] == "readonly_setting"

    unknown = client.put("/api/settings/made.up", json={"value": 1}, headers=admin_headers)
    assert unknown.status_code == 400

    audit = client.get("/api/audit", headers=admin_headers)
    assert audit.status_code == 200
    actions = {item["action"] for item in audit.json()["items"]}
    assert "auth.login" in actions
    assert "settings.update" in actions


def test_role_promotion_requires_admin(client, admin_headers, viewer_user, viewer_headers):
    users = client.get("/api/users", headers=admin_headers).json()
    viewer = next(u for u in users if u["username"] == "viewer")
    assert viewer["role"] == "viewer"
    assert viewer["is_active"] is True
    # No endpoint allows arbitrary role escalation; the DB is the source of truth.
    response = client.patch("/api/users/1", json={"role": "admin"}, headers=admin_headers)
    assert response.status_code in (404, 405)


def test_admin_creates_operator_and_operator_logs_in(client, admin_headers):
    create_user(client, "second_op", "SecondOperator!9", Role.OPERATOR)
    tokens = login(client, "second_op", "SecondOperator!9")
    assert tokens["user"]["role"] == "operator"
    assert client.get("/api/devices", headers={"Authorization": f"Bearer {tokens['access_token']}"}).status_code == 200
