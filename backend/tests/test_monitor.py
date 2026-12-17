from __future__ import annotations

from tests.conftest import register_device


def test_monitor_endpoints_return_503_without_agent(client, admin_headers):
    for path in ("/api/monitor/system", "/api/monitor/network", "/api/monitor/processes"):
        response = client.get(path, headers=admin_headers)
        assert response.status_code == 503, path
        assert response.json()["error"]["code"] == "agent_offline"
    history = client.get("/api/monitor/history", headers=admin_headers)
    assert history.status_code == 503


def test_monitor_offline_registered_agent_returns_503(client, admin_headers):
    created = register_device(client, admin_headers)
    response = client.get(
        "/api/monitor/system",
        params={"agent_id": created["agent_id"]},
        headers=admin_headers,
    )
    assert response.status_code == 503
    assert response.json()["error"]["message"].endswith("is offline")


def test_monitor_unknown_agent_is_404(client, admin_headers):
    response = client.get(
        "/api/monitor/system", params={"agent_id": "no-such-agent"}, headers=admin_headers
    )
    assert response.status_code == 404


def test_process_terminate_requires_confirmation(client, admin_headers):
    created = register_device(client, admin_headers)
    response = client.post(
        "/api/monitor/processes/4242/terminate",
        json={"agent_id": created["agent_id"], "confirm": False},
        headers=admin_headers,
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "confirmation_required"


def test_process_terminate_refuses_system_pids(client, admin_headers):
    created = register_device(client, admin_headers)
    for pid in (0, 1, 4):
        response = client.post(
            f"/api/monitor/processes/{pid}/terminate",
            json={"agent_id": created["agent_id"], "confirm": True},
            headers=admin_headers,
        )
        assert response.status_code == 400, pid
        assert response.json()["error"]["code"] == "protected_process"


def test_process_terminate_requires_operator_role(client, admin_headers, viewer_headers):
    created = register_device(client, admin_headers)
    response = client.post(
        "/api/monitor/processes/1234/terminate",
        json={"agent_id": created["agent_id"], "confirm": True},
        headers=viewer_headers,
    )
    assert response.status_code == 403


def test_process_terminate_offline_agent(client, admin_headers, operator_headers):
    created = register_device(client, admin_headers)
    response = client.post(
        "/api/monitor/processes/1234/terminate",
        json={"agent_id": created["agent_id"], "confirm": True},
        headers=operator_headers,
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "agent_offline"
