from __future__ import annotations

from sqlalchemy import select

from app.core.security import verify_api_key
from app.models import Agent, Device
from tests.conftest import auth, login, register_device


def test_admin_registers_agent_and_receives_key_once(client, admin_headers):
    created = register_device(client, admin_headers)
    assert created["api_key"].startswith("sxk_")
    assert len(created["api_key"]) > 40
    assert created["ws_url"].endswith("/ws/agent")
    assert created["agent_id"]
    assert created["device"]["kind"] == "agent"
    assert created["device"]["status"] == "offline"

    # The plaintext key is never returned again.
    device_id = created["device"]["device_id"]
    fetched = client.get(f"/api/devices/{device_id}", headers=admin_headers)
    assert fetched.status_code == 200
    assert "api_key" not in fetched.json()
    assert "api_key_hash" not in fetched.text
    listed = client.get("/api/devices", headers=admin_headers)
    assert listed.status_code == 200
    assert all("api_key" not in item for item in listed.json())
    assert "api_key_hash" not in listed.text
    assert len(listed.json()) == 1


def test_api_key_is_stored_hashed(client, admin_headers, app):
    created = register_device(client, admin_headers)
    db = app.state.db.session()
    try:
        device = db.scalar(select(Device).where(Device.device_id == created["device"]["device_id"]))
        assert device is not None
        assert created["api_key"] not in device.api_key_hash
        assert device.api_key_hash.startswith("$argon2")
        assert device.api_key_prefix == created["api_key"][:16]
        assert verify_api_key(created["api_key"], device.api_key_hash)
        agent = db.scalar(select(Agent).where(Agent.device_pk == device.id))
        assert agent is not None and agent.agent_id == created["agent_id"]
    finally:
        db.close()


def test_register_esp32_has_no_agent(client, admin_headers):
    created = register_device(client, admin_headers, name="Handheld unit", kind="esp32")
    assert created["agent_id"] is None
    assert created["ws_url"].endswith("/ws/device")
    assert created["device"]["kind"] == "esp32"


def test_register_validation(client, admin_headers):
    bad = client.post("/api/devices/register", json={"name": "x", "kind": "agent"}, headers=admin_headers)
    assert bad.status_code == 422
    assert bad.json()["error"]["code"] == "validation_error"
    bad_kind = client.post(
        "/api/devices/register", json={"name": "Valid name", "kind": "toaster"}, headers=admin_headers
    )
    assert bad_kind.status_code == 422


def test_get_unknown_device_404(client, admin_headers):
    response = client.get("/api/devices/does-not-exist", headers=admin_headers)
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_rename_device(client, admin_headers):
    created = register_device(client, admin_headers)
    device_id = created["device"]["device_id"]
    response = client.patch(
        f"/api/devices/{device_id}", json={"name": "  Renamed   workstation "}, headers=admin_headers
    )
    assert response.status_code == 200
    assert response.json()["name"] == "Renamed workstation"


def test_rotate_key_invalidates_old_key(client, admin_headers, app):
    created = register_device(client, admin_headers)
    device_id = created["device"]["device_id"]
    old_key = created["api_key"]

    rotated = client.post(f"/api/devices/{device_id}/rotate-key", headers=admin_headers)
    assert rotated.status_code == 200
    new_key = rotated.json()["api_key"]
    assert new_key != old_key and new_key.startswith("sxk_")

    db = app.state.db.session()
    try:
        device = db.scalar(select(Device).where(Device.device_id == device_id))
        assert verify_api_key(new_key, device.api_key_hash)
        assert not verify_api_key(old_key, device.api_key_hash)
    finally:
        db.close()


def test_delete_device(client, admin_headers):
    created = register_device(client, admin_headers)
    device_id = created["device"]["device_id"]
    deleted = client.delete(f"/api/devices/{device_id}", headers=admin_headers)
    assert deleted.status_code == 204
    assert client.get(f"/api/devices/{device_id}", headers=admin_headers).status_code == 404


def test_viewer_can_list_but_not_modify(client, admin_headers, viewer_headers):
    created = register_device(client, admin_headers)
    assert client.get("/api/devices", headers=viewer_headers).status_code == 200
    device_id = created["device"]["device_id"]
    assert client.delete(f"/api/devices/{device_id}", headers=viewer_headers).status_code == 403
    assert (
        client.post(
            "/api/devices/register", json={"name": "Rogue", "kind": "agent"}, headers=viewer_headers
        ).status_code
        == 403
    )
    assert client.post(f"/api/devices/{device_id}/rotate-key", headers=viewer_headers).status_code == 403


def test_operator_cannot_register_or_delete(client, operator_headers):
    response = client.post(
        "/api/devices/register", json={"name": "Operator device", "kind": "agent"}, headers=operator_headers
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"


def test_disabled_account_cannot_login(client, operator_user, app):
    from app.models import User

    db = app.state.db.session()
    try:
        user = db.scalar(select(User).where(User.username == "operator"))
        user.is_active = False
        db.commit()
        token = login(client, "admin", "AdminPass!2345")["access_token"]
    finally:
        db.close()
    response = client.post(
        "/api/auth/login", json={"username": "operator", "password": "OperatorPass!2345"}
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "account_disabled"
    assert client.get("/api/devices", headers=auth(token)).status_code == 200
