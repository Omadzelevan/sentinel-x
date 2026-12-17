from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from typing import Any

# Configure the environment before any application module reads it.
os.environ.setdefault("SENTINEL_ENVIRONMENT", "test")
os.environ.setdefault("SENTINEL_SECRET_KEY", "unit-test-secret-key-not-for-production-use-0123456789")

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.rate_limit import reset_all_limiters
from app.core.security import hash_password
from app.main import create_app
from app.models import Role, User

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "AdminPass!2345"
OPERATOR_USERNAME = "operator"
OPERATOR_PASSWORD = "OperatorPass!2345"
VIEWER_USERNAME = "viewer"
VIEWER_PASSWORD = "ViewerPass!2345"


@pytest.fixture()
def settings(tmp_path) -> Settings:
    return Settings(
        environment="test",
        secret_key="test-secret-key-for-sentinel-x-unit-tests-0123456789",
        database_url=f"sqlite:///{(tmp_path / 'sentinel-test.db').as_posix()}",
        data_dir=str(tmp_path),
        bootstrap_admin_username=ADMIN_USERNAME,
        bootstrap_admin_email="admin@sentinel.test",
        bootstrap_admin_password=ADMIN_PASSWORD,
        cors_origins="http://localhost:5173",
        rate_limit_enabled=False,
        login_rate_limit_per_minute=1000,
        scan_rate_limit_per_minute=1000,
        scan_min_interval_seconds=0,
        agent_rpc_timeout_seconds=1.0,
        scan_rpc_timeout_seconds=2.0,
        ws_heartbeat_seconds=5,
        lab_allowlist="127.0.0.1/32,::1/128,192.168.56.0/24",
        auto_create_schema=True,
    )


@pytest.fixture()
def app(settings):
    reset_all_limiters()
    return create_app(settings)


@pytest.fixture()
def client(app):
    with TestClient(app) as test_client:
        yield test_client


def login(client: TestClient, username: str, password: str) -> dict[str, Any]:
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return response.json()


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def create_user(client: TestClient, username: str, password: str, role: Role) -> int:
    db = client.app.state.db.session()
    try:
        user = User(
            username=username,
            email=f"{username}@sentinel.test",
            password_hash=hash_password(password),
            role=role,
            is_active=True,
        )
        db.add(user)
        db.commit()
        return user.id
    finally:
        db.close()


@pytest.fixture()
def admin_tokens(client) -> dict[str, Any]:
    return login(client, ADMIN_USERNAME, ADMIN_PASSWORD)


@pytest.fixture()
def admin_headers(admin_tokens) -> dict[str, str]:
    return auth(admin_tokens["access_token"])


@pytest.fixture()
def operator_user(client) -> int:
    return create_user(client, OPERATOR_USERNAME, OPERATOR_PASSWORD, Role.OPERATOR)


@pytest.fixture()
def operator_headers(client, operator_user) -> dict[str, str]:
    return auth(login(client, OPERATOR_USERNAME, OPERATOR_PASSWORD)["access_token"])


@pytest.fixture()
def viewer_user(client) -> int:
    return create_user(client, VIEWER_USERNAME, VIEWER_PASSWORD, Role.VIEWER)


@pytest.fixture()
def viewer_headers(client, viewer_user) -> dict[str, str]:
    return auth(login(client, VIEWER_USERNAME, VIEWER_PASSWORD)["access_token"])


def register_device(
    client: TestClient, admin_headers: dict[str, str], name: str = "Lab workstation", kind: str = "agent"
) -> dict[str, Any]:
    response = client.post(
        "/api/devices/register", json={"name": name, "kind": kind}, headers=admin_headers
    )
    assert response.status_code == 201, response.text
    return response.json()


def recv_until(ws, msg_type: str, limit: int = 40) -> dict[str, Any]:
    """Read frames until one of ``msg_type`` arrives (or fail)."""
    for _ in range(limit):
        message = json.loads(ws.receive_text())
        if message.get("type") == msg_type:
            return message
    raise AssertionError(f"did not receive a '{msg_type}' frame within {limit} frames")


def wait_until(predicate: Callable[[], Any], timeout: float = 5.0, interval: float = 0.05) -> Any:
    """Poll ``predicate`` until it returns a truthy value or the timeout expires."""
    deadline = time.monotonic() + timeout
    result = predicate()
    while not result and time.monotonic() < deadline:
        time.sleep(interval)
        result = predicate()
    return result
