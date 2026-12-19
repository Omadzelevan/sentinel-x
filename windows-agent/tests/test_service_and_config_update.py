from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from sentinel_agent import service
from sentinel_agent.config import AgentConfig
from sentinel_agent.errors import ConfigError
from sentinel_agent.rpc import AgentRPC
from sentinel_agent.ws_client import AgentRuntime
from sentinel_agent.monitor import Monitor
from sentinel_agent.safety import PathJail
from sentinel_agent.sessions import SessionManager
from tests.helpers import VALID_KEY, FakeConsent, make_config


def test_machine_key_scope_roundtrip_and_validation(tmp_path: Path):
    cfg = make_config(tmp_path, key_scope="machine")
    assert cfg.key_scope == "machine"
    path = tmp_path / "agent.json"
    cfg.save(path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["key_scope"] == "machine"
    loaded = AgentConfig.from_file(path)
    assert loaded.key_scope == "machine"
    assert loaded.api_key == VALID_KEY

    # A config without key_scope defaults to user scope.
    raw.pop("key_scope")
    path.write_text(json.dumps(raw), encoding="utf-8")
    assert AgentConfig.from_file(path).key_scope == "user"

    # On Windows, a machine-scoped DPAPI envelope written by secure_store must
    # be inferred as machine scope even when key_scope is absent. The decrypt
    # call is Windows-only, so on other platforms we only exercise validation
    # of the scope field below.

    with pytest.raises(ConfigError, match="key_scope"):
        make_config(tmp_path, key_scope="global")


def test_service_helpers_report_platform_limitation(monkeypatch):
    monkeypatch.setattr(service.sys, "platform", "linux")
    ok, message = service.install()
    assert ok is False and "Windows" in message
    ok, message = service.start_service()
    assert ok is False and "Windows" in message
    ok, message = service.disable_service()
    assert ok is False and "Windows" in message
    status = service.get_status()
    assert status["service_name"] == "SentinelXAgent"
    assert status["display_name"] == "Sentinel-X Agent"
    assert status["status"] == "not_supported_on_this_platform"
    # Placeholder class importable off-Windows for static/CLI safety.
    with pytest.raises(RuntimeError):
        service.SentinelXService()


def test_service_command_rejects_non_windows(capsys):
    from sentinel_agent.__main__ import main

    rc = main(["service"])
    assert rc == 1
    assert "Windows" in capsys.readouterr().err


def _rpc(tmp_path: Path) -> AgentRPC:
    cfg = make_config(tmp_path)
    return AgentRPC(Monitor(), SessionManager(cfg, None, Monitor(), PathJail([]), FakeConsent(False)))


async def test_rpc_service_actions_non_windows_and_fake_windows(tmp_path: Path, monkeypatch):
    rpc = _rpc(tmp_path)
    assert "service.status" in rpc.methods
    assert "service.restart" in rpc.methods

    # On Linux, service control is explicitly unsupported rather than silently doing nothing.
    response = await rpc.handle("svc-1", "service.status", {})
    assert response["data"]["ok"] is False
    assert response["data"]["error"]["code"] == "unsupported_operation"

    # Simulate Windows and stub sc.exe helpers through the service module.
    monkeypatch.setattr(service.sys, "platform", "win32")
    calls: list[str] = []

    def fake_start():
        calls.append("start")
        return True, "started"

    def fake_disable():
        calls.append("disable")
        return False, "access denied"

    monkeypatch.setattr(service, "start_service", fake_start)
    monkeypatch.setattr(service, "disable_service", fake_disable)
    monkeypatch.setattr(
        service,
        "get_status",
        lambda: {"status": "running", "start_type": "automatic", "service_name": "SentinelXAgent"},
    )
    # rpc imports the service module dynamically; patch sys.platform inside rpc too.
    monkeypatch.setattr("sentinel_agent.rpc.sys.platform", "win32")

    ok = await rpc.handle("svc-2", "service.start", {})
    assert ok["data"]["ok"] is True
    assert ok["data"]["result"]["action"] == "start"
    assert calls == ["start"]

    denied = await rpc.handle("svc-3", "service.disable", {})
    assert denied["data"]["ok"] is False
    assert denied["data"]["error"]["code"] == "service_failed"

    status = await rpc.handle("svc-4", "service.status", {})
    assert status["data"]["ok"] is True
    assert status["data"]["result"]["status"] == "running"

    # Stop/restart return immediately and schedule the real action so the reply
    # can be delivered before the service terminates its own process.
    stop = await rpc.handle("svc-5", "service.restart", {})
    assert stop["data"]["ok"] is True
    assert stop["data"]["result"]["scheduled"] is True
    assert calls == ["start", "disable"]


class _FakeWs:
    def __init__(self) -> None:
        self.frames: list[dict] = []

    async def send(self, text: str) -> None:
        self.frames.append(json.loads(text))


async def test_runtime_config_update_applies_acks_and_rejects_invalid(tmp_path: Path):
    runtime = AgentRuntime(make_config(tmp_path))
    ws = _FakeWs()
    runtime._ws = ws
    runtime._connected = True

    await runtime._handle_config_update(
        {"telemetry_interval_seconds": 30, "heartbeat_seconds": 20, "unknown_key": 1}, False
    )
    assert runtime.config.telemetry_interval_seconds == 30.0
    assert runtime.telemetry_interval == 30.0
    assert runtime.config.heartbeat_seconds == 20.0
    ack = [json.loads(json.dumps(f)) for f in ws.frames if f["type"] == "config.ack"]
    assert len(ack) == 1
    data = ack[0]["data"]
    assert data["applied"] is True
    assert data["applied_keys"] == ["heartbeat_seconds", "telemetry_interval_seconds"]
    assert data["ignored_keys"] == ["unknown_key"]

    # Invalid values are rejected as a whole and reported, config stays unchanged.
    ws.frames.clear()
    await runtime._handle_config_update({"telemetry_interval_seconds": 999999}, False)
    assert runtime.config.telemetry_interval_seconds == 30.0
    ack = [f for f in ws.frames if f["type"] == "config.ack"]
    assert len(ack) == 1
    assert ack[0]["data"]["applied"] is False
    assert "telemetry_interval_seconds" in ack[0]["data"]["error"]
