from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from sentinel_agent.monitor import Monitor, parse_arp_output
from sentinel_agent.rpc import AgentRPC
from sentinel_agent.safety import PathJail
from sentinel_agent.sessions import SessionManager
from sentinel_agent.ws_client import AgentRuntime
from tests.helpers import FakeConsent, FakeSender, make_config, wait_for


@pytest.fixture
def share(tmp_path: Path) -> Path:
    root = tmp_path / "share"
    root.mkdir()
    (root / "data.txt").write_text("data", encoding="utf-8")
    return root


async def build_rpc(tmp_path: Path, share: Path, sender: FakeSender, granted: bool = True) -> AgentRPC:
    config = make_config(tmp_path, roots=[share])
    sessions = SessionManager(
        config,
        sender,
        Monitor(),
        PathJail([share]),
        FakeConsent(granted),
        screen_capture=lambda monitor, quality: {"format": "jpeg", "data_b64": "", "width": 1, "height": 1},
    )
    return AgentRPC(Monitor(), sessions)


async def test_system_stats_rpc_shape(tmp_path: Path, share: Path):
    sender = FakeSender()
    rpc = await build_rpc(tmp_path, share, sender)
    response = await rpc.handle("id-1", "system.stats", {})
    assert response["id"] == "id-1"
    assert response["type"] == "rpc.response"
    assert response["data"]["ok"] is True
    stats = response["data"]["result"]
    for key in ("cpu_percent", "memory", "disks", "network", "os", "process_count", "captured_at"):
        assert key in stats
    assert isinstance(stats["memory"]["percent"], float)
    assert stats["captured_at"].endswith("+00:00")


async def test_network_process_and_arp_methods(tmp_path: Path, share: Path):
    sender = FakeSender()
    rpc = await build_rpc(tmp_path, share, sender)
    network = (await rpc.handle("n", "network.info", {}))["data"]["result"]
    assert network["hostname"]
    assert isinstance(network["interfaces"], list)
    assert isinstance(network["connections"], list)
    assert isinstance(network["arp"], list)

    processes = (await rpc.handle("p", "process.list", {}))["data"]["result"]
    assert processes["total"] >= 1
    assert any(p["pid"] == __import__("os").getpid() for p in processes["items"])

    arp = (await rpc.handle("a", "arp.snapshot", {}))["data"]["result"]
    assert isinstance(arp["results"], list)
    assert "hosts_scanned" in arp and "duration_ms" in arp
    for finding in arp["results"]:
        assert finding["protocol"] == "arp"
        assert finding["risk"] == "info"
        assert finding["mac"]


async def test_unknown_and_disabled_methods_are_errors(tmp_path: Path, share: Path):
    sender = FakeSender()
    rpc = await build_rpc(tmp_path, share, sender)
    for method in ("scan.bruteforce", "session.camera", "no.such.method", None):
        response = await rpc.handle("x", method, {})
        assert response["data"]["ok"] is False
        assert response["data"]["error"]["code"] == "unsupported_method"
    response = await rpc.handle("x", "system.stats", "not-an-object")
    assert response["data"]["error"]["code"] == "invalid_params"


async def test_safe_port_scan_and_vuln_scan(tmp_path: Path, share: Path):
    sender = FakeSender()
    rpc = await build_rpc(tmp_path, share, sender)

    port = (await rpc.handle("port", "scan.port", {
        "targets": ["127.0.0.1"],
        "ports": [1],
        "options": {"timeout_seconds": 0.1},
    }))
    assert port["data"]["ok"] is True
    assert port["data"]["result"]["hosts_scanned"] == 1
    assert port["data"]["result"]["ports_scanned"] == 1
    assert isinstance(port["data"]["result"]["results"], list)

    vuln = (await rpc.handle("vuln", "scan.vuln", {
        "targets": ["127.0.0.1"],
        "ports": [1],
        "options": {"timeout_seconds": 0.1},
    }))
    assert vuln["data"]["ok"] is True
    assert isinstance(vuln["data"]["result"]["results"], list)


async def test_process_terminate_refuses_protected_and_invalid(tmp_path: Path, share: Path):
    sender = FakeSender()
    rpc = await build_rpc(tmp_path, share, sender)
    for params in ({"pid": 4}, {"pid": 0}, {"pid": -1}, {"pid": "12"}, {"pid": True}):
        response = await rpc.handle("t", "process.terminate", params)
        assert response["data"]["ok"] is False
        assert response["data"]["error"]["code"] in ("protected_process", "invalid_pid")
    response = await rpc.handle("t", "process.terminate", {"pid": 99999999})
    assert response["data"]["error"]["code"] == "process_not_found"


async def test_session_and_terminal_via_rpc(tmp_path: Path, share: Path):
    sender = FakeSender()
    rpc = await build_rpc(tmp_path, share, sender)
    start = (await rpc.handle("s", "session.start", {"session_id": "rpc-1", "kind": "terminal"}))
    assert start["data"]["ok"] is True
    assert start["data"]["result"]["consent_required"] is True
    await wait_for(lambda: rpc.sessions.session("rpc-1") and rpc.sessions.session("rpc-1").state == "active")

    run = (await rpc.handle("c", "terminal.run", {"session_id": "rpc-1", "command": "hostname"}))
    assert run["data"]["ok"] is True
    assert run["data"]["result"]["exit_code"] == 0

    stop = (await rpc.handle("e", "session.stop", {"session_id": "rpc-1", "reason": "done"}))
    assert stop["data"]["ok"] is True
    assert stop["data"]["result"]["stopped"] is True


async def test_file_methods_via_rpc_require_active_file_session(tmp_path: Path, share: Path):
    sender = FakeSender()
    rpc = await build_rpc(tmp_path, share, sender)
    early = await rpc.handle("f", "file.list", {"session_id": "missing", "path": ""})
    assert early["data"]["error"]["code"] == "session_not_active"

    await rpc.handle("s", "session.start", {"session_id": "files", "kind": "file"})
    await wait_for(lambda: rpc.sessions.session("files") and rpc.sessions.session("files").state == "active")
    listing = await rpc.handle("l", "file.list", {"session_id": "files", "path": ""})
    assert listing["data"]["ok"] is True
    assert listing["data"]["result"]["entries"][0]["name"] == "data.txt"
    read = await rpc.handle("r", "file.read", {"session_id": "files", "path": "data.txt"})
    assert read["data"]["result"]["text"] == "data"
    bad = await rpc.handle("w", "file.write", {"session_id": "files", "path": "x", "content_b64": "bad"})
    assert bad["data"]["error"]["code"] == "invalid_content"
    await rpc.sessions.stop_all()


async def test_terminate_real_noncritical_process(tmp_path: Path, share: Path):
    import subprocess
    import sys

    sender = FakeSender()
    rpc = await build_rpc(tmp_path, share, sender)
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        response = await rpc.handle("kill", "process.terminate", {"pid": process.pid})
        assert response["data"]["ok"] is True, response
        assert response["data"]["result"]["terminated"] is True
        assert process.wait(timeout=5) is not None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


def test_parse_windows_arp_output():
    output = """
Interface: 192.168.56.1 --- 0x9
  Internet Address      Physical Address      Type
  192.168.56.1          0a-00-27-00-00-02     dynamic
  192.168.56.255        ff-ff-ff-ff-ff-ff     static
"""
    entries = parse_arp_output(output)
    assert len(entries) == 2
    assert entries[0]["ip"] == "192.168.56.1"
    assert entries[0]["mac"] == "0a-00-27-00-00-02"
    assert entries[0]["interface"] == "192.168.56.1"
    assert entries[0]["state"] == "dynamic"
    assert entries[1]["state"] == "static"


def test_runtime_hello_and_offline_send(tmp_path: Path):
    async def scenario():
        config = make_config(tmp_path)
        runtime = AgentRuntime(config, consent_provider=FakeConsent(True))
        hello = runtime._hello_payload()
        assert hello["hostname"]
        assert hello["agent_version"] == "0.3.0"
        assert hello["consent_required"] is True
        assert "system.stats" in hello["capabilities"]
        assert "terminal.run" in hello["capabilities"]
        assert "scan.port" in hello["capabilities"]
        with pytest.raises(Exception) as exc:
            await runtime.send("telemetry", {})
        assert exc.value.code == "not_connected"
        await runtime.emit_event("test", "info", "offline event")  # must be a safe no-op
        runtime.request_stop("test")
        assert runtime._stop_event.is_set()

    asyncio.run(scenario())
