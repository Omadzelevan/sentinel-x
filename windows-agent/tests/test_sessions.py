from __future__ import annotations

import asyncio
import base64
from pathlib import Path

import pytest

from sentinel_agent.monitor import Monitor
from sentinel_agent.safety import PathJail
from sentinel_agent.sessions import SessionManager
from tests.helpers import FakeConsent, FakeSender, make_config, wait_for


@pytest.fixture
def share(tmp_path: Path) -> Path:
    root = tmp_path / "share"
    root.mkdir()
    (root / "hello.txt").write_text("hello", encoding="utf-8")
    return root


def build(
    tmp_path: Path,
    share: Path,
    sender: FakeSender,
    consent: FakeConsent,
    *,
    capture=None,
) -> SessionManager:
    config = make_config(tmp_path, roots=[share], screen_fps=15)
    return SessionManager(
        config,
        sender,
        Monitor(),
        PathJail([share]),
        consent,
        screen_capture=capture or (lambda monitor_index, quality: {
            "format": "jpeg",
            "data_b64": "ZmFrZQ==",
            "width": 100,
            "height": 50,
            "quality": quality,
        }),
    )


async def test_start_requires_consent_and_denial_is_reported(share: Path, tmp_path: Path):
    sender = FakeSender()
    consent = FakeConsent(False)
    manager = build(tmp_path, share, sender, consent)
    result = await manager.start("sess-1", "terminal", {"cols": 80})
    assert result["consent_required"] is True
    assert result["consented"] is False
    await wait_for(lambda: not manager.session("sess-1"))
    decisions = sender.messages_of("session.consent")
    assert decisions == [{"session_id": "sess-1", "consented": False}]
    assert consent.calls == [("sess-1", "terminal")]


async def test_granted_terminal_session_runs_only_allowlisted_commands(share: Path, tmp_path: Path):
    sender = FakeSender()
    manager = build(tmp_path, share, sender, FakeConsent(True))
    await manager.start("sess-2", "terminal")
    await wait_for(lambda: (s := manager.session("sess-2")) and s.state == "active")
    assert sender.messages_of("session.consent") == [{"session_id": "sess-2", "consented": True}]

    result = await manager.run_terminal("sess-2", "hostname")
    assert result["exit_code"] == 0
    assert result["stdout"].strip()
    assert any(e["event_type"] == "remote.terminal.command" for e in sender.events)

    with pytest.raises(Exception) as exc:
        await manager.run_terminal("sess-2", "cmd /c whoami")
    assert exc.value.code == "command_not_allowed"
    assert any(e["event_type"] == "remote.terminal.refused" for e in sender.events)

    await manager.stop("sess-2")
    assert manager.session("sess-2") is None


async def test_terminal_rejected_until_consent_and_for_wrong_kind(share: Path, tmp_path: Path):
    sender = FakeSender()
    manager = build(tmp_path, share, sender, FakeConsent(True, delay=0.2))
    await manager.start("pending", "terminal")
    with pytest.raises(Exception) as exc:
        await manager.run_terminal("pending", "hostname")
    assert exc.value.code == "consent_required"
    await wait_for(lambda: (s := manager.session("pending")) and s.state == "active")

    await manager.start("files", "file")
    await wait_for(lambda: (s := manager.session("files")) and s.state == "active")
    with pytest.raises(Exception) as exc:
        await manager.run_terminal("files", "hostname")
    assert exc.value.code == "wrong_session_kind"
    with pytest.raises(Exception) as exc:
        await manager.list_files("pending", "")
    assert exc.value.code == "wrong_session_kind"
    await manager.stop_all()


async def test_file_session_list_read_write_stays_in_jail(share: Path, tmp_path: Path):
    sender = FakeSender()
    manager = build(tmp_path, share, sender, FakeConsent(True))
    await manager.start("sess-file", "file")
    await wait_for(lambda: (s := manager.session("sess-file")) and s.state == "active")

    listing = await manager.list_files("sess-file", "")
    assert [e["name"] for e in listing["entries"]] == ["hello.txt"]
    read = await manager.read_file("sess-file", "hello.txt")
    assert read["text"] == "hello"

    payload = base64.b64encode(b"written").decode()
    written = await manager.write_file("sess-file", "new.txt", payload)
    assert written["size"] == 7
    assert (share / "new.txt").read_text(encoding="utf-8") == "written"
    assert any(e["event_type"] == "remote.file.write" for e in sender.events)

    with pytest.raises(Exception) as exc:
        await manager.read_file("sess-file", "../secret.txt")
    assert exc.value.code in ("path_traversal", "path_outside_jail")
    await manager.stop("sess-file")


async def test_screen_session_streams_frames_after_consent(share: Path, tmp_path: Path):
    sender = FakeSender()
    manager = build(tmp_path, share, sender, FakeConsent(True))
    await manager.start("screen-1", "screen", {"fps": 15, "quality": 40})
    await wait_for(lambda: (s := manager.session("screen-1")) and s.state == "active")
    await wait_for(lambda: len(sender.messages_of("session.frame")) >= 2)
    frames = sender.messages_of("session.frame")
    assert frames[0]["session_id"] == "screen-1"
    assert frames[0]["format"] == "jpeg"
    assert frames[0]["data_b64"] == "ZmFrZQ=="
    assert frames[1]["seq"] > frames[0]["seq"]
    assert manager.session("screen-1").frames_sent >= 2

    await manager.stop("screen-1", "operator closed it")
    await asyncio.sleep(0.05)
    count = len(sender.messages_of("session.frame"))
    await asyncio.sleep(0.05)
    assert len(sender.messages_of("session.frame")) == count


async def test_stop_pending_session_cancels_consent_prompt(share: Path, tmp_path: Path):
    sender = FakeSender()
    manager = build(tmp_path, share, sender, FakeConsent(True, delay=0.3))
    await manager.start("pending-stop", "terminal")
    result = await manager.stop("pending-stop")
    assert result["stopped"] is True
    await asyncio.sleep(0.35)
    assert sender.messages_of("session.consent") == []
    assert manager.session("pending-stop") is None


async def test_stop_all_and_idempotent_stop(share: Path, tmp_path: Path):
    sender = FakeSender()
    manager = build(tmp_path, share, sender, FakeConsent(True))
    await manager.start("a", "terminal")
    await manager.start("b", "file")
    await wait_for(lambda: manager.session("a") and manager.session("a").state == "active")
    await wait_for(lambda: manager.session("b") and manager.session("b").state == "active")
    assert len(manager.active_sessions) == 2
    assert await manager.stop_all("test") == 2
    assert manager.active_sessions == []
    assert await manager.stop("unknown") == {"session_id": "unknown", "stopped": True, "was_active": False}
    with pytest.raises(Exception) as exc:
        await manager.start("bad-kind", "camera")
    assert exc.value.code == "invalid_session_kind"
    await manager.start("dup", "terminal")
    with pytest.raises(Exception) as exc:
        await manager.start("dup", "terminal")
    assert exc.value.code == "session_exists"
    await manager.stop_all()


async def test_streaming_failure_is_reported_and_session_cleaned(share: Path, tmp_path: Path):
    sender = FakeSender()

    def broken_capture(monitor_index: int, quality: int) -> dict:
        from sentinel_agent.errors import AgentError

        raise AgentError("screen_unavailable", "no desktop")

    manager = build(tmp_path, share, sender, FakeConsent(True), capture=broken_capture)
    await manager.start("screen-fail", "screen")
    await wait_for(lambda: any(e["event_type"] == "remote.screen.failed" for e in sender.events))
    await wait_for(lambda: manager.session("screen-fail") is None)
