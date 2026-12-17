from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinel_agent.config import AgentConfig
from sentinel_agent.errors import ConfigError
from sentinel_agent.secure_store import DPAPI_PREFIX
from tests.helpers import VALID_KEY, make_config


def test_valid_config_websocket_url_and_redaction(tmp_path: Path):
    cfg = make_config(tmp_path)
    assert cfg.websocket_url == "wss://sentinel.lab/ws/agent"
    assert cfg.secure_transport is True
    redacted = cfg.redacted()
    assert redacted["api_key"] == "sxk_<redacted>"
    assert VALID_KEY not in json.dumps(redacted)
    assert "api_key" in cfg.to_dict()


def test_http_url_requires_explicit_insecure_opt_in(tmp_path: Path):
    with pytest.raises(ConfigError, match="not TLS-protected"):
        make_config(tmp_path, server_url="http://127.0.0.1:8000")
    cfg = make_config(tmp_path, server_url="http://127.0.0.1:8000", allow_insecure_ws=True)
    assert cfg.websocket_url == "ws://127.0.0.1:8000/ws/agent"
    assert cfg.secure_transport is False


def test_ws_url_with_existing_agent_path_is_not_duplicated(tmp_path: Path):
    cfg = make_config(tmp_path, server_url="wss://sentinel.lab/base/ws/agent")
    assert cfg.websocket_url == "wss://sentinel.lab/base/ws/agent"


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"api_key": "not-a-key"}, "api_key"),
        ({"server_url": "ftp://host"}, "server_url"),
        ({"server_url": "https://user:pw@host"}, "credentials"),
        ({"consent_mode": "auto"}, "consent_mode"),
        ({"screen_fps": 30}, "screen_fps"),
        ({"screen_quality": 5}, "screen_quality"),
        ({"telemetry_interval_seconds": 0.1}, "telemetry_interval_seconds"),
        ({"log_level": "LOUD"}, "log_level"),
        ({"bogus": 1}, "unknown config key"),
    ],
)
def test_invalid_config_rejected(tmp_path: Path, overrides: dict, message: str):
    with pytest.raises(ConfigError, match=message):
        make_config(tmp_path, **overrides)


def test_file_roots_are_resolved_and_must_exist(tmp_path: Path):
    share = tmp_path / "share"
    share.mkdir()
    cfg = make_config(tmp_path, roots=[share])
    assert cfg.file_roots == (share.resolve(),)
    with pytest.raises(ConfigError, match="does not exist"):
        make_config(tmp_path, file_roots=[str(tmp_path / "missing")])
    a_file = tmp_path / "file.txt"
    a_file.write_text("x", encoding="utf-8")
    with pytest.raises(ConfigError, match="not a directory"):
        make_config(tmp_path, file_roots=[str(a_file)])


def test_config_round_trip_and_protected_save(tmp_path: Path):
    share = tmp_path / "share"
    share.mkdir()
    cfg = make_config(tmp_path, roots=[share], screen_fps=3, gui=True)
    path = tmp_path / "nested" / "agent.json"
    cfg.save(path)
    assert path.exists()
    loaded = AgentConfig.from_file(path)
    assert loaded == cfg
    if Path("/").anchor == "/":
        assert (path.stat().st_mode & 0o777) == 0o600
    with pytest.raises(ConfigError, match="not found"):
        AgentConfig.from_file(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("[1,2,3]", encoding="utf-8")
    with pytest.raises(ConfigError, match="JSON object"):
        AgentConfig.from_file(bad)
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigError, match="valid JSON"):
        AgentConfig.from_file(broken)


def test_from_dict_requires_core_keys(tmp_path: Path):
    with pytest.raises(ConfigError, match="missing required"):
        AgentConfig.from_dict({"server_url": "https://x"})
    with pytest.raises(ConfigError, match="missing required"):
        AgentConfig.from_dict({"api_key": VALID_KEY})


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="Windows DPAPI integration")
def test_windows_config_save_uses_dpapi_and_round_trips(tmp_path: Path):
    share = tmp_path / "share"
    share.mkdir()
    cfg = make_config(tmp_path, roots=[share])
    path = tmp_path / "agent.json"
    cfg.save(path)

    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored["api_key"].startswith(DPAPI_PREFIX)
    assert VALID_KEY not in path.read_text(encoding="utf-8")
    assert AgentConfig.from_file(path) == cfg


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="Windows DPAPI integration")
def test_windows_legacy_plaintext_config_migrates_on_load(tmp_path: Path):
    share = tmp_path / "share"
    share.mkdir()
    path = tmp_path / "legacy.json"
    raw = {
        "server_url": "https://sentinel.lab",
        "api_key": VALID_KEY,
        "file_roots": [str(share)],
    }
    path.write_text(json.dumps(raw), encoding="utf-8")

    loaded = AgentConfig.from_file(path)
    stored_text = path.read_text(encoding="utf-8")
    stored = json.loads(stored_text)
    assert loaded.api_key == VALID_KEY
    assert stored["api_key"].startswith(DPAPI_PREFIX)
    assert VALID_KEY not in stored_text
    assert AgentConfig.from_file(path) == loaded
