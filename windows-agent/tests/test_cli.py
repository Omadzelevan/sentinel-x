from __future__ import annotations

from pathlib import Path

from sentinel_agent.__main__ import main
from sentinel_agent.config import AgentConfig
from tests.helpers import VALID_KEY


def test_cli_init_check_and_redaction(tmp_path: Path, capsys):
    share = tmp_path / "share"
    share.mkdir()
    config_path = tmp_path / "agent.json"
    rc = main(
        [
            "init",
            "--config",
            str(config_path),
            "--server-url",
            "https://sentinel.lab",
            "--api-key",
            VALID_KEY,
            "--file-root",
            str(share),
            "--no-gui",
        ]
    )
    assert rc == 0
    output = capsys.readouterr().out
    assert VALID_KEY not in output
    assert "sxk_<redacted>" in output
    assert "No autostart" in output
    loaded = AgentConfig.from_file(config_path)
    assert loaded.server_url == "https://sentinel.lab"
    assert loaded.file_roots == (share.resolve(),)
    assert loaded.gui is False

    # Existing config is not silently overwritten.
    assert main(
        [
            "init",
            "--config",
            str(config_path),
            "--server-url",
            "https://sentinel.lab",
            "--api-key",
            VALID_KEY,
        ]
    ) == 1

    rc = main(["check", "--config", str(config_path)])
    assert rc == 0
    check_output = capsys.readouterr().out
    assert "cpu=" in check_output
    assert "interfaces=" in check_output
    assert VALID_KEY not in check_output


def test_cli_rejects_bad_key_and_missing_config(tmp_path: Path, capsys):
    share = tmp_path / "share"
    share.mkdir()
    rc = main(
        [
            "init",
            "--config",
            str(tmp_path / "agent.json"),
            "--server-url",
            "https://sentinel.lab",
            "--api-key",
            "bad-key",
            "--file-root",
            str(share),
        ]
    )
    assert rc == 1
    assert "sxk_" in capsys.readouterr().err
    assert main(["check", "--config", str(tmp_path / "missing.json")]) == 1
