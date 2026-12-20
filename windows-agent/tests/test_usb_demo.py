from unittest.mock import Mock

import pytest

pytest.importorskip("tkinter")
from usb_demo import desk  # noqa: E402


def test_marker(tmp_path):
    marker = tmp_path / desk.MARKER
    marker.parent.mkdir()
    assert not desk.marked(tmp_path)
    marker.write_bytes(desk.TOKEN + b"other")
    assert not desk.marked(tmp_path)
    marker.write_bytes(desk.TOKEN)
    assert desk.marked(tmp_path)


@pytest.mark.parametrize("approve,removed,live", [
    (False, False, True), (True, True, True), (True, False, True), (True, False, False)
])
def test_insertion(monkeypatch, approve, removed, live):
    app = desk.Desk.__new__(desk.Desk)
    app.window = Mock()
    app.drive = app.process = None
    app.live = Mock()
    app.live.get.return_value = live
    app.status = Mock()
    detect = Mock(return_value="E:")
    monkeypatch.setattr(desk, "find_drive", detect)
    monkeypatch.setattr(desk, "agent_config", lambda: "https://example.test")
    launch = Mock()
    launch.return_value.poll.return_value = None
    monkeypatch.setattr(desk.subprocess, "Popen", launch)

    def answer(*args, **kwargs):
        launch.assert_not_called()
        if removed:
            detect.return_value = None
        return approve

    prompt = Mock(side_effect=answer)
    monkeypatch.setattr(desk.messagebox, "askyesno", prompt)
    app.poll()
    app.poll()
    prompt.assert_called_once()
    if approve and live and not removed:
        launch.assert_called_once_with(
            [desk.sys.executable, "-m", "sentinel_agent", "run"], cwd=desk.PROJECT
        )
    else:
        launch.assert_not_called()
    if not approve:
        detect.return_value = None
        app.poll()
        detect.return_value = "E:"
        app.poll()
        assert prompt.call_count == 2


def test_cli_uses_real_arguments(monkeypatch):
    from sentinel_agent import __main__ as cli

    monkeypatch.setattr(cli.sys, "argv", ["sentinel_agent", "check"])
    check = Mock(return_value=0)
    monkeypatch.setattr(cli, "cmd_check", check)
    monkeypatch.setattr(cli, "cmd_run", Mock(side_effect=AssertionError))
    assert cli.main() == 0
    check.assert_called_once()
