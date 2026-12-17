from __future__ import annotations

import base64
import os
import shutil
import sys
from pathlib import Path

import pytest

from sentinel_agent.errors import AgentError
from sentinel_agent.safety import (
    COMMANDS,
    PathJail,
    is_protected_process,
    parse_command,
    resolve_command_argv,
    run_allowed_command,
)


# ------------------------------------------------------------------ path jail
def test_path_jail_blocks_traversal_and_absolute_outside(tmp_path: Path):
    root = tmp_path / "share"
    root.mkdir()
    sibling = tmp_path / "secret.txt"
    sibling.write_text("top secret", encoding="utf-8")
    (root / "inside.txt").write_text("hello", encoding="utf-8")
    return_from_root = root / "sub"
    return_from_root.mkdir()
    (return_from_root / "nested.txt").write_text("nested", encoding="utf-8")

    jail = PathJail([root])
    assert jail.resolve("inside.txt") == (root / "inside.txt").resolve()
    assert jail.resolve("") == root.resolve()
    assert jail.resolve(str(root / "inside.txt")) == (root / "inside.txt").resolve()

    for bad in ("../secret.txt", "sub/../../secret.txt", str(sibling), "..\\secret.txt"):
        with pytest.raises(AgentError) as exc:
            jail.resolve(bad)
        assert exc.value.code in ("path_traversal", "path_outside_jail")

    with pytest.raises(AgentError) as exc:
        jail.resolve(str(root / "missing.txt"))
    assert exc.value.code == "not_found"


def test_path_jail_rejects_alternate_data_streams_and_nul(tmp_path: Path):
    root = tmp_path / "share"
    root.mkdir()
    jail = PathJail([root])
    for bad in ("file.txt:hidden", "bad\x00name"):
        with pytest.raises(AgentError) as exc:
            jail.resolve(bad)
        assert exc.value.code == "invalid_path"


def test_path_jail_without_roots_refuses_everything():
    jail = PathJail([])
    with pytest.raises(AgentError) as exc:
        jail.resolve("anything")
    assert exc.value.code == "no_file_roots"


def test_path_jail_list_read_write_roundtrip(tmp_path: Path):
    root = tmp_path / "share"
    root.mkdir()
    (root / "a.txt").write_text("alpha", encoding="utf-8")
    sub = root / "sub"
    sub.mkdir()
    (sub / "b.bin").write_bytes(b"\x00\x01\x02binary")
    outside = tmp_path / "outside.txt"
    outside.write_text("nope", encoding="utf-8")

    jail = PathJail([root])
    listing = jail.list_dir("")
    names = [e["name"] for e in listing["entries"]]
    assert names == ["sub", "a.txt"]
    assert listing["parent"] is None
    assert listing["roots"] == [str(root.resolve())]
    assert jail.list_dir("sub")["parent"] == str(root.resolve())

    read = jail.read_file("a.txt", max_bytes=1024)
    assert read["encoding"] == "utf-8" and read["text"] == "alpha"
    assert not read["truncated"]
    assert base64.b64decode(read["data_b64"]) == b"alpha"

    truncated = jail.read_file("a.txt", max_bytes=2)
    assert truncated["truncated"] is True
    assert truncated["bytes_returned"] == 2
    assert truncated["text"] == "al"

    binary = jail.read_file("sub/b.bin", max_bytes=1024)
    assert binary["encoding"] == "base64" and binary["text"] is None
    assert base64.b64decode(binary["data_b64"]).startswith(b"\x00\x01\x02")

    with pytest.raises(AgentError) as exc:
        jail.read_file(str(outside), max_bytes=1024)
    assert exc.value.code == "path_outside_jail"

    payload = base64.b64encode(b"new content").decode()
    written = jail.write_file("sub/new.txt", content_b64=payload, max_bytes=1024)
    assert written["size"] == 11
    assert (sub / "new.txt").read_bytes() == b"new content"
    assert not (sub / ".new.txt.sentinel-tmp").exists()

    with pytest.raises(AgentError) as exc:
        jail.write_file("../escape.txt", content_b64=payload, max_bytes=1024)
    assert exc.value.code == "path_traversal"
    with pytest.raises(AgentError) as exc:
        jail.write_file("sub/new.txt", content_b64=payload, max_bytes=4)
    assert exc.value.code == "file_too_large"
    with pytest.raises(AgentError) as exc:
        jail.write_file("sub/new.txt", content_b64="!!!not-base64!!!", max_bytes=1024)
    assert exc.value.code == "invalid_content"
    with pytest.raises(AgentError) as exc:
        jail.write_file("missing-dir/new.txt", content_b64=payload, max_bytes=1024)
    assert exc.value.code == "not_found"


def test_path_jail_skips_symlink_escaping_root(tmp_path: Path):
    root = tmp_path / "share"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    link = root / "link"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks is not permitted on this machine")
    jail = PathJail([root])
    assert all(e["name"] != "link" for e in jail.list_dir("")["entries"])
    with pytest.raises(AgentError) as exc:
        jail.resolve("link/secret.txt")
    assert exc.value.code == "path_outside_jail"
    with pytest.raises(AgentError) as exc:
        jail.write_file("link/new.txt", content_b64=base64.b64encode(b"x").decode(), max_bytes=100)
    assert exc.value.code == "path_outside_jail"


def test_path_jail_handles_multiple_roots(tmp_path: Path):
    first = tmp_path / "one"
    second = tmp_path / "two"
    first.mkdir()
    second.mkdir()
    (first / "a.txt").write_text("a", encoding="utf-8")
    (second / "b.txt").write_text("b", encoding="utf-8")
    jail = PathJail([first, second])
    assert jail.resolve(str(second / "b.txt")).name == "b.txt"
    assert jail.list_dir(str(second))["parent"] is None
    with pytest.raises(AgentError) as exc:
        jail.resolve("b.txt")  # relative paths resolve inside the first root only
    assert exc.value.code == "not_found"


# ------------------------------------------------------------ command allowlist
@pytest.mark.parametrize(
    "command",
    [
        "hostname",
        "whoami /all",
        "ipconfig /all",
        "systeminfo",
        "systeminfo /fo csv",
        "ping 127.0.0.1",
        "ping 127.0.0.1 -n 2 -w 500",
        "nslookup example.lab",
        "netstat -ano",
        "netstat -a -n",
        "arp -a",
        "arp -a 192.168.56.1",
        "route print",
        "route print -4",
        "tasklist",
        "tasklist /fo csv /nh",
        'tasklist /fi "imagename eq explorer.exe"',
        "getmac /v /fo csv",
    ],
)
def test_command_allowlist_accepts_expected_forms(command: str):
    spec, _ = parse_command(command)
    assert spec.executable in COMMANDS


@pytest.mark.parametrize(
    "command",
    [
        "",
        "cmd /c whoami",
        "powershell -Command whoami",
        "whoami & whoami",
        "hostname | more",
        "whoami > out.txt",
        "ping 127.0.0.1 -t",
        "ping 127.0.0.1 -n 100",
        "ping 127.0.0.1 -w 10",
        "ping -n 1 127.0.0.1",
        "ping 127.0.0.1; calc",
        "ping $(whoami)",
        "ping `whoami`",
        "nslookup",
        "nslookup -type=any example.lab",
        "netstat -ano -x",
        "arp -d",
        "route add 1.1.1.1 mask 255.255.255.255 0.0.0.0",
        "route",
        "tasklist /fi \"imagename eq cmd.exe & calc\"",
        "tasklist /m",
        "whoami /all /extra",
        "systeminfo /s server",
        "ipconfig /release",
        "ipconfig /renew",
        "ipconfig /flushdns",
        "C:\\Windows\\System32\\whoami.exe",
        "hostname\nwhoami",
        "whoami\x00",
        "unknown",
    ],
)
def test_command_allowlist_rejects_dangerous_or_unknown(command: str):
    with pytest.raises(AgentError) as exc:
        parse_command(command)
    assert exc.value.code in ("invalid_command", "command_not_allowed")


def test_resolve_command_argv_finds_allowlisted_executable():
    if shutil.which("hostname.exe") is None and shutil.which("hostname") is None:
        pytest.skip("hostname utility is not available")
    argv = resolve_command_argv("hostname")
    assert len(argv) == 1
    assert Path(argv[0]).name.lower().startswith("hostname")


async def test_run_allowed_command_executes_and_captures_output():
    if shutil.which("hostname.exe") is None and shutil.which("hostname") is None:
        pytest.skip("hostname utility is not available")
    result = await run_allowed_command("hostname", timeout=10, max_output_bytes=4096)
    assert result["exit_code"] == 0
    assert result["timed_out"] is False
    assert result["truncated"] is False
    assert result["stdout"].strip()
    assert "duration_ms" in result


async def test_run_allowed_command_caps_output():
    if sys.platform != "win32" or shutil.which("ping.exe") is None:
        pytest.skip("Windows ping not available")
    result = await run_allowed_command("ping 127.0.0.1 -n 2", timeout=10, max_output_bytes=80)
    assert result["truncated"] is True
    assert len(result["stdout"]) + len(result["stderr"]) <= 160


async def test_run_allowed_command_timeout_kills_process():
    if sys.platform != "win32" or shutil.which("ping.exe") is None:
        pytest.skip("Windows ping not available")
    result = await run_allowed_command("ping 127.0.0.1 -n 10", timeout=1, max_output_bytes=4096)
    assert result["timed_out"] is True
    assert result["duration_ms"] < 5000


async def test_run_allowed_command_refuses_before_spawn():
    with pytest.raises(AgentError) as exc:
        await run_allowed_command("cmd /c echo hi")
    assert exc.value.code == "command_not_allowed"


async def test_run_allowed_command_ping_is_capped():
    if sys.platform != "win32" or shutil.which("ping.exe") is None:
        pytest.skip("Windows ping not available")
    # A short localhost ping to prove argument passing works end to end.
    result = await run_allowed_command("ping 127.0.0.1 -n 1 -w 500", timeout=10, max_output_bytes=4096)
    assert result["exit_code"] == 0
    assert result["stdout"]


# --------------------------------------------------------- protected processes
@pytest.mark.parametrize(
    "pid, name",
    [
        (0, "System Idle Process"),
        (4, "System"),
        (100, "csrss.exe"),
        (101, "LSASS.EXE"),
        (102, "winlogon.exe"),
        (103, "services.exe"),
        (104, "svchost.exe"),
        (105, "explorer.exe"),
        (106, "wininit.exe"),
        (107, "smss.exe"),
        (108, "MsMpEng.exe"),
    ],
)
def test_protected_process_denylist(pid: int, name: str):
    assert is_protected_process(pid, name) is True


def test_non_critical_and_own_process():
    assert is_protected_process(12345, "notepad.exe") is False
    assert is_protected_process(os.getpid(), "python.exe") is False
    assert is_protected_process(os.getpid(), "python.exe", own_pid=os.getpid()) is True
    assert is_protected_process(12345, None) is False
