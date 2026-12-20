"""Entry point: ``python -m sentinel_agent``.

Commands
--------
``init``
    Write a protected config file with the one-time API key.
``check``
    Validate config, file roots and local metric collection without connecting.
``run`` (default)
    Connect to the backend with a visible status window (or ``--headless``).
``service``
    Run the agent as a Windows Service (background, auto-reconnect, no GUI).

``init`` and ``run`` never register persistence: the operator starts the agent
interactively and sees the status window. Background auto-start is possible
only through the optional visible ``SentinelXAgent`` Windows Service, which is
registered by explicit operator choice (installer, ``service`` CLI or the
authenticated dashboard RPC) and is visible in Services and Task Manager.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import json
import logging
import signal
import socket
import sys
from pathlib import Path

from sentinel_agent import __version__
from sentinel_agent.config import (
    API_KEY_RE,
    AgentConfig,
    default_config_path,
    default_file_root,
)
from sentinel_agent.errors import AgentError, ConfigError
from sentinel_agent.logging_setup import configure_logging
from sentinel_agent.monitor import Monitor
from sentinel_agent.safety import PathJail
from sentinel_agent.sessions import ConsoleConsentProvider, DenyConsentProvider
from sentinel_agent.ws_client import AgentRuntime

logger = logging.getLogger("sentinel.agent")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-agent",
        description="SENTINEL X Windows agent (authorised lab use only)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    init = sub.add_parser("init", help="create the agent config file")
    init.add_argument("--config", type=Path, default=default_config_path())
    init.add_argument("--server-url", required=True, help="https://host:port of the backend")
    init.add_argument("--api-key", help="one-time key from POST /api/devices/register (prompted if omitted)")
    init.add_argument(
        "--file-root",
        action="append",
        default=[],
        help="directory the file manager may access (repeatable; defaults to ~/SentinelXShare)",
    )
    init.add_argument("--allow-insecure-ws", action="store_true", help="permit ws:// on a local lab only")
    init.add_argument("--consent-mode", choices=("prompt", "deny"), default="prompt")
    init.add_argument("--no-gui", action="store_true", help="do not open the visible status window")
    init.add_argument("--force", action="store_true", help="overwrite an existing config")
    init.add_argument(
        "--key-scope",
        choices=("user", "machine"),
        default="user",
        help="DPAPI scope: 'user' for interactive runs, 'machine' for a Windows Service",
    )

    run = sub.add_parser("run", help="run the agent (default)")
    run.add_argument("--config", type=Path, default=default_config_path())
    run.add_argument("--headless", action="store_true", help="no status window (explicitly less visible)")
    run.add_argument("--service", action="store_true", help="run as Windows Service (background, auto-reconnect)")
    run.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default=None)

    check = sub.add_parser("check", help="validate config and collect one local sample")
    check.add_argument("--config", type=Path, default=default_config_path())

    protect = sub.add_parser("protect-config", help="migrate the config key to Windows DPAPI")
    protect.add_argument("--config", type=Path, default=default_config_path())
    protect.add_argument(
        "--machine",
        action="store_true",
        help="use machine-scope DPAPI (required for the Windows Service / SYSTEM)",
    )

    # Service command - runs the agent as a Windows Service (launched by the SCM)
    service = sub.add_parser("service", help="run the agent as a Windows Service (background, auto-reconnect)")
    service.add_argument("--config", type=Path, default=None, help="service config path (default: ProgramData)")
    return parser


def cmd_init(args: argparse.Namespace) -> int:
    configure_logging("INFO")
    path: Path = args.config
    if path.exists() and not args.force:
        print(f"Config already exists: {path} (use --force to replace)", file=sys.stderr)
        return 1
    api_key = args.api_key
    if not api_key:
        api_key = getpass.getpass("API key (sxk_...): ")
    api_key = api_key.strip()
    if not API_KEY_RE.match(api_key):
        print("API key must look like sxk_<12 hex>_<token>", file=sys.stderr)
        return 1

    roots: list[Path] = []
    if args.file_root:
        for entry in args.file_root:
            root = Path(entry).expanduser()
            if not root.exists() or not root.is_dir():
                print(f"File root does not exist or is not a directory: {entry}", file=sys.stderr)
                return 1
            roots.append(root.resolve())
    else:
        root = default_file_root()
        root.mkdir(parents=True, exist_ok=True)
        marker = root / "README.txt"
        if not marker.exists():
            marker.write_text(
                "This folder is the only directory the SENTINEL X agent may read or write.\n"
                "Put files for the lab here; do not point the agent at your whole profile.\n",
                encoding="utf-8",
            )
        roots.append(root.resolve())
        print(f"Created default file root: {root}")

    raw = {
        "server_url": args.server_url,
        "api_key": api_key,
        "file_roots": [str(r) for r in roots],
        "allow_insecure_ws": bool(args.allow_insecure_ws),
        "consent_mode": args.consent_mode,
        "gui": not args.no_gui,
        "key_scope": args.key_scope,
    }
    try:
        config = AgentConfig.from_dict(raw)
    except ConfigError as exc:
        print(f"Invalid configuration: {exc}", file=sys.stderr)
        return 1
    config.save(path)
    print(f"Wrote protected config: {path}")
    print(json.dumps(config.redacted(), indent=2))
    print(
        "\nNext: start the backend, then run `python -m sentinel_agent run`.\n"
        "No autostart, service or scheduled task was created."
    )
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    configure_logging("INFO")
    try:
        config = AgentConfig.from_file(args.config)
    except ConfigError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 1
    print(f"config: {args.config}")
    print(f"server: {config.websocket_url} (TLS={config.secure_transport})")
    print(f"host: {socket.gethostname()}")
    print("file roots: " + (", ".join(str(r) for r in config.file_roots) or "none configured"))
    try:
        jail = PathJail(config.file_roots)
    except AgentError as exc:
        print(f"file root error: {exc.message}", file=sys.stderr)
        return 1
    if jail.roots:
        listing = jail.list_dir("", limit=5)
        print(f"file root entries: {len(listing['entries'])} (truncated={listing['truncated']})")
    monitor = Monitor()
    stats = monitor.collect_system()
    print(
        f"cpu={stats['cpu_percent']}% memory={stats['memory']['percent']}% "
        f"disks={len(stats['disks'])} processes={stats['process_count']}"
    )
    network = monitor.collect_network()
    print(
        f"interfaces={len(network['interfaces'])} connections={len(network['connections'])} "
        f"arp={len(network['arp'])}"
    )
    return 0


def cmd_protect_config(args: argparse.Namespace) -> int:
    if sys.platform != "win32":
        print("DPAPI config protection is available only on Windows.", file=sys.stderr)
        return 1
    try:
        config = AgentConfig.from_file(args.config)
        if getattr(args, "machine", False):
            config = config.with_updates(key_scope="machine")
        elif config.key_scope == "machine":
            # keep the requested machine scope unless explicitly overridden
            config = config.with_updates(key_scope="machine")
        else:
            config = config.with_updates(key_scope="user")
        config.save(args.config)
        stored = json.loads(args.config.read_text(encoding="utf-8"))
        from sentinel_agent.secure_store import DPAPI_MACHINE_PREFIX, DPAPI_PREFIX

        expected = DPAPI_MACHINE_PREFIX if config.key_scope == "machine" else DPAPI_PREFIX
        if not str(stored.get("api_key", "")).startswith(expected):
            raise ConfigError("key was not written in DPAPI format")
    except (AgentError, OSError, json.JSONDecodeError) as exc:
        message = exc.message if isinstance(exc, AgentError) else str(exc)
        print(f"Could not protect Agent config: {message}", file=sys.stderr)
        return 1
    scope = "local machine (Windows Service)" if config.key_scope == "machine" else "current Windows user"
    print(f"Protected Agent configuration for the {scope}: {args.config}")
    return 0


def cmd_service(args: argparse.Namespace) -> int:
    """Run as a Windows Service (launched by the Service Control Manager).

    The service wrapper supervises ``AgentRuntime``: automatic WSS reconnect,
    automatic recovery after runtime crashes, and on-host consent prompts shown
    to the active console user through a standard Windows message box.
    """
    if sys.platform != "win32":
        print("Windows Service mode is only available on Windows.", file=sys.stderr)
        return 1
    configure_logging("INFO")
    try:
        from sentinel_agent.service import run_service_dispatcher, set_service_runtime_context
    except ImportError as exc:  # pragma: no cover - Windows only
        print(f"Service module not available: {exc}", file=sys.stderr)
        return 1
    set_service_runtime_context(getattr(args, "config", None))
    return run_service_dispatcher()


def _console_status(status: dict) -> None:
    state = status.get("state")
    previous = getattr(_console_status, "_previous", None)
    if state != previous:
        _console_status._previous = state
        logger.info("agent %s (%s)", state, status.get("server"))
    if status.get("last_error") and state != previous:
        logger.warning("last error: %s", status["last_error"])


def _resolve_consent_provider(config: AgentConfig, window, loop):
    if window is not None and not window.failed:
        from sentinel_agent.ui import GuiConsentProvider

        return GuiConsentProvider(window, loop)
    if config.consent_mode == "deny":
        return DenyConsentProvider()
    return ConsoleConsentProvider(config.consent_mode)


def cmd_run(args: argparse.Namespace) -> int:
    try:
        config = AgentConfig.from_file(args.config)
    except ConfigError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 1
    level = (args.log_level or config.log_level).upper()
    configure_logging(level)
    logger.info("SENTINEL X agent %s starting", __version__)
    if config.allow_insecure_ws and not config.secure_transport:
        logger.warning("INSECURE ws:// transport enabled - lab use only")

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    use_gui = config.gui and not args.headless and sys.platform == "win32"
    window = None
    if use_gui:
        from sentinel_agent.ui import AgentWindow

        window = AgentWindow(on_disconnect=lambda: None)
        window.start()
        window.ready.wait(timeout=4)
        if window.failed:
            logger.warning("status window unavailable: %s", window.failed)
            window = None
    elif args.headless:
        logger.warning("headless mode: no visible status window is shown")

    consent_provider = _resolve_consent_provider(config, window, loop)
    runtime = AgentRuntime(
        config,
        consent_provider=consent_provider,
        status_callback=window.post_status if window is not None else _console_status,
    )
    if window is not None:
        window.on_disconnect = lambda: loop.call_soon_threadsafe(
            runtime.request_stop, "operator emergency stop from status window"
        )

    hotkey = None
    if sys.platform == "win32":
        from sentinel_agent.emergency import HotkeyListener

        hotkey = HotkeyListener(
            lambda: loop.call_soon_threadsafe(runtime.request_stop, "Ctrl+Alt+End emergency hotkey")
        )
        hotkey.start()
        hotkey.registered.wait(timeout=2)

    def request_stop(reason: str) -> None:
        if loop.is_running():
            loop.call_soon_threadsafe(runtime.request_stop, reason)

    for sig_name in ("SIGINT", "SIGBREAK", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            with contextlib.suppress(OSError, ValueError):  # pragma: no cover
                signal.signal(sig, lambda *_, name=sig_name: request_stop(f"received {name}"))

    exit_code = 1
    try:
        exit_code = loop.run_until_complete(runtime.run())
    except KeyboardInterrupt:  # pragma: no cover - signal handler usually catches
        logger.warning("interrupted")
    finally:
        with contextlib.suppress(Exception):
            loop.run_until_complete(runtime.stop("agent shutting down"))
        if hotkey is not None:
            hotkey.stop()
        if window is not None:
            window.close()
        try:
            loop.run_until_complete(loop.shutdown_asyncgens())
        finally:
            loop.close()
    logger.info("agent stopped (exit %s)", exit_code)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv if argv is not None else [])
    if args.command == "init":
        return cmd_init(args)
    if args.command == "check":
        return cmd_check(args)
    if args.command == "protect-config":
        return cmd_protect_config(args)
    if args.command == "service":
        return cmd_service(args)
    if args.command == "run":
        if getattr(args, "service", False):
            return cmd_service(args)
        return cmd_run(args)
    if args.command is None:
        # Default to `run` with its defaults.
        args = parser.parse_args(["run", *(argv or [])])
        return cmd_run(args)
    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
