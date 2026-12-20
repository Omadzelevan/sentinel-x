# SENTINEL X — Windows agent

Outbound-only WSS client for monitoring and **consented** remote administration
of an authorised lab workstation. Implemented and tested in Phase 3.

> **Authorised lab use only.** The interactive agent creates no persistence.
> The optional visible `SentinelXAgent` Windows Service is registered only by
> explicit operator choice (auto-start is an unchecked opt-in) and is visible
> in Services and Task Manager. There is no stealth, keylogging, credential
> harvesting, AV-evasion or arbitrary-command functionality.

## What it does

| Area | Implementation |
|---|---|
| Transport | One outbound WebSocket to `/ws/agent`; TLS verification always on (`allow_insecure_ws=true` is an explicit local-lab opt-out). No listening sockets. |
| Reconnect | Capped exponential backoff with jitter (1 s → 60 s); fatal stop on close codes `4401`/`4403` (rotated/deleted key). |
| Telemetry | Real `psutil` CPU/RAM/swap/disk/network/OS/battery samples every 5 s plus on-demand `system.stats`. |
| Network inventory | Interfaces, TCP/UDP endpoints, ARP cache; periodic `arp.update`; `arp.snapshot` for the backend inventory view. |
| Processes | Real process list with a `critical` flag; termination refuses PID ≤ 4, the agent itself and a critical-process denylist. |
| Remote sessions | `screen`, `terminal`, `file`; always created as `pending` and require a local consent dialog. Denied/timed-out requests are denied; unattended hosts deny by default. |
| Screen | Consent-gated JPEG frames via `mss` + Pillow, 1–15 fps, downscaled to ≤1600 px, never written to disk. |
| Terminal | Fixed allowlist (`hostname`, `whoami`, `ipconfig`, `systeminfo`, `ping`, `nslookup`, `netstat`, `arp`, `route`, `tasklist`, `getmac`) with per-command argument validation; no shell, no redirection, no `cmd`/PowerShell; output cap and timeout. |
| Files | All paths resolved inside configured roots; `..`, alternate data streams, symlink/junction escapes and out-of-root paths are rejected; list/read/write only. |
| Audit | Every command (including refusals), file operation and session decision is sent to the backend as a security event; the backend also writes its own audit rows. |
| Visible presence | Always-on-top status window (connection, sessions, file roots) with an Emergency Disconnect button; closing it asks for confirmation. |
| Emergency stop | `Ctrl+Alt+End` global hotkey and the window button close the socket immediately and stop all sessions. |
| Configuration | One JSON file with the API key; ACL-restricted to the current user, SYSTEM and Administrators (`icacls /inheritance:r`). No secret is logged. |
| Installation | Manual/interactive via `init`, or explicit visible Windows Service via the installer / `service install` / dashboard RPC. Auto-start at boot is an explicit unchecked opt-in in the installer; the service is visible in Services/Task Manager and there is no hidden persistence. |

Not implemented here (Phase 6): active port/vuln/brute-force scans. The agent
answers those methods with `unsupported_method` rather than fabricating results.

## Install (on the monitored Windows PC)

For an end-user installer, see [the SENTINEL X Windows installer guide](../installer/README.md).
It provides a per-user wizard, secure backend configuration, Start Menu shortcut,
optional Desktop shortcut, and an uninstaller that preserves configuration and
shared files unless the user chooses to remove the configuration.

The source checkout / developer installation steps below remain available for
development and direct Python use.

From the repository root:

```powershell
cd sentinel-x
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r windows-agent\requirements.txt
pip install -r windows-agent\requirements-dev.txt   # tests + smoke script
```

Register the agent once on the backend (admin):

```powershell
curl -s https://sentinel.lab/api/devices/register `
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" `
  -d '{"name":"LAB-PC","kind":"agent"}'
```

Copy the one-time `api_key` (`sxk_...`) and create the protected config:

```powershell
cd windows-agent
..\.venv\Scripts\python -m sentinel_agent init `
  --server-url https://sentinel.lab `
  --file-root "$env:USERPROFILE\SentinelXShare" `
  --api-key "sxk_..."
```

For a loopback HTTP lab only, add `--allow-insecure-ws` (the agent warns loudly).
Omit `--no-gui` unless you explicitly want a headless run; the default opens the
visible status window.

## Run

```powershell
cd sentinel-x\windows-agent
..\.venv\Scripts\python -m sentinel_agent run
```

- The status window stays on top; the backend marks the device online.
- A remote session request opens a modal consent dialog with a **Deny** and an
  **Allow** button; it auto-denies after 60 seconds.
- `Ctrl+Alt+End`, the red window button, and Ctrl+C all disconnect and stop
  every session. Closing the window asks for confirmation.
- Headless (`--headless`) has no consent dialog: it runs but denies remote
  sessions. Use it only when you understand that trade-off.
- `check` validates config, roots and local metrics without connecting.
- `init --force` replaces an existing config (rotate keys first).

## Windows Service mode

The packaged installer can register the visible **Sentinel-X Agent** service
(`SentinelXAgent`) and requires explicit task selection (auto-start `autostart`
is unchecked by default). Service config lives at
`%ProgramData%\SentinelX\agent.json` with `key_scope: "machine"` and a
machine-scope DPAPI key so the LocalSystem service can decrypt it; the folder
ACL grants only SYSTEM and Administrators. The interactive window keeps using
`%LOCALAPPDATA%\SentinelX\agent.json` with user-scope DPAPI.

Runtime behaviour (`sentinel_agent/service.py`):

- Uses pywin32 `ServiceFramework` via `servicemanager.PrepareToHostSingle`.
- Supervises `AgentRuntime` and restarts it with capped backoff (2 s → 60 s)
  if the runtime exits unexpectedly; SCM recovery actions also restart on
  crashes (5 s / 15 s / 60 s).
- Remote consent from a session-0 service uses `WTSSendMessageW` to the active
  console session and denies on timeout or when no user is logged in.
- `config.update` over the socket accepts allowed keys and replies `config.ack`
  with `applied`, `applied_keys`, `ignored_keys` and `error`.
- RPC methods `service.status/start/stop/restart/disable/enable/install/uninstall`
  are exposed to the dashboard. Stop/restart defer the `sc.exe` call ~1 s so
  the RPC reply is sent before the service stops itself. This code has not been
  executed against a real SCM in this workspace; it is covered by Linux
  platform-guard/mocked tests and must be verified on Windows (see
  `installer/README.md` checklist).

## Tests

```powershell
cd sentinel-x\windows-agent
..\.venv\Scripts\python -m pytest
```

Coverage: config validation/redaction/ACL save, path-jail traversal/ADS/symlink
escape/multi-root, command allowlist accept/deny matrix, command execution,
timeout and output cap, protected-process denylist, monitor shapes and ARP
parsing, real non-critical process termination, consent grant/deny/stop,
screen streaming (injected capture), terminal/file RPCs, RPC error handling and
CLI init/check.

End-to-end against a real backend process (uses a test-only auto-consent
provider; the product agent never auto-approves):

```powershell
cd sentinel-x
.\.venv\Scripts\python scripts\smoke_e2e.py
```

It starts a temporary backend, registers an agent, verifies telemetry, network,
processes, a real screen frame, terminal allow/deny, file list/read/write and
path-traversal refusal, then stops everything.

## Security limits

- The agent runs with the privileges of the account that starts it; run it as a
  standard user, not an administrator, unless you explicitly need otherwise.
- The terminal allowlist is diagnostic only. It is not a general shell.
- File roots are powerful: point them at a dedicated lab folder, never
  `C:\Users\<you>` or a drive root.
- The config file contains the device key. Do not copy it into shared folders.
- The installer uninstaller removes application files and shortcuts; the
  protected config is removed only after an explicit choice, and shared folder
  contents are preserved.
