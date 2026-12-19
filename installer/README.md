# SENTINEL X Windows installer (v1.1.0)

Installs the SENTINEL X Windows Agent (`SentinelXAgent.exe`) and optionally
registers the legitimate **Sentinel-X Agent** Windows Service (service key
`SentinelXAgent`). The service is visible in Services (`services.msc`), Task
Manager and `sc query`; it is not hidden and does not bypass Defender,
firewall or any security control.

- **Auto-start is an explicit opt-in.** The `autostart` task is unchecked by
  default. The installer never enables persistence without the operator's
  selection.
- **No admin token is stored.** Create the Agent in the dashboard first and
  paste its one-time `sxk_...` key into the wizard.
- **TLS is required.** The wizard accepts only `https://` or `wss://` backend
  URLs; the Agent keeps certificate verification enabled.

## What setup does

1. Copies `SentinelXAgent.exe` to `{autopf}\SENTINEL X` (normally
   `C:\Program Files\SENTINEL X`). Administrator elevation is required.
2. Collects the backend base URL, one-time Agent key, and a dedicated file
   sharing folder (the Agent's only file root).
3. Writes configuration:
   - `%LOCALAPPDATA%\SentinelX\agent.json` — interactive Agent window, key
     protected with current-user DPAPI (`dpapi:v1:`), ACL restricted to the
     user, SYSTEM and Administrators.
   - `%ProgramData%\SentinelX\agent.json` — only when the service task is
     selected. `key_scope` is `machine`, the key is protected with
     machine-scope DPAPI (`dpapi-machine:v1:`), and the folder ACL grants only
     SYSTEM and Administrators. This is what lets the LocalSystem service
     decrypt its own key.
4. The packaging invokes the bundled Agent with `protect-config [--machine]`
   before activating each configuration file, so the plaintext key is not kept.
5. If the `installservice` task is selected, registers/updates
   `SentinelXAgent` with `sc.exe`:
   - `binPath`: `"<app>\SentinelXAgent.exe" service --config "<ProgramData>\SentinelX\agent.json"`
   - `start= auto` only if `autostart` is checked, otherwise `start= demand`
   - `DisplayName` and `Description`
   - crash recovery: `sc failure ... actions= restart/5000/restart/15000/restart/60000`
     with `failureflag 1` (controlled recovery, not stealth persistence).
6. Starts the service after installation if `autostart` is checked or the
   `startservice` task is selected (both default to starting after install;
   `autostart` itself remains unchecked). Startup is verified by polling the
   service status; a failure shows an error instead of being silent.
7. The optional `launchtray` task launches the interactive Agent window; it is
   unchecked by default.

When `installservice` is not selected, setup removes an existing
`SentinelXAgent` service from a previous version so the installation state
matches the operator's choice.

The local Agent status window uses `%LOCALAPPDATA%\SentinelX\agent.json`, while
the SCM-launched service uses `%ProgramData%\SentinelX\agent.json` and machine
DPAPI. Both connect outbound over WSS to `/ws/agent` with their key.

## Wizard fields and validation

| Field / task | Default | Notes |
| --- | --- | --- |
| Backend base URL | `https://` | Must be `https://` or `wss://` with host, optional valid port; no userinfo, query or fragment; `/ws/agent` is derived automatically |
| One-time Agent key | empty (masked) | Must match `sxk_<12 hex>_<token>` |
| File sharing folder | `%USERPROFILE%\SentinelXShare` | Created if missing; used as the only `file_roots` entry |
| Install Sentinel-X Agent as a Windows Service (`installservice`) | checked | Service appears in Services and Task Manager |
| Start service automatically at Windows boot (`autostart`) | **unchecked** | Opt-in `start= auto`; otherwise `start= demand` |
| Start the service now (`startservice`) | checked | Only acted on when the service task is selected |
| Desktop shortcut (`desktopicon`) | unchecked | |
| Launch interactive Agent now (`launchtray`) | unchecked | |

## Build requirements

- Windows 10/11 x64
- Python 3.12+ on `PATH`
- Inno Setup 6 or 7 (`ISCC.exe` on `PATH` or in its standard install location)
- Internet access the first time, to install packages into
  `installer/.venv-build` (`requirements-build.txt` includes PyInstaller,
  `pywin32==308`, and the Agent runtime dependencies)

From the repository root in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build.ps1
```

`build.ps1` creates the isolated build environment, generates the icon, builds
the single-file `dist\SentinelXAgent.exe` with hidden imports for
`sentinel_agent.service`, `sentinel_agent.rpc` and `pywin32` service modules,
compiles `installer\SENTINEL-X.iss`, and prints SHA-256 hashes for both
artifacts. The destination PC does not need Python.

## Upgrade, configuration preservation and uninstall

- On upgrade, setup stops an existing `SentinelXAgent` service before copying
  files.
- If configuration already exists at the relevant path, the wizard asks whether
  to keep it. **Yes** keeps the existing backend URL/key/settings and skips
  rewriting config; **No** replaces it with the values entered in the wizard.
- **Upgrading from the old v1.0.0 per-user release:** v1.0.0 installed without
  elevation under the user profile and had no service. Uninstall v1.0.0 first
  and choose **No** when asked to remove configuration, then install v1.1.0;
  the `%LOCALAPPDATA%\SentinelX\agent.json` config is reused/preserved.
- Service control from the dashboard ("Sentinel-X Agent" in Devices): start,
  stop, restart, status, disable auto-start (`start= disabled`) and enable
  auto-start (`start= auto`). These call the authenticated agent over its
  outbound WSS RPC (`service.*` methods). Stopping/restarting is deferred ~1 s
  so the RPC reply is delivered before the service stops itself.
- Uninstall asks two separate questions:
  1. Remove the `SentinelXAgent` service? (Yes removes it; No leaves it.)
  2. Remove saved Agent configuration/device keys from `%LOCALAPPDATA%` and
     `%ProgramData%`? (No is the default and keeps them for reinstall.)
- The dedicated file sharing folder and its contents are never deleted by the
  uninstaller.
- Uninstall requires the same elevation used to install the service; otherwise
  Windows will not let `sc delete` remove `SentinelXAgent`.

## Security and compliance notes

- Only an outbound WSS client is used; there is no inbound listening port on
  the Windows host for agent management.
- The service is a normal Windows Service visible to administrators and
  endpoint security tools. It does not tamper with Defender/firewall settings
  or hide from Task Manager.
- Remote screen, terminal and file sessions still require local on-host
  consent. When running as a session-0 service, consent is requested through
  `WTSSendMessageW` on the active console session and denied on timeout or when
  no user is logged in.
- Backend access tokens, refresh tokens and rate limits are handled by the
  backend; see `docs/security.md` and `docs/remote-access.md`.

## Verification status (important)

This v1.1.0 installer and the service-mode Agent were edited on a Linux
workstation. **They have not been compiled with Inno Setup or executed on
Windows in this environment.** The previously published `v1.0.0` installer was
built on Windows with PyInstaller/Inno Setup, but it predates the service,
machine-DPAPI, remote service control and dashboard changes described here.

To verify on a Windows test machine:

1. Run `installer\build.ps1`; confirm `dist\SentinelXAgent.exe` and
   `dist\SENTINEL-X-Setup.exe` are produced.
2. Install with the service task enabled, `autostart` unchecked, and
   `startservice` checked; confirm `sc query SentinelXAgent` reports `RUNNING`
   and `sc qc SentinelXAgent` shows the expected `binPath` and `start= demand`.
3. Confirm the dashboard shows the agent online and telemetry arriving.
4. Reboot: with `start= demand` the service should not auto-start; enable
   auto-start via the dashboard or reinstall with `autostart` checked (or use
   Services), reboot, and confirm it starts at boot without a console window.
5. From the dashboard test restart, stop/start, disable and enable. Confirm
   audit log entries `agent.service.*`.
6. Stop the service/process unexpectedly and confirm SCM recovery restarts it
   after ~5 s.
7. Run setup again over the existing install and confirm the Keep config
   prompt preserves the working configuration.
8. Uninstall both with service removal and config removal, checking each
   prompt and that the sharing folder remains.
9. Check Event Viewer / `sc query` / Task Manager to confirm the service is
   visible and there is no hidden persistence.
