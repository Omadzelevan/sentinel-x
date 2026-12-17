# SENTINEL X Windows installer

This installer packages the existing Windows Agent and installs it per user on
64-bit Windows 10/11. It does not install a service, scheduled task, startup
entry, or hidden process. The Agent remains visible with its status window and
emergency disconnect control.

## Backend registration and credentials

The existing backend has `POST /api/devices/register`, which requires an
administrator access token and returns a one-time key. It does not expose a
separate unauthenticated device-pairing flow. Register an **Agent** through the
existing administrator dashboard first, then provide the returned `sxk_...`
key to the installer's masked key field. The installer derives `/ws/agent` from
the secure backend base URL. It does not ask for or place an admin token in the
installer.

The key is not passed on the command line or written to build logs. The wizard
writes configuration under `%LOCALAPPDATA%\SentinelX\agent.json`; the installer
removes inherited ACLs and grants access to the current user, SYSTEM, and local
Administrators. On Windows, the Agent encrypts the key with current-user DPAPI
and keeps the JSON file ACL-protected as an additional layer. Existing
plaintext-key configurations remain readable and are migrated when the Agent
loads them. DPAPI data is tied to the Windows user profile; keep the same
profile to reuse the saved configuration, or reinstall with a newly issued key
after changing accounts. Use a dedicated Windows account on shared computers.

If a configuration already exists, setup asks whether to replace it; choosing
No keeps the existing key and settings. New configuration is written to a
temporary file with a restrictive ACL, encrypted by the packaged Agent using
current-user DPAPI, then activated. Setup stops and removes the temporary file
if protection fails.

The wizard requires `https://` or `wss://`; TLS verification remains enabled in
the Agent. Configure `ws://` only by manually preparing the Agent's local
configuration for an isolated lab. The chosen file share folder is added as the
Agent's only file root. Choose a dedicated folder with no unrelated data.
Remote screen, terminal, and file sessions continue to require local consent.

## Build requirements

- Windows 10/11 x64
- Python 3.12 or newer
- Inno Setup 6 or 7 (`ISCC.exe` available on PATH or installed in its standard
  location)
- Internet access for the first build to install Python dependencies

The build script creates `installer/.venv-build`, installs the pinned
PyInstaller and Agent runtime dependencies, generates the SENTINEL X icon, and
builds the single-file
`dist/SentinelXAgent.exe`, compiles `installer/SENTINEL-X.iss`, then verifies
both outputs and prints sizes and SHA-256 hashes. No Python runtime is required
on the destination computer.

From the repository root in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build.ps1
```

The final deliverable is `dist/SENTINEL-X-Setup.exe`. If ISCC is missing, install
Inno Setup from the [official download page](https://jrsoftware.org/inno-setup/downloads)
and rerun the build. The build script never downloads or silently installs
Inno Setup.

## Install and verify

1. In the dashboard, sign in as an administrator and register an Agent. Keep
   the one-time key private.
2. Run `SENTINEL-X-Setup.exe`. Installation is per user and does not need
   administrator rights.
3. Enter the HTTPS/WSS backend base URL, one-time Agent key, and a dedicated
   file sharing folder. The key field is masked.
4. Optionally select a Desktop shortcut and/or launch the visible Agent when
   setup finishes. Launch-after-install is unchecked by default.
5. Confirm the Agent status window reports a secure connection. Check the
   dashboard Agents/Devices view for online state and telemetry.
6. Use the window's emergency disconnect button to stop the session. No
   autostart or persistence is enabled.

## Uninstall and data

The uninstaller removes the application and shortcuts. It asks whether to remove
the saved backend configuration and key; choosing **No** preserves them for a
later reinstall. The file sharing folder and its contents are never deleted by
the uninstaller.

## Exact install and uninstall steps

Install:

1. In the existing dashboard, register an Agent and copy its one-time `sxk_...`
   key. Do not put the key in a command, issue, or build log.
2. Run `dist\SENTINEL-X-Setup.exe` as the intended Windows user.
3. Enter the HTTPS/WSS backend base URL and key, then select a dedicated
   subfolder under that user's profile for file access.
4. Finish setup. Launch the Agent from the final wizard page if desired, or use
   Start → SENTINEL X → SENTINEL X Agent. Confirm its status window and the
   existing dashboard show the connection.

Uninstall:

1. Close the Agent status window.
2. Open Windows Settings → Apps → Installed apps (or Apps & features), select
   SENTINEL X Agent, and choose Uninstall. Alternatively run
   `%LOCALAPPDATA%\Programs\SENTINEL X\unins000.exe` as the installing user.
3. Choose **Yes** to remove `%LOCALAPPDATA%\SentinelX\agent.json` and its saved
   key, or **No** to preserve them. The selected file access folder and its
   contents are preserved either way.

## End-to-end verification report

Only executed checks are reported as passed. A successful build is not an
interactive installation. No test backend or test Agent key was available, so
the WSS/authentication test is **NOT TESTED**.

- Source inspection: installer, build script, Agent configuration, and README.
- Wizard URL validation, masked key, folder picker, and invalid-input handling:
  **NOT TESTED** interactively.
- Clean Windows profile install, Agent launch/config loading, uninstall
  prompts/file removal, and folder preservation: **NOT TESTED** (no isolated
  Windows account or elevated test environment was available; the primary
  profile was not used for an install test).
- Backend WSS connection/authentication: **NOT TESTED** without test service
  and test key.
- DPAPI save/load and plaintext migration: PASS in the Windows test suite and
  in the packaged executable test below.
- Build, SHA-256, and Authenticode status: final recorded values below.

### Final build and test record

**Passed**

- Source inspection of `installer/SENTINEL-X.iss`, `installer/build.ps1`, Agent
  config/security code, and installer/Agent README files.
- `cd windows-agent; ..\.venv\Scripts\python.exe -m pytest tests -q --tb=no`:
  exit code 0 (100% completion; one test was skipped by the existing suite).
  This included Windows DPAPI round-trip and legacy plaintext migration tests.
- Built executable `--version`: printed `sentinel-agent 0.3.0`, exit code 0.
- Packaged executable `protect-config` and `check` on a temporary config with a
  dummy key: exit code 0; on-disk JSON contained the `dpapi:v1:` envelope and
  did not contain the dummy key; offline check reported TLS enabled and
  collected local status. No network connection was attempted.
- Final build command
  `powershell -ExecutionPolicy Bypass -File .\installer\build.ps1 -SkipBuildEnvironment`:
  exit code 0; PyInstaller 6.22.3 / Python 3.14.3 and Inno Setup 7.1.1
  completed successfully.
- Final setup SHA-256:
  `2D7902B5A695DE39552F56F765D538729ACED8188C1EB116D40E70F5983E4B46`.
- Authenticode status: installer **NotSigned**; Agent executable **NotSigned**.

**Failed**

- The first final-build attempt failed during Inno Setup resource update with
  `EndUpdateResource` error 110. A complete retry succeeded; the delivered
  setup is from that successful build.

**Not tested**

- Interactive wizard URL validation, masked key display, folder picker, and
  invalid-input handling.
- Install/uninstall in a clean Windows account, installed GUI Agent startup,
  uninstall configuration prompt, installed-file removal, and actual share
  folder preservation. No isolated Windows account/elevated test environment
  was available; the primary profile was not used for an install test.
- Live backend WSS connectivity and authentication: no test backend/key was
  available. The Agent's offline `check` does not test this.

The generated installer contains no real key. Never put real credentials in
this report.

## Build and test notes

The generated setup contains no real key or backend URL; those are entered at
installation time. This source directory contains the Inno Setup wizard and
PowerShell build script. Build success, executable launching, network
connectivity, and uninstallation must be reported only after those steps are
actually run on Windows.
