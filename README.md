# SENTINEL X

Owner-operated security monitoring and consented remote administration platform:

- **Windows Agent** (`SentinelXAgent.exe`): outbound-only WSS client for system
  monitoring and consented screen/terminal/file sessions, plus an optional
  legitimate **Sentinel-X Agent** Windows Service (`SentinelXAgent`) with
  auto-start opt-in, crash recovery, DPAPI-protected config and remote
  start/stop/restart/disable/enable controls from the dashboard.
- **ESP32-S3 N16R8 sensor firmware** (Arduino-ESP32 3.x/4.x): passive 2.4 GHz
  Wi-Fi and BLE scanning, NVS configuration, WSS with CA validation, remote
  `config.update`/`config.ack`, task watchdog, auto-reconnect and signed
  HTTPS OTA. Passive only — no deauth, jamming, injection or exploits.
- **FastAPI backend** with SQLite, argon2, JWT rotation, RBAC, rate limiting,
  audit logging, passive wireless anomaly detection, incident/defense
  recommendations and a lab-scoped scan allowlist.
- **React/TypeScript SOC dashboard** wired to real APIs and live WebSocket
  events (explicit disconnected/empty states, no mock data).
- **Inno Setup installer** (v1.1.0 source) for per-machine install, Windows
  Service registration, machine/user DPAPI configuration and preserved config
  on upgrades.

> **Authorised use only.** SENTINEL X has no deauthentication, jamming,
> credential harvesting, exploitation, stealth persistence, Task Manager
> hiding or AV/Defender bypass. The Windows Service and installer are visible
> to administrators and security tools. See [`docs/security.md`](docs/security.md).

## Status — implemented vs verified

| Area | State |
|---|---|
| Backend (FastAPI, SQLite, JWT/RBAC, WS, tests) | ✅ Implemented; **118 tests pass** on Linux |
| Windows agent (monitoring, remote sessions) | ✅ Implemented; **44 tests pass, 2 skipped** on Linux (`--ignore=tests/test_safety.py`; Windows-only tests skipped) |
| Windows Service mode (SCM, DPAPI, RPC control) | ✅ Code written; platform-guarded tests pass; **not run on real Windows/SCM in this workspace** |
| Installer v1.1.0 (`installer/SENTINEL-X.iss`) | ✅ Rewritten; **not compiled with Inno Setup or installed on Windows here** (no Windows/ISCC) |
| Dashboard (13 pages, live WS, production build) | ✅ `npm run build` and **9 vitest tests** pass; lazy-loaded routes; pages for Threat Detection & Defense, service controls, remote config, Wi-Fi/BLE stats |
| ESP32-S3 firmware (Arduino sketch) | ✅ Passive Wi-Fi/BLE, NVS, TLS, signed OTA; **compiled cleanly with `arduino-cli` + Arduino-ESP32 4.0.0** (core 3.x compatibility branch included, only 4.0.0 compile-verified here); **not flashed/run on physical hardware here** |
| Public HTTPS/WSS | ✅ Proxy templates (`deploy/`) + config docs (`docs/remote-access.md`); live public domain/tunnel not tested (no credentials/domain) |
| LAN discovery, threat detection, defense recommendations | ✅ Backend logic + tests; depends on connected agent/sensor for live data |
| E2E lab smoke (`scripts/smoke_e2e.py`) | ✅ Passed on Linux (backend + real agent socket: monitoring, screen frame, terminal, files, events) |
| Enclosure CAD | Parametric design + STL exports; fit awaits real board dimensions |

Only checks actually executed are reported as verified. See
[`TODO.md`](TODO.md) for live tracking.

## Repository layout

```
sentinel-x/
├── backend/           FastAPI backend + pytest suite (118 tests)
├── windows-agent/     Windows agent, Windows Service mode + pytest suite
├── dashboard/         React + TypeScript + Vite dashboard (13 routes)
├── firmware/
│   ├── arduino/SentinelX/   ESP32-S3 Arduino sketch + config.example.h
│   └── README.md            firmware overview
├── installer/         Inno Setup script, PyInstaller build script, README
├── deploy/            Caddy / Nginx HTTPS+WSS reverse proxy templates
├── docs/              architecture, API, security, hardware, ESP32, installation, remote-access
├── hardware/cad/      OpenSCAD enclosure, STL exports, BOM
├── scripts/           smoke_e2e.py, simulate_esp32.py
└── TODO.md
```

## Quick start

```powershell
cd sentinel-x
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
pip install -r windows-agent/requirements.txt -r windows-agent/requirements-dev.txt

cd backend
Copy-Item .env.example .env            # set SENTINEL_SECRET_KEY, SENTINEL_LAB_ALLOWLIST
python -m alembic upgrade head         # or rely on SENTINEL_AUTO_CREATE_SCHEMA=true
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

- Health: `GET http://127.0.0.1:8000/api/health`
- Docs: `http://127.0.0.1:8000/docs` (disable in production with
  `SENTINEL_DOCS_ENABLED=false`)
- First admin password: generated once into `backend/data/initial_admin_password.txt`
  when `SENTINEL_BOOTSTRAP_ADMIN_PASSWORD` is blank. Change it on first login
  and delete the file.

### Dashboard

```powershell
cd sentinel-x\dashboard
npm install
npm run dev        # http://127.0.0.1:5173 (proxies /api and /ws to :8000)
npm run build      # production bundle in dashboard/dist
```

Serve the built dashboard single-origin from the backend:

```powershell
$env:SENTINEL_DASHBOARD_DIST = "..\dashboard\dist"   # relative to backend/
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Tests

```powershell
cd sentinel-x\backend
..\.venv\Scripts\python -m pytest            # 118 passed (Linux verified)

cd ..\windows-agent
..\.venv\Scripts\python -m pytest tests --ignore=tests/test_safety.py
# Linux: all pass; Windows-only safety/DPAPI tests run on Windows

cd ..\dashboard
npm test                                     # vitest (9 tests)
npm run build                                # type-check + production bundle

cd ..\..                                     # repo root
.\.venv\Scripts\python scripts\smoke_e2e.py  # real backend + agent socket E2E
```

On Linux/macOS a single script runs all four verification steps:
`./scripts/verify.sh`. The same checks run in GitHub Actions
(`.github/workflows/ci.yml`).

Windows deployment uses `installer/build.ps1` → `dist\SENTINEL-X-Setup.exe`;
see [`installer/README.md`](installer/README.md). Public connectivity setup is
in [`docs/remote-access.md`](docs/remote-access.md).

## Backend capabilities

- **Auth & sessions**: argon2id passwords, 15-minute access JWTs bound to a
  server-side session, rotating refresh tokens with reuse detection, logout
  even with an expired access token, password change revoking sessions,
  per-IP login rate limit, per-account lockout, single-use WebSocket tickets.
- **RBAC**: `admin`, `operator`, `viewer`; device actions audited.
- **Devices**: register (one-time `sxk_…` key stored only as argon2 hash),
  list/get/rename, rotate key (kills old socket), revoke live sessions,
  disable/enable (disabled devices rejected with close code 4403), delete.
- **WebSockets**: `/ws/agent`, `/ws/device`, `/ws/dashboard` with presence,
  heartbeats, telemetry fan-out, screen-frame relay only to admin/operator,
  device telemetry persistence, config/OTA relay, `config.ack` handling.
- **Windows Service control RPC**: `POST /api/agents/{agent_id}/service/{action}`
  (`install`, `uninstall`, `start`, `stop`, `restart`, `status`, `disable`,
  `enable`) — operator+ authenticated, audited (read-only status is not
  audited), replies over the agent's outbound socket.
- **Remote configuration & OTA**: `POST /api/device/{device_id}/config` sends
  `config.update` via hub; `POST /api/device/{device_id}/ota` validates an
  HTTPS URL, 64-hex SHA-256 and hex signature and relays `ota.update` to an
  ESP32 sensor.
- **Monitoring & remote sessions**: monitor RPCs return `503 agent_offline`
  without an agent (never fake data); session options validated server-side;
  terminal/file endpoints scoped to the active session kind with on-host
  consent.
- **Wireless detection** (`app/services/wireless.py`): persisted alerts for
  `open_network`, `wep_network`, `channel_change`, `evil_twin_indicator`,
  `ble_impersonation` with per-target cooldowns.
- **Threat/defense** (`app/services/threat_detection.py`): high/critical and
  wireless-risk events are correlated into active incidents with correlation
  keys, risk scores, defense actions and recommendations; summary and device
  assessment read from persisted events; incidents can be assigned/resolved.
- **LAN discovery**: ARP/mDNS/SSDP/DHCP observation endpoint persists observed
  devices and emits `network.device.discovered` events.
- **Lab-scoped scanning**: `port`, `vuln`, `arp` only, literal IP/CIDR targets
  inside `SENTINEL_LAB_ALLOWLIST`, probe/host/port caps, cooldown, persisted
  findings/events/audit.
- **Overview**: real counts including `wifi_networks_detected` and
  `ble_devices_detected` from latest telemetry.
- **Global settings, retention worker, audit log, security headers, CORS,
  TrustedHost, gzip, Alembic migrations**.

## Windows agent capabilities

- Outbound-only WSS client with TLS verification, capped reconnect backoff,
  fatal stop on rotated/deleted key, single-flight RPC handling.
- Real telemetry via psutil, network/process inventory with guarded
  termination, allowlisted terminal, jailed file manager, consented screen
  streaming with auto-deny timeout.
- **Windows Service mode** (`sentinel_agent/service.py`):
  - `SentinelXAgent` / display name **Sentinel-X Agent**, visible in Services
    and Task Manager; `sc.exe` install/uninstall/start/stop/restart and
    auto/manual/disabled start type.
  - SCM recovery actions (5 s / 15 s / 60 s) plus supervised runtime restart
    with capped exponential backoff and health tracking.
  - `WindowsSessionConsentProvider` shows a standard console-session message
    box via `WTSSendMessageW` from a session-0 service and denies on timeout or
    when no user is logged in.
  - Config at `%ProgramData%\SentinelX\agent.json`, machine-scope DPAPI key
    (`dpapi-machine:v1:`) with ACL restricted to SYSTEM/Administrators;
    interactive path uses user-scope DPAPI (`dpapi:v1:`).
  - `config.update` support for allowed keys with `config.ack` reporting
    applied/ignored/error keys; invalid changes leave config unchanged.
- Visible status window + emergency disconnect for interactive use.
- Audit trail for commands, file operations and consent decisions.

Details and Windows-specific test notes: [`windows-agent/README.md`](windows-agent/README.md).

## Dashboard pages

13 routes, all backed by real endpoints:

- **Overview** — agent/device presence, events, network inventory, Wi-Fi/BLE
  observation counts.
- **Devices** — register agents/ESP32 devices (one-time keys), rename, rotate
  key, disable/enable, revoke active sessions, **Windows Service control**
  dialog (start/stop/restart/status/disable/enable), **remote configuration**
  dialog.
- **Monitoring & Processes** — live agent telemetry and process list with
  guarded termination.
- **Network & Network Inventory** — LAN discovery and discovered devices.
- **Remote Sessions** — consented screen/terminal/file sessions.
- **Scans & Assessments** — lab-scoped port/vuln/ARP scans.
- **Threat Detection & Defense** — active incidents, detail/resolve, device
  risk assessment + recommendations, all from real threat endpoints.
- **Security Events** — filterable persisted events with acknowledgement.
- **Wi-Fi & BLE** — latest passive Wi-Fi scan and BLE advertisements from the
  ESP32 sensor.
- **Audit Log** (admin) and **Settings** (admin edits; live-refreshed).

Details: [`dashboard/README.md`](dashboard/README.md).

## ESP32-S3 firmware

`firmware/arduino/SentinelX/SentinelX.ino` targets ESP32-S3 N16R8 (16 MB flash,
8 MB PSRAM) with Arduino-ESP32 core 3.x/4.x, ArduinoJson 6.x and WebSockets by
Markus Sattler. Copy `config.example.h` to git-ignored `config.h`, set 2.4 GHz
Wi-Fi defaults, `wss://.../ws/device`, device key and CA certificate. Remote
config keys: `telemetry_interval_s`, `wifi_scan_interval_s`,
`ble_scan_interval_s`, `ble_scan_window_s`, `ble_enabled`, `wifi_ssid`,
`wifi_password`. OTA requires HTTPS + SHA-256 + signature verified against
`OTA_PUBLIC_KEY_PEM` before switching the boot partition.

Setup, OTA signing commands and unverified-hardware caveats:
[`firmware/arduino/README.md`](firmware/arduino/README.md).

## Documentation

| Document | Contents |
|---|---|
| [`docs/remote-access.md`](docs/remote-access.md) | public HTTPS/WSS deployment, Caddy/Nginx/Cloudflare Tunnel, firewall/Defender notes, revocation checklist |
| [`deploy/Caddyfile.example`](deploy/Caddyfile.example), [`deploy/nginx.conf.example`](deploy/nginx.conf.example) | reverse proxy templates |
| [`docs/installation.md`](docs/installation.md) | setup, tests, migrations, config reference, troubleshooting |
| [`docs/architecture.md`](docs/architecture.md) | topology, trust boundaries, wire protocol, data model |
| [`docs/api.md`](docs/api.md) | REST endpoints, roles, errors, WebSocket frames |
| [`docs/security.md`](docs/security.md) | controls, allowlist, non-capabilities, deployment checklist |
| [`docs/esp32-connection.md`](docs/esp32-connection.md) | device registration, `/ws/device` protocol, simulator |
| [`installer/README.md`](installer/README.md) | installer tasks, config paths, upgrade/uninstall, Windows verification steps |
| [`docs/submission-guide.md`](docs/submission-guide.md) | submission/demo script, one-command verification, known limitations, defense checklist |
| [`docs/development-plan.md`](docs/development-plan.md) | prioritized remaining work and acceptance criteria |
| [`TODO.md`](TODO.md) | live task list and verification status |

## License / use

Educational and laboratory use on equipment you own or are explicitly
authorised to test. You are responsible for complying with local law and your
institution's rules.
