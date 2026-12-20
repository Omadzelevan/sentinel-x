# SENTINEL X — Installation (backend + Windows agent)

This guide covers the FastAPI backend with SQLite, JWT/RBAC, audit logging and
WebSocket endpoints, the Windows agent (interactive or Windows Service) with
monitoring and consented remote sessions, the React dashboard, and the
ESP32-S3 Arduino firmware for passive Wi-Fi/BLE monitoring. Public HTTPS/WSS
deployment is covered in [`docs/remote-access.md`](remote-access.md). The
firmware compiles cleanly with `arduino-cli` (Arduino-ESP32 4.0.0) but has not
yet been flashed on real hardware in this workspace; see
[`firmware/arduino/README.md`](../firmware/arduino/README.md).

## 1. Prerequisites

| Component | Requirement |
|---|---|
| OS | Windows 10/11, Linux or macOS (development) |
| Python | 3.12+ (verified on 3.13 and 3.14) |
| OpenSSL | optional, for a local TLS certificate |
| Disk | < 100 MB for the backend + virtualenv |
| Node.js | 20+ (verified on 22.14 / 24.14) + npm for the dashboard |
| ESP32 toolchain | Arduino IDE 2.x or `arduino-cli` with Arduino-ESP32 core 3.x/4.x (only for building the firmware) |

The Windows agent additionally requires Windows 10/11 with Python 3.12+ (the
Linux-compatible agent test subset is verified here on Python 3.13). The
dashboard requires Node.js 20+ + npm. Arduino-ESP32 core 3.x/4.x (Arduino IDE
or `arduino-cli`) is only needed to build the firmware.

For an end-user Windows 10/11 x64 install, use the packaged setup described in
[the Windows installer guide](../installer/README.md); the destination PC does
not need Python. Building the installer requires Python 3.12+ and Inno Setup.

## 2. Layout

```
sentinel-x/
├── backend/            FastAPI app, tests, Alembic migrations
├── docs/               architecture, hardware, security, API, installation, esp32-connection
├── firmware/           ESP32-S3 firmware (Arduino sketch in arduino/SentinelX; legacy ESP-IDF notes)
├── deploy/             Caddy / Nginx HTTPS-WSS reverse proxy templates
├── windows-agent/      Windows monitoring agent + Windows Service (implemented)
├── installer/          PyInstaller + Inno Setup Windows installer
├── dashboard/          React SOC dashboard          (implemented; `npm run build`)
├── hardware/cad/       OpenSCAD enclosure, STL exports, BOM, assembly notes
├── scripts/            smoke_e2e.py, simulate_esp32.py
└── TODO.md
```

## 3. Backend quick start

Unless a step says otherwise, commands run from `sentinel-x/backend/`. The
database path in `.env` is relative to that directory.

### 3.1 Create the environment

```powershell
cd sentinel-x
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # Windows PowerShell
# source .venv/bin/activate            # Linux/macOS
python -m pip install --upgrade pip
pip install -r backend/requirements.txt
pip install -r backend/requirements-dev.txt   # pytest + httpx for the test suite
```

### 3.2 Configure

```powershell
cd backend
Copy-Item .env.example .env
```

Edit `.env`:

- Set `SENTINEL_SECRET_KEY` to a long random value. Generate one with
  `python -c "import secrets;print(secrets.token_urlsafe(48))"`.
  In `development` an ephemeral key is generated if unset (all tokens become
  invalid on restart); production refuses to start without it.
- Set `SENTINEL_LAB_ALLOWLIST` to your **lab** subnet, e.g.
  `127.0.0.1/32,192.168.56.0/24`. Never use `0.0.0.0/0`.
- Leave `SENTINEL_BOOTSTRAP_ADMIN_PASSWORD` blank to have a strong password
  generated on first start. It is written once to
  `backend/data/initial_admin_password.txt` (never logged).

### 3.3 Create the schema

Either run migrations (recommended):

```powershell
python -m alembic upgrade head
```

…or rely on `SENTINEL_AUTO_CREATE_SCHEMA=true` (default in development), which
calls `create_all()` at startup. Migrations are the supported path once you
have data.

### 3.4 Start the server

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Check it:

```powershell
curl http://127.0.0.1:8000/api/health
# {"status":"ok","database":"ok","connected_agents":0,"dashboards":0,...}
```

- API docs: <http://127.0.0.1:8000/docs>
- First admin password: the generated file looks like
  `username: admin` / `password: <generated>`; extract the value with
  `(Get-Content data\initial_admin_password.txt | Select-String '^password: ').Line -replace '^password: ', ''`
  (or use the `SENTINEL_BOOTSTRAP_ADMIN_PASSWORD` you set)
- Log in: `POST /api/auth/login` with the bootstrap username (default `admin`).
  **Change the password immediately** via `POST /api/auth/password` and delete
  the password file.

### 3.5 TLS (recommended even in the lab)

Agents and handhelds must connect over WSS. Generate a self-signed certificate
for the lab host (replace `sentinel.lab`; add the IP as a SAN):

```powershell
openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes `
  -keyout tls/sentinel.key -out tls/sentinel.crt `
  -subj "/CN=sentinel.lab" `
  -addext "subjectAltName=DNS:sentinel.lab,IP:192.168.56.1"
```

Then start uvicorn with TLS:

```powershell
python -m uvicorn app.main:app --host 0.0.0.0 --port 8443 `
  --ssl-keyfile tls/sentinel.key --ssl-certfile tls/sentinel.crt
```

And set `SENTINEL_TLS_CERTFILE` / `SENTINEL_TLS_KEYFILE` if you use a launcher
that reads them. Clients (agent/firmware) must trust this certificate; do not
disable verification.

## 4. Run the tests

Backend:

```powershell
cd sentinel-x/backend
python -m pytest
```

Expected: `118 passed`. The suite covers auth (rotation, reuse detection,
lockout, logout with an expired/missing access token), RBAC, device
registration/rotation, the lab allowlist and port parsing, WebSocket
agent/device/dashboard flows (incl. screen frames not reaching viewers), RPC
round-trips and timeouts, remote sessions incl. consent, option validation and
the terminal/file operation endpoints, scans (unsupported kinds rejected up
front, probe budget, configured default ports), settings validation/fallbacks,
retention purging, serving a built dashboard with SPA fallback, event
acknowledgement, rate limiting, security headers, CORS and TrustedHost, plus
passive Wi-Fi/BLE anomaly detection, incident correlation, signed OTA manifest
relay, agent service RPC control and device revoke/disable/enable.

Windows agent:

```powershell
cd sentinel-x/windows-agent
..\.venv\Scripts\python -m pytest
```

Expected on Linux: **44 passed, 2 skipped** with
`--ignore=tests/test_safety.py` (the ignored module tests Windows-only
filesystem/jail behaviour; the two skipped tests are Windows/SCM-only). This
includes service RPC, config.update handling, machine key-scope config
serialization and service helper guards.

Dashboard:

```powershell
cd sentinel-x\dashboard
npm test          # vitest: 9 passed
npm run build     # tsc -b && vite build → dist/
```

Lint (ruff is configured in both `pyproject.toml` files; run from each project
directory):

```powershell
cd sentinel-x\backend;      ..\.venv\Scripts\python -m ruff check
cd ..\windows-agent;        ..\.venv\Scripts\python -m ruff check
```

Real end-to-end check (starts a temporary backend on a loopback port, registers
an agent, connects the **real** agent WebSocket client, verifies telemetry,
network/process monitoring, a real screen frame, terminal allow/deny, file
list/read/write and path traversal refusal, then tears everything down):

```powershell
cd sentinel-x
.\.venv\Scripts\python scripts\smoke_e2e.py
```

The smoke script supplies a test-only auto-consent provider so no human has to
click Allow; the shipped agent never auto-approves.

Useful variants:

```powershell
python -m pytest -x -q                    # stop at the first failure
python -m pytest tests/test_auth.py -v    # one module
```

## 5. Migrations

```powershell
python -m alembic revision --autogenerate -m "describe change"
python -m alembic upgrade head
python -m alembic check       # fails if models and DB schema have drifted
python -m alembic downgrade -1
```

`backend/alembic/env.py` reads `SENTINEL_DATABASE_URL`, so the same command
works against any database URL without editing `alembic.ini`.

## 6. Configuration reference

All variables are read from the environment or `backend/.env` and are
`SENTINEL_`-prefixed.

| Variable | Default | Purpose |
|---|---|---|
| `SENTINEL_ENVIRONMENT` | `development` | `development`, `test`, `production` |
| `SENTINEL_SECRET_KEY` | — | JWT signing key; required in production |
| `SENTINEL_DATABASE_URL` | `sqlite:///./data/sentinel.db` | SQLAlchemy URL |
| `SENTINEL_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | dashboard origins |
| `SENTINEL_ALLOWED_HOSTS` | `*` | TrustedHost list; set a real host in production |
| `SENTINEL_DOCS_ENABLED` | `true` | disable `/docs` in production |
| `SENTINEL_RATE_LIMIT_ENABLED` | `true` | global switch for limiters |
| `SENTINEL_LOGIN_MAX_ATTEMPTS` | `5` | failures before lockout |
| `SENTINEL_LOGIN_LOCKOUT_MINUTES` | `15` | lockout duration |
| `SENTINEL_ACCESS_TOKEN_TTL_MINUTES` | `15` | access token lifetime |
| `SENTINEL_REFRESH_TOKEN_TTL_DAYS` | `7` | refresh token lifetime |
| `SENTINEL_LAB_ALLOWLIST` | `127.0.0.1/32,::1/128,192.168.56.0/24` | scannable networks |
| `SENTINEL_SCAN_MAX_HOSTS` | `256` | host expansion cap |
| `SENTINEL_SCAN_MAX_PORTS` | `1024` | port cap |
| `SENTINEL_SCAN_MAX_PROBES` | `2048` | cap on `hosts × ports` per scan (backend and agent) |
| `SENTINEL_SCAN_MIN_INTERVAL_SECONDS` | `15` | per-user scan cooldown |
| `SENTINEL_TELEMETRY_RETENTION_DAYS` | `7` | fallback telemetry retention when the DB setting is unreadable |
| `SENTINEL_EVENT_RETENTION_DAYS` | `90` | fallback event retention when the DB setting is unreadable |
| `SENTINEL_RETENTION_ENABLED` | `true` | run the retention worker |
| `SENTINEL_RETENTION_INTERVAL_SECONDS` | `3600` | retention pass interval (min 30 s) |
| `SENTINEL_DASHBOARD_DIST` | empty | path to a built dashboard (`dashboard/dist`) to serve at `/` with SPA fallback |
| `SENTINEL_TRUST_PROXY_HEADERS` | `false` | honour `X-Forwarded-For` for audit/rate limits; enable only behind a trusted proxy that overwrites it |
| `SENTINEL_AGENT_RPC_TIMEOUT_SECONDS` | `5` | agent RPC timeout |
| `SENTINEL_AGENT_TERMINAL_TIMEOUT_SECONDS` | `20` | terminal / file operation timeout |
| `SENTINEL_WS_HEARTBEAT_SECONDS` | `20` | liveness interval |
| `SENTINEL_BOOTSTRAP_ADMIN_*` | `admin` / empty | first administrator |
| `SENTINEL_TLS_CERTFILE`, `SENTINEL_TLS_KEYFILE` | — | optional TLS paths |

## 7. Windows agent setup

End users should use `SENTINEL-X-Setup.exe` (see
[`installer/README.md`](../installer/README.md)). It installs the agent and,
with explicit task selection, registers the visible **Sentinel-X Agent**
Windows Service (`SentinelXAgent`), with auto-start as an opt-in checkbox,
machine-scope DPAPI config in `%ProgramData%\SentinelX\agent.json`, crash
recovery and uninstall support. The manual workflow below is for development.

The interactive agent runs in the foreground of the logged-in user and creates
no persistence unless the Windows Service is explicitly registered (via the
installer, `sentinel_agent service install`, or the dashboard service control).

1. Install its dependencies into the venv:
   `pip install -r windows-agent/requirements.txt` (runtime: psutil, websockets,
   Pillow, mss). `requirements-dev.txt` adds pytest, pytest-asyncio, httpx.
2. Register the device once as admin:
   `POST /api/devices/register {"name":"LAB-PC","kind":"agent"}`. Copy the
   one-time `api_key` (`sxk_…`).
3. On the monitored PC create a protected config:

   ```powershell
   cd sentinel-x\windows-agent
   ..\.venv\Scripts\python -m sentinel_agent init `
     --server-url https://sentinel.lab `
     --file-root "$env:USERPROFILE\SentinelXShare" `
     --api-key "sxk_…"
   ```

   `--allow-insecure-ws` is required for a plain `http://` loopback lab only.
   `--no-gui` and `--headless` exist for explicit headless runs (which deny
   remote sessions because there is no dialog).
4. Validate locally without connecting:
   `..\.venv\Scripts\python -m sentinel_agent check`
5. Run it interactively: `..\.venv\Scripts\python -m sentinel_agent run`.
   For the Windows Service, prepare a machine-scope config with
   `init ... --key-scope machine --config "$env:ProgramData\SentinelX\agent.json"`
   (or copy and run `protect-config --machine`), then as Administrator:
   `SentinelXAgent.exe service install --start-type auto` or use the installer.
   An always-on-top status window shows connection/session state and has an
   **Emergency Disconnect** button; the global hotkey `Ctrl+Alt+End` does the
   same. Remote sessions pop a consent dialog that denies after 60 s.
6. Trust the lab TLS certificate on the Windows host (import the self-signed
   cert into `Cert:\CurrentUser\Root` after verifying its fingerprint) — TLS
   verification is never disabled by the agent.

Full agent reference, security limits and troubleshooting:
[`windows-agent/README.md`](../windows-agent/README.md).

## 8. Dashboard setup

Development (hot reload, proxies `/api` + `/ws` to the backend):

```powershell
cd sentinel-x\dashboard
npm install
$env:SENTINEL_DEV_BACKEND = "http://127.0.0.1:8000"   # optional, this is the default
npm run dev        # open http://127.0.0.1:5173
```

Single-origin production-style serving from the backend:

```powershell
cd sentinel-x\dashboard; npm run build
cd ..\backend
$env:SENTINEL_DASHBOARD_DIST = "..\dashboard\dist"
..\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000/ — /api, /ws, /docs stay on the same origin
```

Sign in with the bootstrap admin (or an operator/viewer account created by an
admin). The dashboard's polling cadence and preferred agent follow the
`dashboard.refresh_ms` and `dashboard.default_agent` global settings.

## 9. ESP32-S3 firmware and simulator

The production-target firmware is the Arduino sketch in
`firmware/arduino/SentinelX/` for **ESP32-S3 N16R8** (16 MB flash, 8 MB PSRAM)
using Arduino-ESP32 core 3.x/4.x (compile-verified with 4.0.0). It performs non-blocking passive Wi-Fi and BLE
scanning, persists config in NVS, connects outbound over WSS with CA
verification, supports remote `config.update` with `config.ack`, reports
capabilities/sensor status in `hello`, runs a task watchdog, and supports
signed OTA (`ota.update` relayed by `POST /api/device/{id}/ota` after HTTPS +
SHA-256 + signature verification). Setup, libraries, build command, signing
commands and unverified-on-hardware status are documented in
[`firmware/arduino/README.md`](../firmware/arduino/README.md).

Protocol-only virtual device (no hardware needed):

```powershell
cd sentinel-x
.\.venv\Scripts\python scripts\simulate_esp32.py --help
```

See [`docs/esp32-connection.md`](esp32-connection.md) for registration
(`kind: "esp32"` or `"virtual"`), the `/ws/device` key header (`X-Device-Key`),
message shapes and simulator options.

## 10. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `SENTINEL_SECRET_KEY must be set in production` | set a strong key or run with `SENTINEL_ENVIRONMENT=development` |
| `503 agent_offline` on monitor endpoints | no agent socket is connected; start one (or check presence in `/api/overview`) |
| `423 account_locked` | wait `Retry-After` seconds or clear the lock via a DB admin shell |
| `403 target_not_allowlisted` | target is outside `SENTINEL_LAB_ALLOWLIST`; update `.env` for your subnet |
| `400 invalid_target` | hostnames/DNS names are deliberately rejected — use literal IPs/CIDRs |
| `database is locked` | another process holds a write; SQLite WAL + 5 s busy timeout usually handle it |
| WebSocket closes with `4401` | wrong/rotated device key; register or rotate again |
| WebSocket closes with `4403` | used an agent key on `/ws/device` (or vice versa) |
| `/docs` returns 404 | `SENTINEL_DOCS_ENABLED=false` |
| CORS error in the browser | add the dashboard origin to `SENTINEL_CORS_ORIGINS` |

## 11. Production notes

- Run behind a TLS-terminating reverse proxy (Caddy/nginx) or with uvicorn TLS; see [`docs/remote-access.md`](remote-access.md) and `deploy/` templates.
- Use a dedicated service account; restrict `backend/data/` permissions.
- Set `SENTINEL_ALLOWED_HOSTS`, `SENTINEL_CORS_ORIGINS`,
  `SENTINEL_DOCS_ENABLED=false`, and a real `SENTINEL_SECRET_KEY`.
- Keep `SENTINEL_LAB_ALLOWLIST` scoped to the lab; scanning is refused outside it.
- Rotate the bootstrap password and delete `data/initial_admin_password.txt`.
- Back up `sentinel.db` (plus `-wal`/`-shm` when the service is stopped).

See `docs/security.md` for the full checklist.
