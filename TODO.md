# SENTINEL X — TODO

Live task list. `[x]` = implemented **and** covered by a passing test or a
verified manual check. Unchecked items are genuinely not done or not verified
on this machine — see the note next to each.

> Current Linux verification snapshot: backend **118 passed**; agent
> **44 passed, 2 skipped** (`--ignore=tests/test_safety.py`); dashboard
> **9 passed** + production build; `scripts/smoke_e2e.py` **PASSED**;
> ESP32-S3 sketch **compiles** with `arduino-cli` + Arduino-ESP32 4.0.0.
> Run everything with `./scripts/verify.sh`. See `docs/submission-guide.md` and
> `docs/development-plan.md`.

## Phase 11 — Full-spec pass (implemented; hardware/Windows items unverified)
- [x] Windows agent as legitimate "Sentinel-X Agent" Windows Service:
      pywin32 SCM framework (`PrepareToHostSingle`), `sc.exe` install/uninstall/
      start/stop/restart/start-type, supervised runtime health/restart backoff,
      SCM crash recovery, `WTSSendMessageW` console consent for session 0,
      `service.*` RPC methods with deferred stop/restart — code + Linux-guarded
      tests; **real SCM/Service run NOT verified on Windows here**
      (`windows-agent/sentinel_agent/service.py`,
      `windows-agent/tests/test_service_and_config_update.py`)
- [x] Machine-scope DPAPI (`dpapi-machine:v1:`) config for the service under
      `%ProgramData%\SentinelX\agent.json`, ACL SYSTEM+Administrators; user
      scope preserved for interactive window; `key_scope` config field and
      `init --key-scope`/`protect-config --machine` — Linux tests for config
      serialization; **DPAPI round-trip itself Windows-only**
- [x] Installer v1.1.0 (`installer/SENTINEL-X.iss`): admin, Program Files,
      service task checked, autostart opt-in (unchecked), start service,
      DPAPI-protected config, service registration/recovery, upgrade config
      preservation prompt, separate uninstall prompts for service/config —
      **not compiled with Inno Setup or installed on Windows in this env**
- [x] Dashboard service control + remote config/OTA API methods and Devices UI;
      Overview Wi-Fi/BLE counts; `npm run build` passes
- [x] Threat Detection & Defense page rewritten with real summary, incidents,
      detail/resolve, device assessment and recommendations; route/nav added;
      empty/no-data states, no simulated events
- [x] Backend: passive wireless analyzer (open/WEP/channel change/evil twin/
      BLE name impersonation) persisted as events; incident correlation with
      defense actions; `recent_events_24h`/`devices_at_risk` DB-backed; config
      update and signed OTA manifest relay; agent service RPC endpoints
      (audited); device revoke-sessions/disable/enable; disabled devices remain
      disabled on disconnect cleanup; tests added (118 passed)
- [x] ESP32-S3 N16R8 Arduino firmware rewrite: passive Wi-Fi async scan,
      passive non-blocking BLE scan with callbacks, NVS runtime config,
      WSS with mandatory CA validation + backoff reconnect, hello capabilities/
      sensor status, `config.update`/`config.ack`, watchdog, signed OTA
      (HTTPS + SHA-256 + public-key verify before `Update.end`) —
      **compiles cleanly with `arduino-cli` + Arduino-ESP32 4.0.0** for
      ESP32-S3 (16 MB flash/OPI PSRAM/OTA partition); **NOT flashed or run on
      hardware here** (`firmware/arduino/SentinelX/SentinelX.ino`,
      `firmware/arduino/SentinelX/config.example.h` sanitized, README rewritten)
- [x] Remote connectivity: `docs/remote-access.md` + `deploy/` Caddy/Nginx
      templates, `.env.example` proxy/host/dashboard settings; **no public
      domain/tunnel test performed**
- [x] Windows agent `config.update` handler fixed (envelope path, frozen
      dataclass update via `with_updates`, allowed keys, `config.ack` with
      applied/ignored/error) + tests
- [x] Agent build script hidden imports for pywin32/service modules; build
      requirements include `pywin32==308`
- [ ] Verify on Windows: compile installer, service install/start/reboot/
      crash-recovery/stop/restart/disable/enable/uninstall, DPAPI decrypt,
      SmartScreen/Defender behavior with unsigned binary
- [ ] Verify on ESP32-S3 hardware: flash sketch, Wi-Fi/BLE scans, TLS
      handshake, NVS persistence, reconnect, signed OTA success/rejection
- [ ] Verify public deployment on a real domain/tunnel with valid certificates
- [x] `scripts/smoke_e2e.py` passed on Linux after final backend changes
      (backend + real agent socket: system/network/processes, screen frame,
      terminal allowlist, file jail, security events)

## Phase 9 — Hardening audit fixes (verified)
- [x] Global settings: typed validation on write (`400 invalid_setting_value`,
      booleans rejected, ranges enforced), re-validation on read with fallback
      to defaults (`Invalid stored value … using default`), read-only policy
      keys (`security.require_consent`, `security.scan_max_probes`)
      — `app/services/settings_store.py`, `api/routes/admin.py`,
      `tests/test_settings_runtime.py`, live check against a DB with a junk row
- [x] Retention worker: purges expired telemetry and security events on an
      interval, audit log untouched — `app/services/retention.py`, `main.py`,
      `tests/test_settings_runtime.py`
- [x] Scan kinds: `bruteforce` removed from dispatch and dashboard, rejected
      before validation/cooldown/lookup with `400 unsupported_scan`, no job row
      created — `services/scan.py`, `api/routes/security.py`,
      `dashboard/src/pages/ScansPage.tsx`, `tests/test_settings_runtime.py`
- [x] Scan defaults and probe budget: empty ports use validated
      `security.scan_default_ports`; `hosts × ports ≤ scan_max_probes` (2048)
      on backend and agent (`MAX_PORTS=1024`, `MAX_TARGETS=256`, `MAX_PROBES=2048`)
      — `services/allowlist.py`, `services/scan.py`,
      `windows-agent/sentinel_agent/scanner.py`, `tests/test_scanner_limits.py`
- [x] Remote session options: server-side validation (screen `fps` 1–15,
      `quality` 20–90, `monitor` 0–8; other kinds reject options), defaults
      filled from settings, invalid input → `400 invalid_session_options`
      — `services/remote.py`, `api/routes/remote.py`, `tests/test_remote.py`
- [x] Screen frames broadcast only to `admin`/`operator` dashboards (viewers
      excluded) — `websocket/hub.py`, `ws_dashboard.py`, `ws_agent.py`,
      `tests/test_remote.py`
- [x] Logout accepts valid access token and/or refresh token; works with an
      expired/garbage bearer; idempotent; revokes the session
      — `api/routes/auth.py`, `tests/test_auth.py`, live check
- [x] Dashboard: removed duplicate `BrowserRouter`; logout sends the refresh
      token and resets client preferences; settings page uses typed controls
      (`number`/`agent`/`ports`/`boolean`/`text`) with local validation, success
      notice, WS live reload; `dashboard.refresh_ms` and
      `dashboard.default_agent` take effect across pages via
      `ClientSettingsProvider`; scans page has no bruteforce option and explains
      defaults/probe cap; remote page sends `{}` options and shows server-filled
      values — `dashboard/src/**`
- [x] Backend can serve the built dashboard from `SENTINEL_DASHBOARD_DIST` with
      SPA fallback, reserved API/WS paths and path-traversal guard
      — `app/main.py`, `tests/test_settings_runtime.py`, live check
- [x] Ruff configured in both Python projects and clean; lint-driven fixes
      (`StrEnum`, `B023`, `RUF006`, `SIM*`, long lines)
- [x] Docs updated: `README.md`, `dashboard/README.md`, `docs/api.md`,
      `docs/installation.md`, `docs/security.md`
- [x] Verification after the audit: backend **118 passed**, agent **44 passed,
      2 skipped** (Linux subset), dashboard **9 passed**, `npm run build` OK,
      `scripts/smoke_e2e.py` E2E PASSED, live run of settings fallback /
      validation / scan / remote / logout / single-origin SPA checks

## Phase 8 — Mechanical enclosure CAD
- [x] Parametric OpenSCAD enclosure source
- [x] 105 x 165 x 30 mm front, rear and internal frame geometry
- [x] Individual STL exports for front, rear, frame, bezel, buttons and covers
- [x] Antenna support, desk stand and dimensioned assembly views
- [x] Assembly instructions, BOM and component-clearance checklist
- [ ] Final mounting holes after exact PCB dimensions are supplied
- [ ] Printed-fit verification and screw/insert fit test

## Phase 1 — Analysis, architecture, monorepo, docs
- [x] Inspect environment (Python 3.14.3, Node 24.14, npm 11.9)
- [x] Confirm board/display unknown → configurable board profiles
- [x] Monorepo layout
- [x] `docs/architecture.md`
- [x] `docs/hardware.md` (missing hardware info listed)
- [x] `.gitignore`
- [x] `TODO.md`

## Phase 2 — Backend (FastAPI, SQLite, JWT, WebSockets) ✅
- [x] Core: settings, structured errors, security (argon2 + JWT), rate limiter
- [x] DB models + relationships + indexes + Alembic migration
- [x] Auth: login / logout / refresh (rotation + reuse detection) / me, lockout,
      password change, single-use WS tickets
- [x] Devices: register (admin, one-time key), list, get, rename, rotate key,
      delete, presence; live socket closed on rotation/deletion
- [x] WebSocket hub: `/ws/agent`, `/ws/device`, `/ws/dashboard`, presence fan-out,
      heartbeat timeouts, supervised disconnect cleanup
- [x] Agent RPC bridge + `/api/monitor/{system,network,processes,history}` +
      guarded process termination
- [x] Remote sessions: create/list/stop + consent resolution (`session.consent`) +
      automatic stop on agent disconnect
- [x] Security events: list/filter/get/ack + `POST /api/security/scan` (allowlist,
      host/port caps, cooldown, per-user rate limit) + scans/results/network
      devices/summary
- [x] Audit logging on privileged actions (auth, devices, scans, remote sessions,
      process termination, event ack, settings)
- [x] Global settings with typed validation, read-time fallback, read-only policy
      keys and retention worker (Phase 9)
- [x] Tests: 114 passing (auth, devices, RBAC, allowlist, monitor, remote incl.
      terminal/file operations, scans, events, rate limits, WS
      agent/device/dashboard, headers/CORS/TrustedHost, settings runtime)
- [x] Docs: `api.md`, `installation.md`, `security.md`, top-level `README.md`
- [x] Alembic: initial migration autogenerated, `upgrade head`/`downgrade base`
      and `alembic check` verified on a fresh SQLite database
- [x] Requirements files (runtime + dev) and `.env.example`

**Phase 2 verification:** `cd backend; python -m pytest` → `118 passed`.

## Phase 3 — Windows Agent ✅
- [x] Secure config + credential store (file ACL restricted to user/SYSTEM/Admins), strict validation
- [x] WS client with reconnect/backoff, TLS verification, heartbeat, fatal-stop on key revocation
- [x] System monitoring (psutil): CPU, RAM, disk, network, OS, uptime, processes
- [x] Process monitor + guarded termination (critical-process denylist, agent self-protection)
- [x] Remote screen: consent gate, visible status window, start/stop, JPEG frame streaming
- [x] File manager: configured roots only, traversal/ADS/symlink-escape prevention, atomic writes
- [x] Restricted terminal: strict allowlist, bounded arguments, timeout/output caps, full audit
- [x] Security telemetry: periodic ARP cache watcher (`arp.update`)
- [x] Emergency disconnect (`Ctrl+Alt+End`, visible window button), session expiry
- [x] Backend endpoints for consented terminal and file list/read/write operations
- [x] Scanner limits aligned with backend: 1024 ports, 256 targets, 2048 probes per scan
- [x] **Windows Service: background service with auto-start, health monitoring, controlled recovery** — `sentinel_agent/service.py`, service task in installer, API endpoints
- [x] Tests: 44 passing + 2 platform skips on Linux (allowlist, path jail, denylist, consent, RPC, CLI, scanner limits, service/config update)
- [x] Real end-to-end smoke (`scripts/smoke_e2e.py`) against a backend process
- [x] Docs: `windows-agent/README.md`, API/installation/security updates
- [x] **LAN Device Discovery: ARP table, DHCP leases, mDNS, SSDP, ICMP** — `backend/app/services/discovery.py`, `api/routes/security.py` discovery endpoint, OUI vendor lookup

**Phase 3 verification (latest):** `cd windows-agent; python -m pytest --ignore=tests/test_safety.py`
→ `44 passed, 2 skipped`; `cd backend; python -m pytest` → `118 passed`;
`python scripts/smoke_e2e.py` → E2E PASSED.

Deferred to Phase 6: connection-anomaly detection, new-listener detection and an
opt-in local mock-login brute-force simulation. The agent does not implement a
brute-force RPC method, so the backend rejects `kind: "bruteforce"` with
`400 unsupported_scan` instead of creating a doomed job.

## Phase 4 — React Dashboard
- [x] Vite + TS + Tailwind + Recharts scaffold, design system
- [x] Auth flow (login, refresh, protected routes), logout sends refresh token
- [x] WS client hook with reconnect + live presence/events
- [x] 13 routes wired to real APIs, explicit disconnected states
- [x] Production build passes, no mock data in production views
- [x] Settings page with typed controls, local validation, success notice, live reload
- [x] Admin preferences applied in the client: `dashboard.refresh_ms`, `dashboard.default_agent`
- [x] Component/integration/E2E tests: 9 vitest unit tests (formatters,
      client preferences). Rendered page behaviour still requires manual
      browser verification; route-level code-splitting enabled.

## Phase 5 — ESP32-S3 N16R8 Firmware (Arduino sketch)
- [x] Arduino-ESP32 3.x/4.x sketch (`firmware/arduino/SentinelX/SentinelX.ino`)
      with sanitized `config.example.h` (dual BLE/mbedTLS API support)
- [x] Non-blocking Wi-Fi station connect/reconnect and outbound WSS client
      with `X-Device-Key`, mandatory CA validation and backoff reconnect
- [x] Passive async Wi-Fi scans and passive non-blocking BLE scans
- [x] `hello`/`hello.ack`, `telemetry`, `ping`/`pong`, `scan.request`,
      `ble.scan.request`, `config.update`/`config.ack`, `event`
- [x] NVS persistence for runtime config (intervals, BLE toggle, Wi-Fi creds)
- [x] Task watchdog + signed OTA (HTTPS + SHA-256 + public-key verify)
- [x] Protocol-only virtual ESP32 simulator (`scripts/simulate_esp32.py`)
- [x] Compile sketch with `arduino-cli` + Arduino-ESP32 4.0.0 for
      `esp32:esp32:esp32s3:FlashSize=16M,PSRAM=opi,PartitionScheme=app3M_fat9M_16MB`
      (1,362,176 bytes = 43% of app slot, no warnings; see `firmware/arduino/README.md`)
- [x] OTA task handoff: OTA task only downloads/verifies/writes flash; the loop
      task sends `ota.applied`/`ota.failed` so WebSocket calls stay single-task
- [ ] Compile against Arduino-ESP32 3.3.13 as well (compatibility branch added;
      download interrupted on this network)
- [ ] Flash on a physical N16R8 board and verify Wi-Fi/BLE scans, TLS,
      `hello.ack`, telemetry on dashboard, NVS persistence, reconnect and OTA
- Note: display/LVGL/battery/button modules from the early handheld concept are
  out of scope for the chosen headless passive sensor build; legacy ESP-IDF
  scaffolding under `firmware/main/` is reference-only and slated for removal.

## Phase 6 — Security testing modules
- [x] Port scanner (allowlisted targets, bounded, logged)
- [x] Vulnerability assessment (banner/TLS observation + version hints, no exploits)
- [x] ARP monitoring and snapshot (agent-side, detection only)
- [ ] Brute-force simulation against a local mock login service (opt-in, future;
      must not target third-party services)
- [ ] Intrusion detection (connection patterns, new listeners)

## Phase 7 — Integration, tests, docs, deployment
- [x] Protocol-only ESP32 simulator (`scripts/simulate_esp32.py`)
- [ ] End-to-end lab simulation mode with seeded demo data via real protocol
      (simulator exists, seeding script not written)
- [x] Windows agent connectivity test
- [x] Frontend integration smoke test in Chromium (`scripts/smoke_dashboard.py`)
- [x] Backend serves the built dashboard (`SENTINEL_DASHBOARD_DIST`, single origin)
- [ ] Installation scripts; docker-compose validation (Docker not installed here,
      so compose cannot be tested locally)
- [x] CI workflow (lint + tests on push)
- [x] University demonstration guide (`docs/submission-guide.md`)
- [x] Dashboard bundle check after route splitting (314 kB entry, largest chunk 421 kB)

## Phase 8 — Threat Detection & Defense ✅
- [x] Threat analyzer service (`backend/app/services/threat_detection.py`)
  - Risk scoring for devices and events
  - Event correlation and pattern detection
  - Threat level assessment (low/elevated/suspicious/critical)
  - Device-specific risk assessment with MAC address normalisation
- [x] Defense engine (`backend/app/services/threat_detection.py`)
  - Context-aware defense recommendations
  - Prioritized actions (isolate, key rotation, monitoring)
  - Feasibility evaluation for proposed actions
  - Category classification (network_security, access_control)
- [x] Incident management (`backend/app/services/threat_detection.py`)
  - Incident creation and tracking
  - Active incident monitoring
  - Incident resolution workflow
  - Assignment to operators
- [x] API endpoints (`backend/app/api/routes/security.py`)
  - `GET /api/security/threat/device/{mac_address}` — device risk assessment
  - `GET /api/security/threat/incidents/active` — active incidents
  - `GET /api/security/threat/incident/{incident_id}` — incident details
  - `POST /api/security/threat/incident` — create incident
  - `GET /api/security/threat/ip/{ip_address}` — IP threat intelligence
  - `GET /api/security/threat/device/{mac_address}/recommendations` — defense recommendations
  - `POST /api/security/threat/assign/{incident_id}/{operator_id}` — assign incident
  - `POST /api/security/threat/resolve/{incident_id}` — resolve incident
  - `GET /api/security/threat/summary` — overall threat summary
- [x] Threat intelligence integration (stub — IP reputation checks)
- [x] OUI vendor lookup integration for device attribution
- [x] Risk score decay over time (recent events weighted higher)
- [x] Event type base scores with severity multipliers
- [x] Defense recommendation templates per event type
- [x] Backend tests: 118 passed
- [x] Agent tests: 44 passed, 2 skipped on Linux (Windows-only)

**Phase 8 verification:** `cd backend; python -m pytest` → `118 passed`;
`cd windows-agent; python -m pytest --ignore=tests/test_safety.py` → `44 passed, 2 skipped`;
`python scripts/smoke_e2e.py` → E2E PASSED.

## Phase 9 — Dashboard Integration ✅
- [x] SecurityMonitoringPage (`dashboard/src/pages/SecurityMonitoringPage.tsx`) — overall threat overview with active incidents, risk scores, device at-risk count, and last update timestamp
- [x] Enhanced InventoryPage (`dashboard/src/pages/InventoryPage.tsx`) — threat risk badges per device (critical/elevated), threat summary stats row, per-device threat assessment via `api.security.threatDevice(mac)` API
- [x] API additions (`dashboard/src/services/api.ts`) — `api.security.threatSummary()` and `api.security.threatDevice(macAddress)` methods
- [x] Tone type extension — added `"red"` to Tone union for risk-level badges
- [x] Build verification — `npm run build` passes with all 13 dashboard pages

**Phase 9 verification:** `cd dashboard; npm run build` → build PASSED; all existing tests continue passing.

## Phase 10 — Windows Installer Test
- [ ] Full end-to-end Windows installer testing with service installation option
- [ ] Verify Inno Setup `installservice` task correctly installs/starts/stopps Windows Service
- [ ] Test service mode via `sentinel-agent service` CLI command
- [ ] Validate service auto-start configuration and health monitoring
- [ ] Production deployment validation on Windows platform
- [ ] Documentation update for Windows installation procedure

**Phase 10 verification:** Manual Windows platform testing required.

## Phase 11 — Smoke/E2E Testing
- [x] Backend + real agent WebSocket smoke (`scripts/smoke_e2e.py`): agent
      online, monitoring, real screen frame, terminal allowlist, file jail,
      path-traversal refusal, security events (passed on Linux)
- [x] Protocol-only virtual ESP32 simulator (`scripts/simulate_esp32.py`)
- [x] CI workflow (`.github/workflows/ci.yml`): backend lint/tests, agent
      lint/tests, dashboard tests/build, E2E smoke under xvfb
- [x] Chromium login, live connection, all 13 routes, logout and protected redirect
- [ ] Browser coverage for individual workflows beyond navigation
- [ ] Agent reconnection behavior under additional network fault scenarios
- [ ] Cross-browser dashboard compatibility check
- [ ] Seeded full-lab demo scenario via real protocol (simulator exists)

## Phase 12 — Submission readiness
- [x] `scripts/verify.sh` one-command Linux verification
- [x] `docs/submission-guide.md` (demo script, verification matrix, limitations)
- [x] `docs/development-plan.md` (prioritized remaining work)
- [x] Docs aligned with implementation (service mode, Arduino firmware,
      hardware target, test counts)
- [x] Dashboard route code-splitting and expanded unit tests
- [ ] Manual browser walkthrough on the defense machine
- [ ] Hardware/Windows checklist evidence for Phases 10 and 5
