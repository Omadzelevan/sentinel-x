# SENTINEL X — Submission & Demonstration Guide

This guide is the shortest path to show SENTINEL X working on a fresh machine
and to prove which parts are verified. Everything here is **authorised lab use
only** and uses passive observation / consented remote administration.

## 1. What is actually verified (Linux development workspace)

| Check | Command | Result |
| --- | --- | --- |
| Backend test suite | `cd backend && python3 -m pytest` | **118 passed** |
| Windows agent tests (Linux-compatible subset) | `cd windows-agent && python3 -m pytest --ignore=tests/test_safety.py` | **44 passed, 2 skipped** (Windows/SCM-only) |
| Dashboard unit tests | `cd dashboard && npm test` | **9 passed** |
| Dashboard production build | `cd dashboard && npm run build` | build succeeds, routes code-split |
| End-to-end smoke (real backend + real agent WebSocket) | `python3 scripts/smoke_e2e.py` | **PASSED** |
| All of the above in one command | `./scripts/verify.sh` | runs sequentially |

The same checks are wired into GitHub Actions in `.github/workflows/ci.yml`
(backend, agent, dashboard, and an `xvfb`-backed E2E smoke job).

### Chromium smoke test

After the production build, run these additional checks in the Python
environment used for the agent and backend tests. CI also runs this test.
Leave loopback ports 8127 and 5173 free.

```bash
python3 -m pip install playwright==1.55.0
python3 -m playwright install --with-deps chromium
python3 scripts/smoke_dashboard.py
```

The test uses a temporary SQLite database and Vite preview. It passed on
Linux with system Chromium. It checks sign-in, the live connection, headings
on all 13 routes, sign-out and redirection from the protected audit page.
It uses the Playwright browser when Chromium is absent from PATH.

**Not verified in this workspace (do not claim otherwise in the defense):**

- ESP32-S3 N16R8 on physical hardware: flashing, passive Wi-Fi/BLE scans, TLS
  handshake, NVS persistence, reconnect, signed OTA. The sketch **does compile**
  with `arduino-cli` + Arduino-ESP32 4.0.0 (1.36 MB / 43% of app slot), but it
  has not been run on a board. See `firmware/arduino/README.md`.
- Windows SCM/service execution, DPAPI round-trip, SCM crash recovery, and the
  Inno Setup installer executed on Windows. See `installer/README.md`.
- Public domain / reverse-proxy deployment with real certificates. See
  `docs/remote-access.md`.

## 2. Fresh-machine quick start

### 2.1 Backend

```bash
cd sentinel-x
python3 -m venv .venv
source .venv/bin/activate            # Windows: .\.venv\Scripts\Activate.ps1
pip install -r backend/requirements-dev.txt -r windows-agent/requirements-dev.txt
cd backend
cp .env.example .env                 # set SENTINEL_SECRET_KEY; keep LAB_ALLOWLIST scoped
python3 -m alembic upgrade head      # or rely on SENTINEL_AUTO_CREATE_SCHEMA=true
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

- Health: `curl http://127.0.0.1:8000/api/health`
- First admin password: `backend/data/initial_admin_password.txt` (change it on
  first login and delete the file).
- API docs: `http://127.0.0.1:8000/docs`

### 2.2 Dashboard

Development with hot reload:

```bash
cd dashboard
npm install
npm run dev                          # http://127.0.0.1:5173
```

Single-origin production build served by FastAPI:

```bash
cd dashboard && npm run build
cd ../backend
SENTINEL_DASHBOARD_DIST=../dashboard/dist python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000/
```

## 3. Suggested 10–15 minute demo script

1. **Login & Overview** — sign in as `admin`; show real presence counts, events
   and empty/disconnected states (no mock data).
2. **Device registration** — Devices → Register Agent (`kind: agent`), copy the
   one-time `sxk_...` key. Register an ESP32 device (`kind: esp32`) as well.
3. **Agent online + monitoring** — either run the E2E harness
   (`python3 scripts/smoke_e2e.py`) or configure a real agent with
   `python -m sentinel_agent init` and `run`; show Overview online status,
   Monitoring telemetry and Processes.
4. **Consented remote session** — create a Terminal or File session from Remote
   Sessions. Point out that it starts as `pending_consent`, the agent shows a
   local Allow/Deny dialog, and denied/timed-out requests never run. Run an
   allowlisted command (`hostname`) and show that `cmd /c whoami` is refused by
   the agent with `command_not_allowed`. Demonstrate path-traversal refusal in
   Files.
5. **Audit & Events** — open Security Events and Audit Log to show the
   agent/backend audit trail for the actions just performed.
6. **Scans & Threats** — show lab-allowlist enforcement (targets outside
   `SENTINEL_LAB_ALLOWLIST` are rejected), then the Threat Detection & Defense
   page with persisted incidents/recommendations from wireless/security events.
7. **ESP32 telemetry without hardware** — run the protocol-only simulator:
   ```bash
   python3 scripts/simulate_esp32.py --password '<admin password>' --name "Virtual SENTINEL X"
   ```
   It registers a virtual `esp32` device and streams `hello`/`telemetry`/`pong`
   over `/ws/device`. Use it to show Wi-Fi & BLE pages and remote configuration
   (`telemetry_interval_s`, `ble_enabled`, …). Clearly state that this simulator
   emits no RF observations.
8. **Remote access architecture** — explain the outbound-only WSS model, the
   optional visible Windows Service (`autostart` unchecked opt-in), consent
   gates and the emergency disconnect hotkey (`Ctrl+Alt+End`).

For the real Windows agent/service and real ESP32-S3 hardware steps, follow
`installer/README.md` and `firmware/arduino/README.md` on the target machines.

## 4. Honest limitations to state

- The Windows Service, DPAPI config and installer are implemented and guarded
  by Linux tests/mocks, but have not been executed against a real Windows SCM in
  this workspace.
- The ESP32-S3 Arduino sketch compiles cleanly with `arduino-cli` and
  Arduino-ESP32 4.0.0 for the N16R8 target, but has not been flashed or tested
  on a physical board in this workspace.
- Public HTTPS/WSS is documented with Caddy/Nginx/Cloudflare templates but not
  tested against a live public domain here.
- Brute-force simulation and intrusion detection (connection anomaly / new
  listener) remain future work (`TODO.md`); the backend rejects
  `kind: "bruteforce"` with `400 unsupported_scan` rather than pretending to
  run it.
- Terminal is a fixed diagnostic allowlist, not a general shell; remote sessions
  always require on-host consent.

## 5. Submission checklist

- [ ] `./scripts/verify.sh` passes on the presentation machine
- [ ] `.env` is not committed; no real `config.h`, keys, database or password
      files are tracked (`git status --short` is clean)
- [ ] Dashboard build present/served and login works
- [ ] Demo device registered; simulator or agent online
- [ ] Consent dialog, allowlist refusal and path-jail refusal demonstrated
- [ ] Audit log entries visible
- [ ] Known limitations above stated clearly
