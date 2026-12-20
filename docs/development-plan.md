# SENTINEL X — Development Plan to Submission-Ready

Goal: make the project reproducible, internally consistent, demonstrable and
honest about what is verified, so it can be submitted and defended.

## Status snapshot

| Area | Code | Linux verification | Hardware/platform verification |
| --- | --- | --- | --- |
| Backend (FastAPI/SQLite/JWT/RBAC/WS) | done | 118 tests pass | n/a |
| Dashboard (React/TS, 13 routes) | done | 9 tests + build + Chromium smoke pass | manual browser check |
| Windows agent + Windows Service mode | done | 44 passed, 2 skipped | **needs real Windows/SCM run** |
| Installer v1.1.0 (Inno Setup) | source done | not buildable on Linux | **needs Windows/ISCC build + install test** |
| ESP32-S3 N16R8 Arduino sketch | done | **compiles** with `arduino-cli` + core 4.0.0 | **needs flash/run on hardware** |
| Public HTTPS/WSS deployment | templates/config docs | n/a | **needs real domain/proxy test** |
| CI + submission docs | added | workflow file + demo guide | verify on push |

## Phase 1 — Submission blockers (Linux, actionable now)

- [x] Fix `scripts/smoke_e2e.py` race where the harness auto-consent can make a
      newly created session `active` before the response is checked.
- [x] Add `.github/workflows/ci.yml` (backend lint/test, agent lint/test,
      dashboard test/build, E2E smoke under `xvfb`).
- [x] Add `scripts/verify.sh` one-command Linux verification.
- [x] Align documentation with implementation:
  - `docs/security.md` (visible opt-in Windows Service is supported; no hidden
    persistence),
  - `docs/architecture.md` (status, topology, non-goals),
  - `firmware/README.md` and `docs/esp32-connection.md` (Arduino workflow, not
    old ESP-IDF menuconfig/personal paths),
  - `docs/hardware.md` (ESP32-S3 N16R8 as chosen target),
  - test counts in `README.md` and `docs/installation.md`.
- [x] Lazy-load dashboard routes to remove the single 879 kB bundle warning.
- [x] Add dashboard unit tests for formatting and client preferences.
- [x] Add `docs/submission-guide.md` (demo script, verification matrix, honest
      limitations, checklist).

**Acceptance:** `./scripts/verify.sh` completes with backend 118 passed, agent
44 passed/2 skipped, dashboard tests/build pass, E2E smoke PASSED.

## Phase 2 — ESP32-S3 N16R8 hardware bring-up

Owner: hardware/board access required.

- [x] Install Arduino-ESP32 core + ArduinoJson 6.21.5 + WebSockets 2.6.1.
- [x] Compile with 16 MB flash / OPI PSRAM / OTA partition scheme on
      Arduino-ESP32 4.0.0 (1,362,176 bytes = 43% of 3 MB app partition); fix
      core-3.x/4.x compatibility issues (`config.h` include order, PSA Crypto
      SHA-256, unified BLE API, OTA result marshalled to loop task).
- [ ] Compile against Arduino-ESP32 3.3.13 as well (compatibility branch added;
      download was interrupted on this network, rerun on a stable connection).
- [ ] Copy `config.example.h` → `config.h` with real Wi-Fi, `wss://` URL,
      device key, CA PEM and OTA public key.
- [ ] Flash and confirm serial log + Wi-Fi connect + `hello.ack`.
- [ ] Confirm passive Wi-Fi and BLE telemetry reaches dashboard Wi-Fi & BLE page.
- [ ] Power-cycle: confirm NVS persistence and auto-reconnect after Wi-Fi loss.
- [ ] Remote `config.update` → `config.ack` with applied values.
- [ ] Signed OTA success and rejection of unsigned/tampered images.
- [x] OTA result handoff: OTA task only downloads/verifies/writes and publishes
      a result flag; the loop task sends `ota.applied` / `ota.failed` so
      `WebSocketsClient` is only used from one task.

**Acceptance:** evidence (serial log + dashboard screenshot) for each item.

## Phase 3 — Windows installer & Service verification

Owner: Windows 10/11 x64 machine required.

- [ ] Run `installer\build.ps1`; produce `SentinelXAgent.exe` and
      `SENTINEL-X-Setup.exe`.
- [ ] Install with `installservice` + `startservice`, `autostart` unchecked:
      `sc qc SentinelXAgent` shows `start= demand`.
- [ ] Reboot: service does not auto-start. Enable via dashboard `service.enable`
      (or reinstall with `autostart` checked), reboot, confirm `start= auto`.
- [ ] Dashboard start/stop/restart/disable/enable + audit entries
      `agent.service.*`.
- [ ] Kill process / stop service unexpectedly; confirm SCM recovery.
- [ ] Confirm DPAPI machine-scope decrypt works for LocalSystem service.
- [ ] Remote screen/terminal/file consent via `WTSSendMessageW`; deny on
      timeout and when no console user is logged in.
- [ ] Upgrade preserves config; uninstall prompts for service/config separately.
- [ ] Confirm visibility in Services/Task Manager and SmartScreen behavior with
      unsigned binary (code-signing is recommended for distribution).

**Acceptance:** checklist in `installer/README.md` executed with notes.

## Phase 4 — Public HTTPS/WSS deployment

- [ ] Real domain + DNS; Caddy or Nginx with Let's Encrypt.
- [ ] Production `.env`: strong secret, `SENTINEL_ENVIRONMENT=production`,
      allowed hosts/origins, `DOCS_ENABLED=false`, loopback uvicorn behind proxy.
- [ ] Confirm internet scan shows only 80/443; 8000 and agent/ESP32 ports closed.
- [ ] Register real agent + ESP32 over `wss://`; verify revocation and disabled
      device close codes.
- [ ] Optional: Cloudflare Tunnel variant if no inbound ports.

**Acceptance:** `docs/remote-access.md` section 7 checklist executed.

## Phase 5 — Optional enhancements (after submission blockers)

- [ ] Intrusion detection: connection patterns and new-listener detection.
- [ ] Opt-in brute-force simulation against a local mock login service only.
- [x] Chromium integration smoke test for all 13 routes and session lifecycle.
- [ ] Docker Compose validation on a Docker-capable host.
- [ ] Enclosure printed-fit verification with final board dimensions.
- [ ] Per-session screen-frame subscription on the dashboard.
