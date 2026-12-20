# SENTINEL X — Security Model

> Scope: **authorised laboratory use only.** Every capability in this
> repository is designed for equipment you own or have explicit written
> permission to test.

## 1. Deliberate non-capabilities

SENTINEL X does not implement, and will not accept patches that add:

- Wi-Fi deauthentication, disassociation floods, beacon flooding, evil-twin APs;
- jamming, RF interference or any transmit-abuse of the ESP32 radios;
- credential capture, hash dumping, keylogging or password brute-forcing against
  real services (the brute-force exercise is limited to a **local mock login
  service** started for the lab);
- exploitation, payload delivery, shellcode, reverse shells;
- hidden persistence, stealth, process hiding, log tampering or AV/EDR
  evasion. A **visible, operator-selected** Windows Service is supported and
  documented below; it is never hidden and auto-start is an explicit opt-in;
- hidden or silent installation of the Windows agent.

Anything that cannot be implemented safely is documented as out of scope rather
than shipped half-working.

## 2. Component controls

### 2.1 Backend (`backend/`)

| Threat | Control | Where |
|---|---|---|
| Password cracking after DB theft | argon2id hashes (argon2-cffi defaults), rehash on login when parameters change | `app/core/security.py` |
| Token theft / replay | short-lived JWT access tokens (15 min) bound to a server-side `AuthSession` (`sid`), checked on every request so logout/revocation is immediate | `app/api/deps.py`, `app/api/routes/auth.py` |
| Refresh-token replay | rotating refresh tokens; replay of an already-rotated token revokes the whole session lineage and raises `auth.refresh_reuse` (critical event + audit) | `app/api/routes/auth.py` |
| Password brute force | per-IP sliding-window rate limit on `/auth/login` (default 10/min) **and** per-account lockout after 5 failures for 15 minutes (`423 account_locked` + `Retry-After`) | `app/core/rate_limit.py`, `app/api/routes/auth.py` |
| Credential stuffing / user enumeration | identical `401 invalid_credentials` for unknown users and wrong passwords; a dummy argon2 verification burns the same time for unknown usernames | `app/api/routes/auth.py`, `burn_password_check` |
| Weak passwords | minimum length 12, character-class requirements and a small deny-list; enforced server-side (`422 weak_password`) | `validate_password_strength` |
| JWT in URLs / logs | WebSocket dashboard auth uses single-use, 60-second tickets from `POST /api/auth/ws-ticket`; JWTs never appear in query strings | `app/services/ws_tickets.py` |
| Privilege escalation | three roles (`admin`, `operator`, `viewer`) enforced by FastAPI dependencies; there is no endpoint that lets a non-admin change roles; deactivated users lose access on the next request | `app/api/deps.py` |
| Device-key leakage | API keys are returned exactly once; only an argon2 hash + 16-char lookup prefix are stored; keys can be rotated (old key dies, live socket closed) | `app/services/devices.py`, `app/api/routes/devices.py` |
| Key probing | lookup by prefix + constant-time argon2 verify; failed auth burns a dummy hash | `authenticate_device_key` |
| Unauthorised scanning | **server-side lab allowlist**: targets must be literal IPs/CIDRs (hostnames rejected against DNS rebinding); every expanded host must be inside a configured network; host/port caps; per-user cooldown; per-user rate limit | `app/services/allowlist.py`, `app/api/routes/security.py` |
| Unprotected privileged actions | every privileged action writes to `audit_logs` with actor, IP, outcome and details; audit reads are admin-only | `app/services/audit.py` |
| History tampering via agent keys | agents may submit telemetry/events and answer RPCs; all state-changing administration requires a user JWT | route dependencies |
| Oversized / malformed frames | per-message byte caps, JSON-object requirement, Pydantic validation, unknown types rejected with an `error` frame without dropping the socket | `app/websocket/*` |
| Connection hijack / stale sockets | a second connection for the same device replaces the old one (`4001`), which cannot mark the device offline; key rotation/deletion actively closes the live socket | `app/websocket/hub.py` |
| Secrets in logs | log formatter redacts `Authorization`, `password`, `token`, `api_key`, `secret` fields | `app/core/logging.py` |
| Transport | TLS terminated by uvicorn (see `docs/installation.md`); HSTS/security headers at the reverse proxy; cookies/credentials are not used — bearer tokens only | `app/main.py` |
| Clickjacking / MIME sniffing | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API responses | `app/main.py` |
| DNS rebinding on the backend | `SENTINEL_ALLOWED_HOSTS` enables `TrustedHostMiddleware` (set a real host list in production) | `app/main.py` |
| Cross-origin data theft | CORS restricted to `SENTINEL_CORS_ORIGINS` | `app/main.py` |
| Open API docs in production | `SENTINEL_DOCS_ENABLED=false` | `app/core/config.py` |
| Default admin password | never logged; generated password is written once to `data/initial_admin_password.txt` (0600 where supported) and should be changed at first login | `app/services/bootstrap.py` |

Startup hardening: any device/agent still marked `online` from a previous
process is reset to `offline` before the server accepts traffic, so dashboards
never show stale presence.

### 2.2 WebSocket protocol

- `/ws/agent` — requires `X-Agent-Key` header (or `?key=` fallback for clients
  that cannot set headers; prefer the header so the key does not land in access
  logs). Only `agent`/`virtual` devices may connect.
- `/ws/device` — requires `X-Device-Key`; only `esp32`/`virtual` devices.
- `/ws/dashboard` — requires a single-use ticket from `POST /api/auth/ws-ticket`.
  The socket is push-only and is closed when the backing auth session expires
  or is revoked. Incoming messages other than `ping` are ignored.
- Silent peers are dropped after 3 heartbeat intervals; the server sends `ping`
  and expects `pong`.
- `session.frame` payloads are forwarded in memory to `admin`/`operator`
  dashboards only (never to `viewer` sockets) and **never persisted**. Frames
  are still broadcast to every connected operator/admin dashboard rather than
  only the operator who owns the session; per-session subscription is a
  documented follow-up.

### 2.3 Windows agent (`windows-agent/`)

> Implemented and tested in Phase 3. The list below is the binding rule set the
> agent code is verified against.

- **Outbound-only**: the agent opens a WSS connection to the backend and never
  listens on a network port.
- **TLS verification on**: certificate verification is never disabled;
  `allow_insecure_ws=true` is an explicit local edit for a loopback HTTP lab and
  is logged as an insecure mode.
- **Explicit install + consent**: installed manually by the operator. An
  interactive agent creates no persistence. The optional visible Windows
  Service (`SentinelXAgent`) is registered only when explicitly selected in the
  installer, CLI or dashboard RPC; `autostart` is an unchecked opt-in in the
  installer (`start= demand` by default). Remote screen/terminal/file sessions
  require a modal on-host consent dialog (console-session message box via
  `WTSSendMessageW` when running as a service) and are denied after 60 s
  without an answer. Unattended/headless runs and session-0 services with no
  logged-in console user deny remote sessions.
- **Visible presence**: an always-on-top status window shows connection state,
  active sessions and file roots.
- **Emergency stop**: `Ctrl+Alt+End`, the window button and Ctrl+C immediately
  close the socket and stop every local session.
- **Command allowlist**: the restricted terminal accepts only an explicit list
  of read-only diagnostic commands (`hostname`, `whoami`, `ipconfig`,
  `systeminfo`, `ping` with bounded arguments, `nslookup`, `netstat`, `arp`,
  `route print`, `tasklist`, `getmac`). There is no shell, redirection, piping or
  arbitrary argument. The executable is resolved from `%SystemRoot%\System32`,
  not from `PATH`; timeouts and output caps apply.
- **Directory allowlist / path jail**: the file manager resolves every requested
  path against configured roots and rejects `..`, alternate data streams,
  symlink/junction escapes and out-of-root paths. Reads are capped and writes
  are atomic (temp file + replace) with a 1 MiB limit.
- **Critical-process denylist**: termination refuses PID ≤ 4, the agent itself
  and `System`, `Idle`, `csrss`, `wininit`, `winlogon`, `lsass`, `smss`,
  `services`, `svchost`, `explorer` and Defender services.
- **Secret handling**: the device key lives in one JSON config whose ACL is
  restricted to the current user, SYSTEM and Administrators; the key is not
  logged and CLI output is redacted.
- **Audit**: every terminal command (including refusals), file operation,
  process termination and session decision is reported to the backend as a
  security event, and the backend writes its own audit rows for operator calls.

### 2.4 ESP32-S3 firmware (`firmware/arduino/SentinelX/`)

> Implemented as an Arduino-ESP32 3.x/4.x sketch for ESP32-S3 N16R8; compiled
> cleanly with `arduino-cli` and core 4.0.0 on Linux but **not yet flashed/run
> on physical hardware** in this workspace. See `firmware/arduino/README.md`.

- Device key, Wi-Fi credentials, backend URL and CA certificate live in the
  git-ignored `config.h`; runtime settings (intervals, BLE toggle, Wi-Fi
  credentials) are persisted in NVS namespace `sentinelx`. The device connects
  to the backend over WSS only (`X-Device-Key` header), with mandatory CA
  validation for `wss://`.
- Radio use is passive only: asynchronous passive Wi-Fi scans
  (`WiFi.scanNetworks(async, show_hidden, passive, ...)`) and passive BLE
  scanning (`setActiveScan(false)`). No monitor-mode injection, deauth, beacon
  spam or third-party GATT reads.
- OTA updates are accepted only over HTTPS after both the SHA-256 digest and
  the digital signature verified against `OTA_PUBLIC_KEY_PEM` match; otherwise
  the update is aborted before the boot partition is switched.

## 3. Lab allowlist — how scope is enforced

The allowlist (`SENTINEL_LAB_ALLOWLIST`) is read by the **backend**, never
trusted from a client:

1. Every target must parse as a literal IPv4/IPv6 address or CIDR block.
   Strings such as `localhost` or `example.com` are rejected with
   `400 invalid_target`.
2. The requested network/address must be a subnet of at least one allowlisted
   network (`subnet_of`), otherwise `403 target_not_allowlisted`.
3. The expanded host count is capped by `SENTINEL_SCAN_MAX_HOSTS`, per target
   and in total.
4. Ports are capped by `SENTINEL_SCAN_MAX_PORTS` and must be 1–65535.
5. Per-user cooldown (`SENTINEL_SCAN_MIN_INTERVAL_SECONDS`) and per-user rate
   limit (`SENTINEL_SCAN_RATE_LIMIT_PER_MINUTE`).

Default allowlist: `127.0.0.1/32, ::1/128, 192.168.56.0/24` (loopback and the
VirtualBox host-only range). Change it in `.env` to match your lab subnet; do not
add `0.0.0.0/0`.

## 4. Data handling and retention

- SQLite database in `backend/data/` (WAL mode, foreign keys on, busy timeout).
  Restrict file permissions to the service account.
- Passwords and device keys are stored only as argon2 hashes. The Windows agent
  stores its own device key in a config file restricted with `icacls` to the
  current user, SYSTEM and Administrators.
- JWT signing key comes from `SENTINEL_SECRET_KEY` and is **required** in
  production (startup fails without it).
- Screen frames are ephemeral. Telemetry samples and security events are pruned
  by retention settings (`SENTINEL_TELEMETRY_RETENTION_DAYS`,
  `SENTINEL_EVENT_RETENTION_DAYS`).
- The audit log is append-only through the application (no update/delete
  endpoints).

## 5. Deployment checklist

- [ ] `SENTINEL_ENVIRONMENT=production` and a strong `SENTINEL_SECRET_KEY`
- [ ] TLS certificate configured; plain HTTP only bound to loopback behind a
      TLS-terminating reverse proxy
- [ ] `SENTINEL_DOCS_ENABLED=false`
- [ ] `SENTINEL_ALLOWED_HOSTS` set to the real hostname(s)
- [ ] `SENTINEL_CORS_ORIGINS` set to the dashboard origin only
- [ ] `SENTINEL_LAB_ALLOWLIST` scoped to the lab subnet(s)
- [ ] Bootstrap password changed after first login; `data/initial_admin_password.txt`
      deleted
- [ ] `.env` and `data/` excluded from version control (see `.gitignore`)

## 6. Reporting a security issue

This is a teaching/lab project. If you find a flaw, open an issue describing the
impact and reproduction steps without attaching real credentials or data from
networks you do not own.
