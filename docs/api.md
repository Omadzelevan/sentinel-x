# SENTINEL X — HTTP & WebSocket API

Base URL: `https://<host>:8000` (development: `http://127.0.0.1:8000`).

- REST endpoints live under `/api`.
- WebSockets are mounted at the root: `/ws/agent`, `/ws/device`, `/ws/dashboard`.
- Interactive OpenAPI docs: `/docs` (disabled when `SENTINEL_DOCS_ENABLED=false`).

## 1. Conventions

### 1.1 Errors

Every error (including validation and 404s) uses the same envelope:

```json
{
  "error": {
    "code": "invalid_credentials",
    "message": "Invalid username or password",
    "details": null,
    "request_id": "8f14e45fceea167a5a36dedd4bea2543"
  }
}
```

`request_id` mirrors the `X-Request-ID` response header (or the one you sent),
which is also logged server-side. Common codes:

| HTTP | code | Meaning |
|---|---|---|
| 400 | `invalid_target` | target is not a literal IP/CIDR |
| 400 | `target_too_large`, `too_many_hosts`, `too_many_ports` | scan scope exceeds configured caps |
| 400 | `confirmation_required`, `protected_process` | process termination guards |
| 401 | `invalid_credentials` | bad username/password (no user enumeration) |
| 401 | `not_authenticated`, `token_expired`, `token_revoked` | bearer token missing/invalid |
| 401 | `refresh_token_reused` | rotated refresh token replayed; all sessions revoked |
| 403 | `forbidden` | role not allowed |
| 403 | `target_not_allowlisted` | target outside the lab allowlist |
| 404 | `not_found` | resource does not exist |
| 409 | `conflict` | duplicate/blocked operation |
| 423 | `account_locked` | too many failed logins; see `Retry-After` |
| 429 | `rate_limited`, `scan_cooldown` | slow down; `Retry-After` in seconds |
| 502 | `agent_error`, `remote_session_failed`, `command_not_allowed`, `path_traversal`, … | the agent rejected or failed the call; the agent's own error code is preserved |
| 503 | `agent_offline` | no connected agent (no mock data is returned) |
| 504 | `agent_timeout` | the agent did not answer in time |

### 1.2 Authentication

Send `Authorization: Bearer <access_token>` on every REST request except
`/api/health`, `/api/auth/login` and `/api/auth/refresh`.

| Role | Capabilities |
|---|---|
| `viewer` | read devices, monitor, events, scans, settings, overview |
| `operator` | viewer + scans, remote sessions, process terminate, event ack |
| `admin` | operator + device registration/rotation/deletion, users, audit, settings |

### 1.3 Rate limits (defaults)

| Scope | Limit |
|---|---|
| global `/api/*` per IP | 600/min |
| `POST /api/auth/login` per IP | 10/min |
| `POST /api/auth/refresh` per IP | 30/min |
| `POST /api/security/scan` per user | 3/min |

All limits are configurable (`SENTINEL_*_RATE_LIMIT_PER_MINUTE`).

## 2. Auth

### `POST /api/auth/login`

```json
{ "username": "admin", "password": "…" }
```

`username` accepts the username or e-mail. Returns:

```json
{
  "access_token": "…", "refresh_token": "…", "token_type": "bearer",
  "expires_in": 900,
  "user": { "id": 1, "username": "admin", "email": "…", "role": "admin", "is_active": true, "last_login_at": "…" }
}
```

Errors: `401 invalid_credentials`, `403 account_disabled`, `423 account_locked`
(with `Retry-After`), `429 rate_limited`.

### `POST /api/auth/refresh`

```json
{ "refresh_token": "…" }
```

Rotates the token pair. The previous access token is revoked immediately. If a
refresh token that was already rotated is replayed, the whole session lineage is
revoked and `401 refresh_token_reused` is returned.

### `POST /api/auth/logout`

Revokes the calling session. Accepts the access token in the `Authorization`
header and/or a refresh token in the body (`{ "refresh_token": "…" }`). If the
access token is missing, expired or malformed but a valid refresh token is
supplied, the matching session is still revoked, so a browser can always revoke
its session on sign-out. The call is idempotent and always returns `200
{ "ok": true }` for well-formed input.

### `GET /api/auth/me`

Returns the authenticated user.

### `POST /api/auth/password`

```json
{ "current_password": "…", "new_password": "…" }
```

Enforces strength policy (`422 weak_password`). On success, every other session
of the user is revoked and a fresh token pair is returned.

### `POST /api/auth/ws-ticket`

Returns a single-use dashboard WebSocket ticket valid for 60 seconds:

```json
{ "ticket": "…", "url": "/ws/dashboard?ticket=…", "expires_in": 60 }
```

## 3. Devices

Admin-only mutations. Device kinds: `esp32`, `agent`, `virtual`.

### `POST /api/devices/register` — 201

```json
{ "name": "Lab workstation", "kind": "agent" }
```

Response (the only time the key is ever returned):

```json
{
  "device": { "device_id": "…", "name": "…", "kind": "agent", "status": "offline", … },
  "agent_id": "…",
  "api_key": "sxk_…",
  "ws_url": "/ws/agent"
}
```

`agent_id` is `null` for `esp32` devices; `ws_url` is `/ws/device`.

### `GET /api/devices` / `GET /api/devices/{device_id}`

List/read devices with nested `agent` details. Keys are never included.

### `PATCH /api/devices/{device_id}`

`{ "name": "New name" }` (1–64 chars, trimmed).

### `POST /api/devices/{device_id}/rotate-key`

Returns a new one-time `api_key` and immediately closes any live socket for that
device.

### `POST /api/devices/{device_id}/revoke-sessions` (admin)

Closes the device's live WebSocket and stops active remote sessions for its
agent. Returns `{ "ok": true, "device_id": "…", "disconnected": true|false }`;
the device may reconnect with its existing key unless disabled/rotated.

### `POST /api/devices/{device_id}/disable` / `enable` (admin)

Disable sets `status=disabled`, closes the live socket (code 4003), stops
remote sessions, and rejects future authentication with close code 4403.
Enable restores `status=offline` so the device can reconnect. Both audited.

### `DELETE /api/devices/{device_id}` — 204

Deletes the device, its agent binding, telemetry and (cascade) sessions; closes
the live socket.

### Windows Service control (operator+)

`POST /api/agents/{agent_id}/service/{action}` where `action` is one of
`install`, `uninstall`, `start`, `stop`, `restart`, `status`, `disable`,
`enable`. The request is sent as an RPC over the agent's outbound WebSocket
(timeout `SENTINEL_AGENT_RPC_TIMEOUT_SECONDS`). Response shape:

```json
{ "ok": true, "agent_id": "…", "action": "restart", "result": { "scheduled": true, "action": "restart", "message": "…" } }
```

- `status` returns `{ service_name, display_name, status, start_type }`.
- `start`/`stop`/`restart`/`disable`/`enable`/`install`/`uninstall` are
  audited as `agent.service.<action>` (status is not audited).
- Stop/restart are deferred ~1 s by the agent so the RPC reply is delivered
  before the service process exits.
- Invalid action → `400 invalid_service_action`; offline agent → `503`;
  agent-side failure → `502` with the agent error code.
- No agent port is exposed; this works only over the outbound socket.

### Remote device configuration and OTA

- `POST /api/device/{device_id}/config` (operator+) —
  `{ "config": { ... }, "force": false }`; validates the body, relays
  `config.update` over the device WebSocket and returns
  `{ "ok": true, "device_id": "…", "message": "…" }`. The device acknowledges
  with `config.ack`. Agent keys: `telemetry_interval_seconds`,
  `arp_interval_seconds`, `heartbeat_seconds`, `consent_mode`, `screen_fps`,
  `screen_quality`, `screen_monitor`, `log_level`. ESP32 keys:
  `telemetry_interval_s`, `wifi_scan_interval_s`, `ble_scan_interval_s`,
  `ble_scan_window_s`, `ble_enabled`, `wifi_ssid`, `wifi_password`.
- `POST /api/device/{device_id}/ota` (operator+, ESP32 devices only) —
  `{ "url": "https://…", "sha256": "<64 hex>", "signature": "<hex>" }`.
  Backend validates scheme/lengths and relays `ota.update`; firmware verifies
  HTTPS, SHA-256 and signature before switching partitions. Audited as
  `device.ota_update`.

## 4. Monitoring (agent RPC facade)

All endpoints accept `?agent_id=`; when omitted and exactly one agent is online
it is selected automatically. With no agent online they return
`503 agent_offline` — never fabricated data.

| Endpoint | RPC method | Notes |
|---|---|---|
| `GET /api/monitor/system?persist=true` | `system.stats` | persisted as a telemetry sample by default |
| `GET /api/monitor/network` | `network.info` | interfaces, connections, ARP |
| `GET /api/monitor/processes` | `process.list` | includes a `critical` flag from the agent |
| `GET /api/monitor/history?minutes=60&limit=300` | — | reads persisted samples |
| `POST /api/monitor/processes/{pid}/terminate` | `process.terminate` | operator; `{"confirm": true, "force": false, "agent_id": "…"}`; refuses PID ≤ 4; audited |

## 5. Remote sessions

```json
POST /api/remote/sessions
{ "agent_id": "…", "kind": "screen", "options": { "fps": 5 } }
```

`kind` is `screen`, `terminal` or `file`. The backend asks the agent to start the
session; if the agent requires on-host consent the session is created in
`pending_consent`, otherwise `active`. Returns `201 RemoteSessionOut`.

`options` is validated by the backend **before** the agent lookup:

- `screen` accepts only `fps` (1–15), `quality` (20–90) and `monitor` (0–8),
  all integers. Missing `fps`/`quality` are filled from the validated global
  settings `agent.screen_fps` / `agent.screen_quality` (defaults 2 / 55), and
  the merged options are what is persisted and sent to the agent. The example
  above is stored and dispatched as `{ "fps": 5, "quality": 55 }`.
- `terminal` and `file` accept no options (omit the field or send `{}`).

Unknown keys or out-of-range/wrongly typed values return
`400 invalid_session_options`.

- `GET /api/remote/sessions?active=true&limit=50` — list (viewer+).
- `DELETE /api/remote/sessions/{session_id}` — stop (operator+). The backend is
  authoritative: the session is marked `stopped` even if the agent is gone.

State machine: `pending_consent → active → stopped`, plus `denied`, `expired`,
`failed`. The agent resolves consent with a `session.consent` WebSocket frame
(section 8.2); denying it sets `denied` and emits `remote.session.denied`.
Disconnecting an agent stops all of its active/pending sessions with reason
`agent disconnected`.

### Operations inside an active session

These endpoints require an **active, consented** session of the matching `kind`
and an online agent; otherwise they answer `409 consent_required` /
`409 session_not_active` / `409 wrong_session_kind` / `503 agent_offline`
before any RPC is sent. Every call (including agent refusals) writes an audit
row with the actor, IP, path/command and outcome.

| Endpoint | RPC | Body / query |
|---|---|---|
| `POST /api/remote/sessions/{id}/terminal` | `terminal.run` | `{ "command": "ipconfig /all" }` |
| `GET /api/remote/sessions/{id}/files?path=sub` | `file.list` | `path` (default `""` = root) |
| `POST /api/remote/sessions/{id}/files/read` | `file.read` | `{ "path": "notes.txt", "max_bytes": 4096 }` |
| `PUT /api/remote/sessions/{id}/files/write` | `file.write` | `{ "path": "out.txt", "content_b64": "…" }` |

The backend does not interpret commands or paths: the agent independently
enforces its command allowlist and path jail, so a request that passes the
HTTP schema can still be refused with `502` and the agent's error code (for
example `command_not_allowed` or `path_outside_jail`). Responses are
`{ "session_id": "…", "result": { … } }` with the agent payload unchanged.

## 6. Security

### `POST /api/security/scan` — 201 (operator+)

```json
{ "kind": "port", "targets": ["192.168.56.10"], "ports": [22, 80] }
```

- `kind`: `port`, `vuln`, `arp` (mapped to `scan.port`, `scan.vuln`,
  `arp.snapshot` RPCs). The legacy enum value `bruteforce` is rejected with
  `400 unsupported_scan` before any job row is created, because the agent ships
  no credential-audit capability.
- `targets`: 1–16 literal IPs/CIDRs, every expanded host inside the lab
  allowlist; hostnames rejected (`403 target_not_allowlisted` /
  `400 invalid_target`).
- `ports` **or** `port_range` (`"22,80,8000-8100"`), not both. When both are
  omitted the validated `security.scan_default_ports` global setting is used
  (default `22, 80, 443, 445, 3389, 5900, 8080`).
- Limits: hosts ≤ `security.scan_max_hosts` (256), ports ≤
  `security.scan_max_ports` (1024) and `hosts × ports` ≤
  `security.scan_max_probes` (2048; `400 too_many_probes`). The agent enforces
  the same caps locally.
- `options`: free-form object passed to the agent.

All validation happens before the per-user cooldown is consumed and before any
agent is contacted, so malformed requests do not lock the operator out.

Returns the job plus stored findings:

```json
{ "job": { "scan_id": "…", "status": "completed", "summary": { "findings": 2, "by_risk": { "low": 2 } }, … },
  "results": [ { "target": "…", "port": 22, "service": "ssh", "risk": "low", … } ] }
```

If the agent RPC fails the job is stored as `failed` with `error` set and the
endpoint still returns `201` (the job exists); a `scan.failed` event is emitted.

### Events

- `GET /api/security/events?severity=&event_type=&source=&acknowledged=&limit=50&offset=0`
  → `{ items, total, limit, offset, unacknowledged }`.
- `GET /api/security/events/{event_id}`.
- `POST /api/security/events/{event_id}/ack` (operator+) — idempotent; audited;
  broadcast as `security.event.ack`.

### Threat detection and defense

- `GET /api/security/threat/summary` — `{ active_incidents, critical_incidents,
  total_risk_score, devices_at_risk, recent_events_24h, timestamp }`.
- `GET /api/security/threat/incidents/active` — summaries of correlated active
  incidents (`incident_id`, `title`, `severity`, `risk_score`, `event_count`,
  `detected_at`).
- `GET /api/security/threat/incident/{incident_id}` — detail incl.
  `correlation_key` and `defense_actions`.
- `POST /api/security/threat/resolve/{incident_id}` (operator+) — resolves and
  audits. `POST /api/security/threat/assign/{incident_id}/{operator_id}`
  (operator+) assigns. `POST /api/security/threat/incident` (operator+) creates
  an incident from a real persisted event selection.
- `GET /api/security/threat/device/{mac_address}` — risk assessment from
  persisted events (`risk_score`, `level`, `factors`, `recommended_actions`,
  `confidence`, optional device info).
- `GET /api/security/threat/device/{mac_address}/recommendations` — defense
  recommendations derived from the device's observed event types.

High/critical events and wireless indicators (`open_network`, `wep_network`,
`channel_change`, `evil_twin_indicator`, `ble_impersonation`) are emitted into
the event stream and correlated automatically into active incidents with
`correlation_key = "<event_type>:<target>"`, so repeated telemetry attaches to
the existing incident instead of duplicating it.

### Scans and network inventory

- `GET /api/security/scans?limit=25`
- `GET /api/security/scans/{scan_id}` → job + results
- `GET /api/security/network-devices?limit=200` — hosts observed via ARP updates
- `GET /api/security/summary` — counts by severity, unacknowledged, scans, devices
- `POST /api/security/discovery/lan` (operator+) — triggers ARP/mDNS/SSDP/DHCP observation via the agent, persists discovered network devices and emits `network.device.discovered` events

## 7. Administration and system

- `GET /api/audit?limit=50&offset=0&action=&actor_id=` (admin) — audit trail;
  returns `{ items, total, limit, offset }`.
- `GET /api/settings` (any authenticated role) — `{ values, readonly }`. The
  read-only block exposes effective environment policy (allowlist, scan caps
  incl. `security.scan_max_probes`, the fixed `security.require_consent: true`,
  token TTL, environment).
- `PUT /api/settings/{key}` (admin) — `{ "value": … }`. Read-only keys (e.g.
  `security.lab_allowlist`, `security.require_consent`) reject with
  `400 readonly_setting`; unknown keys reject with `400 unknown_setting`;
  malformed values reject with `400 invalid_setting_value`. Changes are
  audited and broadcast as `settings.updated`.

Editable settings (validated on write **and** re-validated on read; a stored
row that fails validation is ignored and the default is used instead):

| Key | Default | Rule |
|---|---|---|
| `dashboard.refresh_ms` | `5000` | integer 1000–60000; dashboard polling cadence |
| `dashboard.default_agent` | `null` | agent id string (≤ 64 chars, trimmed) or `null` |
| `security.scan_default_ports` | `[22, 80, 443, 445, 3389, 5900, 8080]` | non-empty list of unique integers 1–65535 (≤ `scan_max_ports`), sorted |
| `telemetry.retention_days` | `7` | integer 1–365 |
| `events.retention_days` | `90` | integer 1–3650 |
| `agent.screen_fps` | `2` | integer 1–15; default for screen sessions |
| `agent.screen_quality` | `55` | integer 20–90; default for screen sessions |

Booleans are rejected for integer settings. The effective retention windows are
enforced by the retention worker (runs at startup and every
`SENTINEL_RETENTION_INTERVAL_SECONDS`); audit logs are never purged.
- `GET /api/users` (admin) — safe user fields only.
- `GET /api/dashboard/stats` (any authenticated role) — aggregate counters used
  by the SOC header.
- `GET /api/health` — public liveness/readiness: DB check, connected agents,
  dashboard count.
- `GET /api/overview` (any authenticated role) — the dashboard home payload:
  device/session/event counters, recent events, latest scan, allowlist,
  `server_time`.

## 8. WebSocket protocol

### 8.1 Envelope

```json
{ "id": "uuid", "type": "rpc.request", "ts": "2026-12-14T22:00:00+00:00", "data": { } }
```

`id` correlates requests and responses. Unknown types receive an `error` frame;
malformed JSON is rejected without closing the socket.

### 8.2 Agent → backend (`/ws/agent`)

Connect with `X-Agent-Key: sxk_…` (preferred) or `?key=`. On success the server
sends `hello.ack` with `{agent_id, device_id, heartbeat_seconds, server_time}`.

Client frames:

| type | data | Effect |
|---|---|---|
| `hello` | `hostname`, `os_name`, `os_version`, `architecture`, `agent_version`, `capabilities[]`, `consent_required` | updates agent metadata; broadcast `agent.updated` |
| `telemetry` | `{ stats: SystemStats }` | persisted sample + `agent.telemetry` broadcast |
| `event` | `event_type`, `severity`, `title`, `description`, `data` | stored security event + broadcast |
| `arp.update` | `entries: [{ip, mac, vendor?, is_gateway?}]` | upserts network devices (invalid entries skipped) |
| `session.consent` | `{ session_id, consented: bool }` | resolves a `pending_consent` session |
| `session.frame` | `{ session_id, format, data_b64, width?, height?, seq?, monitors? }` | forwarded to `admin`/`operator` dashboards only (never viewers) if the session is active |
| `rpc.response` | `{ ok: true, result }` or `{ ok: false, error: {code, message} }` | answers an `rpc.request` (echo its `id`) |
| `ping` / `pong` | — | liveness |

Server frames: `hello.ack`, `ping`, `pong`, `rpc.request`, `error`.

### 8.3 ESP32 → backend (`/ws/device`)

Connect with `X-Device-Key`. Same envelope. Client frames: `hello`
(`firmware_version`, `platform`, `board`, `capabilities[]`), `telemetry`
(`wifi[]`, `ble[]`, `status{battery_percent, battery_mv, charging, rssi, ip,
connected_ssid, uptime_s, free_heap}`), `event`, `ping`. Raw observations are
fanned out to dashboards as `device.telemetry` and only aggregate counts are
stored on the device record.

### 8.4 Dashboard (`/ws/dashboard?ticket=…`)

Push-only. The ticket is single-use and expires after 60 s; the socket also
closes when the auth session expires or is revoked. First frame is `hello.ack`
with `{user_id, role, heartbeat_seconds, session_expires_at, online_peers}`.
Clients may send `ping` and receive `pong`.

Server-pushed types: `presence`, `agent.updated`, `agent.telemetry`,
`device.updated`, `device.telemetry`, `security.event`, `security.event.ack`,
`remote.session`, `session.frame`, `scan.update`, `network.devices`, `ping`,
`pong`, `error`.

## 9. Examples

```bash
# Login and store tokens (jq optional)
curl -s https://sentinel.lab/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"…"}'

# Register an agent (admin)
curl -s https://sentinel.lab/api/devices/register \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"LAB-PC","kind":"agent"}'

# Current stats (503 if the agent is not connected)
curl -s https://sentinel.lab/api/monitor/system -H "Authorization: Bearer $TOKEN"

# Allowlisted lab scan
curl -s https://sentinel.lab/api/security/scan \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind":"port","targets":["192.168.56.0/29"],"port_range":"22,80,443"}'
```
