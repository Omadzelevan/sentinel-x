# SENTINEL X — Architecture

> Status: backend, Windows agent (including optional visible Windows Service
> mode), React dashboard, ESP32-S3 Arduino firmware and installer sources are
> implemented; Linux-verified tests pass. Windows SCM/installer execution and
> ESP32-S3 hardware bring-up still require verification on real Windows and
> hardware. Remaining items are tracked in `TODO.md`. This document is the
> source of truth for component boundaries, protocols and trust boundaries.

## 1. Purpose and scope

SENTINEL X is a laboratory-grade, owner-operated platform for:

- portable network/BLE reconnaissance and monitoring on an ESP32-S3 handheld;
- consented monitoring and remote administration of a **single Windows machine**
  (the lab workstation) via an installed agent;
- centralized authentication, event correlation and audit in a FastAPI backend;
- an SOC-style operator dashboard.

The system is designed for an **authorized lab only**. It deliberately omits
offensive capabilities: no deauthentication, jamming, credential harvesting,
exploitation, persistence, stealth or AV evasion. See `docs/security.md`.

## 2. Component topology

```
┌────────────────────┐        ┌──────────────────────────────┐
│  ESP32-S3 N16R8    │        │  Windows workstation         │
│  firmware/arduino/ │        │  windows-agent/              │
│  - passive Wi-Fi   │        │  - monitoring (psutil)       │
│  - passive BLE     │        │  - screen stream (mss)       │
│  - NVS config/OTA  │        │  - file mgr, terminal, procs │
└─────────┬──────────┘        └───────────────┬──────────────┘
          │ WSS (device key)                  │ WSS (agent key)
          │                                   │
          ▼                                   ▼
┌─────────────────────────────────────────────────────────────┐
│                     backend/ (FastAPI)                       │
│  REST /api/*   WSS /ws/device /ws/agent /ws/dashboard        │
│  auth (JWT, argon2) · RBAC · rate limiting · audit log       │
│  agent RPC broker · event bus · scan orchestration           │
└──────────────────────────┬──────────────────────────────────┘
                           │ SQLAlchemy
                           ▼
                     SQLite (WAL)
                           ▲
                           │ REST + WSS (JWT)
┌──────────────────────────┴──────────────────────────────────┐
│  dashboard/ (React + Vite + TS + Tailwind + Recharts)        │
└─────────────────────────────────────────────────────────────┘
```

**Agents never accept inbound connections.** All agent communication is an
outbound WebSocket the agent opens to the backend. This removes the need for
port-forwarding or firewall holes on the monitored host and keeps the attack
surface on the backend, which is the only network-exposed component.

## 3. Trust boundaries

| Boundary | Trust level | Controls |
|---|---|---|
| Browser ↔ backend | untrusted | TLS, JWT access tokens (15 min), refresh rotation, RBAC, rate limiting, CORS allowlist |
| Agent ↔ backend | mutually authenticated | TLS + agent API key (argon2-hashed at rest), server-issued agent id, presence tracking |
| ESP32 ↔ backend | mutually authenticated | TLS + device API key, same hash-at-rest scheme |
| Backend ↔ SQLite | host-local | file permissions, WAL, no network listener |
| Agent ↔ Windows OS | privileged | command allowlist, directory allowlist, critical-process denylist, consent flag, audit |

Nothing outside the backend is reachable from the network. The ESP32 and agent
are *clients*; the dashboard is a *browser client*. There are no inbound
listeners on the handheld or the monitored workstation.

## 4. Wire protocol

### 4.1 Envelope

Every WebSocket frame is a JSON object:

```json
{
  "id": "01J...ULID-or-uuid4",
  "type": "rpc.request",
  "ts": "2026-12-14T22:00:00.000Z",
  "data": { }
}
```

`id` is a correlation id. `type` is one of:

| type | direction | meaning |
|---|---|---|
| `hello` | client → server | first frame, declares agent/device metadata |
| `hello.ack` | server → client | accepted, includes server time and heartbeat interval |
| `rpc.request` | server → agent | method + params, `id` echoed back |
| `rpc.response` | agent → server | `ok: true, result` or `ok: false, error{code,message}` |
| `telemetry` | agent/device → server | periodic snapshot, persisted + fan-out |
| `event` | agent/device → server | security/network event, stored + fan-out |
| `presence` | server → dashboard | device/agent online/offline transition |
| `session.frame` | agent → server → dashboard | base64 JPEG screen frame (never persisted) |
| `session.consent` | agent → server | resolves a `pending_consent` session (granted/denied on host) |
| `arp.update` | agent → server | upserts observed LAN hosts from the agent's ARP cache |
| `ping` / `pong` | both | liveness; server drops silent peers after 3 intervals |
| `error` | server → client | protocol-level error, connection may close afterwards |

### 4.2 REST RPC bridge

`GET /api/monitor/system` is a thin synchronous facade over agent RPC:
the backend asks the connected agent for `system.stats` with a 5 s timeout and
returns the result. If the agent is offline the endpoint returns
`503 agent_offline` — the dashboard renders a disconnected state rather than
fabricated data. This is intentional: **no mock data in production views.**

The same pattern backs process termination and the operations inside a
consented remote session (`terminal.run`, `file.list/read/write`). The backend
only authorises and forwards; the agent re-validates every command and path
locally, and returns its own error code (`command_not_allowed`,
`path_outside_jail`, …) which the API propagates as a `502`.

## 5. Data model (SQLite)

| Table | Purpose | Key indexes |
|---|---|---|
| `users` | operators | `username`, `email` |
| `auth_sessions` | refresh-token lineage + revocation | `jti`, `refresh_jti`, `user_id` |
| `devices` | ESP32 units and agent hosts | `device_id`, `status` |
| `agents` | Windows agent instances bound to a device | `agent_id`, `device_id`, `status` |
| `remote_sessions` | screen/terminal/file sessions | `session_id`, `state`, `agent_id` |
| `security_events` | normalized alerts | `(severity, created_at)`, `event_type` |
| `scan_jobs` / `scan_results` | port/vuln/bruteforce jobs and findings | `scan_id`, `status` |
| `network_devices` | observed LAN hosts | `(ip, mac)`, `last_seen_at` |
| `audit_logs` | every privileged action | `(action, created_at)`, `actor_id` |
| `settings` | scoped configuration | `(scope, scope_id, key)` |
| `telemetry_samples` | rolling metrics for charts | `(agent_id, captured_at)` |

Retention: `telemetry_samples` and `security_events` are pruned by a background
task (default 7 and 90 days). Frames are never written to disk.

## 6. Authentication and authorization

- Passwords: **argon2id** (`argon2-cffi`), per-hash salt, rehash on parameter change.
- Access token: JWT HS256, 15 min TTL, claims `sub`, `role`, `sid`, `typ=access`, `exp`, `iat`, `jti`.
- Refresh token: JWT, 7 days, rotating, bound to `auth_sessions` row; reuse of a
  rotated refresh token revokes the whole lineage (theft detection).
- Logout revokes the session row; access tokens are additionally checked against
  the session (`sid`) so revocation is immediate.
- Lockout: 5 failed logins → 15 min lockout, recorded in `audit_logs`.
- Roles: `admin` (everything incl. device registration/deletion),
  `operator` (monitoring, scans, remote sessions), `viewer` (read-only).
- Agent/device keys: `sxk_<8-char-id>_<32-byte-random>`. Only the argon2 hash is
  stored; the plaintext is returned exactly once at registration.

## 7. Failure modes

| Failure | Behavior |
|---|---|
| Agent offline | monitor endpoints → 503 `agent_offline`; dashboard shows disconnected badge |
| WS drop | exponential backoff reconnect with jitter; presence event to dashboard |
| Backend restart | agents reconnect; `auth_sessions` persist; hub state rebuilt |
| DB locked | WAL mode + busy timeout; write retries |
| TLS cert invalid | clients refuse to connect (no `verify=False` anywhere) |

## 8. Deployment (development)

Single host: `uvicorn` with the generated dev certificate, Vite dev server
proxying `/api` and `/ws`, SQLite file in `backend/data/`. See
`docs/installation.md`. Docker Compose is planned for Phase 7 (the development
machine has no Docker, so no unvalidated compose file is shipped).

## 9. Explicit non-goals

No exploit delivery, no credential capture, no ARP/DNS spoofing, no evasion, no
hidden install, no remote shell *without* an allowlist, no hidden persistence.
The optional visible Windows Service (`SentinelXAgent`) is the only supported
background mechanism; it is registered only by explicit operator choice and is
visible in Services and Task Manager. Any capability that cannot be implemented
safely is documented as out of scope rather than partially implemented.
