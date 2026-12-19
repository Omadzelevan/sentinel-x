# SOC dashboard

React 19 + TypeScript + Vite 6 + Tailwind 3 + Recharts 2 dashboard for SENTINEL X.
It talks only to the real backend API and `/ws/dashboard`; there is no mock data
in production views.

## Run

```powershell
cd sentinel-x\dashboard
npm install
npm run dev        # http://127.0.0.1:5173
npm run build      # type-check + bundle into dist/
npm test           # vitest unit tests
```

The dev server proxies `/api` and `/ws` to `SENTINEL_DEV_BACKEND` (default
`http://127.0.0.1:8000`).

To serve the built bundle from the backend on one origin, build first and set
`SENTINEL_DASHBOARD_DIST` for the backend process (e.g. `..\dashboard\dist`
relative to `backend/`), then open `http://127.0.0.1:8000/`. The backend provides
SPA history fallback while keeping `/api`, `/ws`, `/docs` and `/openapi.json`
untouched.

## Layout

```
dashboard/
├── index.html
├── package.json
├── vite.config.ts             dev proxy for /api and /ws, vitest config
├── tsconfig*.json, tailwind.config.js, postcss.config.js
└── src/
    ├── main.tsx, App.tsx      router (single BrowserRouter), providers
    ├── pages/                 13 SOC sections + LoginPage
    ├── components/            Layout, AgentPicker, shared UI primitives
    ├── hooks/                 useResource (polling), useAgents, useLiveReload
    ├── auth/                  AuthContext, RequireAuth
    ├── ws/                    DashboardSocketProvider + useDashboardEvent
    ├── settings/              clientSettings store + ClientSettingsProvider
    ├── services/              typed API client (fetch, token refresh), formatters
    └── types/                 API response types
```

Pages: Overview, Devices, Monitoring, Processes, Network, Remote Sessions,
Scans & Assessments, Threat Detection & Defense, Security Events, Network
Inventory, Wi-Fi & BLE, Audit Log, Settings.

- **Devices** includes Windows Service controls (status/start/stop/restart/
  disable/enable via `/api/agents/{id}/service/{action}`) and a remote
  configuration dialog (`POST /api/device/{id}/config`), plus device
  enable/disable and revoke-sessions actions for admins.
- **Threat Detection & Defense** renders only real data from
  `/api/security/threat/summary`, `/incidents/active`, `/incident/{id}`,
  `/device/{mac}` and `/device/{mac}/recommendations`; empty queues show an
  explicit no-incident state.
- **Overview** shows passive Wi-Fi/BLE observation counts from the overview
  API alongside agent/device/event/network stats.

## Behaviour and rules verified

- **Tokens**: the access token lives in memory only; the refresh token is stored
  in `sessionStorage` under `sentinel.refresh_token`. Refresh rotation and
  retry of failed requests are centralised in `services/api.ts`.
- **Logout** sends the refresh token to `POST /api/auth/logout` (in addition to
  the bearer access token), clears local tokens and resets client preferences.
  The backend revokes the session even when the access token already expired.
- **RBAC**: viewers cannot see or trigger operator/admin actions; settings,
  users and audit panels are admin-only.
- **WebSocket**: authenticates with single-use tickets from
  `POST /api/auth/ws-ticket` (never a raw JWT in the URL); reconnects with
  backoff; reports disconnected state explicitly. Screen frames are only
  broadcast by the backend to `admin`/`operator` dashboards.
- **Global settings**: `ClientSettingsProvider` loads `GET /api/settings` once
  after sign-in and mirrors `dashboard.refresh_ms` (polling cadence in
  `useResource`) and `dashboard.default_agent` (preferred agent in
  `useAgentSelection`) into a small external store; `settings.updated` frames
  (and saves from the Settings page) update it live.
- **Settings page**: typed controls per setting (number inputs with bounds,
  comma-separated port list, agent id or empty for automatic), local validation
  matching the backend rules, and a `useEffect`-based sync with server data
  (no render-phase state updates).
- **Scans page**: offers only implemented kinds (`port`, `vuln`, `arp`);
  credential audit (`bruteforce`) is intentionally absent.
- **Remote sessions**: the client sends no options; the backend validates them
  and fills screen `fps`/`quality` defaults from global settings.
- **XSS-safe rendering**: no `dangerouslySetInnerHTML` for device-supplied
  strings such as SSIDs, BLE names, process names or scan output.

## Known limits

- Screen frames delivered over `/ws/dashboard` are broadcast to all connected
  operator/admin sockets, not only the operator who started the session.
- Component-level tests are limited to formatter unit tests (`format.test.ts`);
  end-to-end checks are done manually in a browser against a live backend.

API shapes are documented in [`../docs/api.md`](../docs/api.md).
