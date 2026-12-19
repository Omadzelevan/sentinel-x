# Public HTTPS / WSS connectivity

SENTINEL X is designed so that **neither the Windows Agent nor the ESP32-S3
sensor accepts inbound connections**. Both connect outbound to the backend:

- Agent: `wss://<public-host>/ws/agent` with `X-Agent-Key: sxk_...`
- ESP32: `wss://<public-host>/ws/device` with `X-Device-Key: sxk_...`
- Dashboard browser: `https://<public-host>/` (`/api/*` and `/ws/dashboard`)

That means the only inbound internet-facing port is HTTPS (443) on a reverse
proxy or tunnel in front of the backend. No Windows management port, RPC port
or ESP32 port is exposed. The Windows Service is controlled from the dashboard
by RPC frames sent *over the agent's outbound WSS connection*.

## 1. Backend production settings

Backend `.env` (never commit it):

```dotenv
SENTINEL_ENVIRONMENT=production
SENTINEL_DEBUG=false
SENTINEL_SECRET_KEY=<output of: python -c "import secrets;print(secrets.token_urlsafe(48))">
SENTINEL_DATABASE_URL=sqlite:///./data/sentinel.db
SENTINEL_BOOTSTRAP_ADMIN_PASSWORD=          # blank = generated once into data/initial_admin_password.txt

# Public hostname(s) only; TrustedHostMiddleware rejects other Host headers.
SENTINEL_ALLOWED_HOSTS=sentinel.example.com
SENTINEL_CORS_ORIGINS=https://sentinel.example.com
SENTINEL_DOCS_ENABLED=false

# Serve the built React dashboard from the backend (single origin):
SENTINEL_DASHBOARD_DIST=../dashboard/dist

# Trust X-Forwarded-For ONLY when the backend is bound to loopback and the
# reverse proxy overwrites the header (see proxy configs below).
SENTINEL_TRUST_PROXY_HEADERS=true

# TLS terminates at the reverse proxy, so leave uvicorn TLS files empty.
SENTINEL_TLS_CERTFILE=
SENTINEL_TLS_KEYFILE=

SENTINEL_LAB_ALLOWLIST=127.0.0.1/32,::1/128,192.168.56.0/24
```

Run uvicorn bound to **loopback only**:

```bash
cd sentinel-x/backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

`SENTINEL_TRUST_PROXY_HEADERS=true` makes login rate limiting and audit logs
use the client IP from `X-Forwarded-For`. If the backend is reachable directly
(not only via the proxy), leave it `false`; otherwise clients could spoof the
header. If you terminate TLS directly in uvicorn instead of a proxy, do not
enable proxy headers and set `SENTINEL_TLS_CERTFILE` / `SENTINEL_TLS_KEYFILE`.

## 2. Reverse proxy with automatic TLS (Caddy, recommended)

Install Caddy on a host with a public DNS name pointing to it and ports 80/443
reachable. See `deploy/Caddyfile.example`:

```
sentinel.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8000
}
```

Caddy obtains and renews a Let's Encrypt certificate automatically, supports
WebSocket upgrades without extra directives, and by default does not trust
client-supplied `X-Forwarded-For` unless configured with trusted proxies.

Start it:

```bash
caddy run --config /etc/caddy/Caddyfile
```

The Agent and firmware trust the public CA chain (for ESP32,
`BACKEND_CA_CERT` must contain the PEM root/intermediate certificate, e.g.
Let's Encrypt ISRG Root X1 / the intermediate used by Caddy's chain).

### Nginx alternative

Use `deploy/nginx.conf.example` as a template. Two details are important:

- `proxy_set_header X-Forwarded-For $remote_addr;` **overwrites** any
  client-supplied header instead of appending with `$proxy_add_x_forwarded_for`.
- WebSocket endpoints need `proxy_http_version 1.1`, `Upgrade` and
  `Connection` headers, plus a read timeout longer than the backend's
  heartbeat (20 s default), e.g. `proxy_read_timeout 120s;`.

## 3. No-public-port option: Cloudflare Tunnel or similar

If you cannot open inbound ports, run an outbound tunnel from the backend host:

```bash
cloudflared tunnel login
cloudflared tunnel create sentinel-x
cloudflared tunnel route dns sentinel-x sentinel.example.com
cloudflared tunnel run --url http://127.0.0.1:8000 sentinel-x
```

- The public hostname terminates TLS at Cloudflare; `cloudflared` connects
  outbound from the backend host to Cloudflare.
- Keep the backend bound to `127.0.0.1:8000`; do not also expose port 8000.
- Put Cloudflare Access (or an equivalent identity-aware proxy) in front of
  the dashboard if the URL is public. SENTINEL X itself does not implement
  MFA; it provides password login, short-lived access JWTs, rotating refresh
  tokens, session revocation, lockout and rate limiting.
- The Agent key and ESP32 device key are sent in headers over TLS (never in
  the URL query string) and verified as argon2 hashes by the backend.
- Remember the Windows host and ESP32 need outbound HTTPS/WSS (443) to the
  public hostname; no inbound firewall rule is required on the sensors.

## 4. Windows host firewall and Defender

- Do **not** create inbound firewall rules for the agent, any RPC port, or
  port 8000 if it is only used by the local proxy.
- On the backend host, inbound TCP 443/80 is needed only by the reverse proxy.
  Everything else can remain blocked inbound.
- Example (run as Administrator, only if the proxy runs on the same Windows
  host and ports are otherwise blocked):

  ```powershell
  New-NetFirewallRule -DisplayName "SENTINEL X HTTPS reverse proxy" `
    -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow
  ```

- Do not disable Microsoft Defender, add broad exclusions, or tamper with
  firewall profiles. The packaged executable is currently **unsigned**
  (`NotSigned`), so SmartScreen may warn until you code-sign it with a trusted
  certificate. If Defender flags a newly built unsigned binary, verify the
  SHA-256 and submit it for signing/review; do not turn real-time protection
  off.
- The installer only writes normal files under Program Files, ProgramData and
  LocalAppData and registers the visible `SentinelXAgent` service via
  `sc.exe`. It does not add stealth persistence or AV exclusions.

## 5. Registration, credentials and revocation

1. Log into the HTTPS dashboard as admin and change the generated password.
2. Devices → Register Agent: choose a name, then copy the one-time `sxk_...`
   key into the installer wizard. The key is not shown again.
3. Devices → Register ESP32: copy the one-time key into the firmware's
   `config.h` (git-ignored) and flash the board.
4. Rotating/deleting a device key, disabling a device or
   `POST /api/devices/{id}/revoke-sessions` immediately closes its live
   WebSocket; disabled devices are rejected at authentication with close code
   4403 until re-enabled. All such actions are written to the audit log.
5. Dashboard access tokens are short-lived (15 min default); refresh tokens
   rotate with reuse detection. Logout/password change revokes server-side
   sessions. Keep `SENTINEL_REFRESH_TOKEN_TTL_DAYS` and
   `SENTINEL_ACCESS_TOKEN_TTL_MINUTES` conservative.

## 6. ESP32 TLS certificate

Put the PEM-encoded issuing CA (not the leaf certificate) in
`BACKEND_CA_CERT`:

```bash
# Example: inspect which chain the public endpoint presents
openssl s_client -connect sentinel.example.com:443 -servername sentinel.example.com -showcerts </dev/null
```

Copy the root CA certificate (`-----BEGIN CERTIFICATE----- ...`) into the
firmware `config.h`. `BACKEND_URL` must be `wss://sentinel.example.com/ws/device`.
The firmware refuses `wss://` without a CA certificate and has no insecure TLS
fallback.

## 7. Verification checklist

On a real deployment, verify in this order and report only what was actually
tested:

1. `curl -I https://sentinel.example.com/` returns the dashboard (valid cert).
2. `curl https://sentinel.example.com/api/health` reports `database: ok`.
3. Port scan from the internet shows only 80/443 on the proxy; 8000 and all
   agent/ESP32 ports are closed.
4. Register an agent, install it on Windows, and confirm it appears online in
   the dashboard; capture a WSS handshake in browser dev tools to confirm
   `/ws/agent` upgrades over TLS.
5. Confirm dashboard start/stop/restart/disable/enable actions work and appear
   in Audit.
6. Flash the ESP32, confirm `hello.ack`, Wi-Fi/BLE telemetry on their pages,
   disconnect Wi-Fi temporarily and verify auto-reconnect.
7. Attempt access with an invalid/rotated key and a disabled device; confirm
   rejection and that the old socket closes.
8. Confirm login lockout and rate limiting behave correctly from a test client
   (note that behind a proxy, the backend must see the real client IP via
   `X-Forwarded-For`).

The proxy configuration examples in `deploy/` have not been run against a
public domain in this workspace because no domain or tunnel credentials are
available; treat them as templates and validate them on your host.
