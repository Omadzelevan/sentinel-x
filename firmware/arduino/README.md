# SENTINEL X ESP32-S3 passive sensor firmware

Firmware for an **ESP32-S3 N16R8** board (16 MB flash, 8 MB PSRAM, 2.4 GHz
Wi-Fi, Bluetooth LE) that acts as a passive wireless sensor for the SENTINEL X
backend.

## Safety model

- **Passive only.** The firmware performs passive Wi-Fi scans (beacon/probe
  observation, no frame injection) and passive BLE scanning (`setActiveScan(false)`,
  no scan requests). It never deauthenticates, jams, spoofs, connects to
  observed access points or peripherals, or runs exploit code.
- **Outbound only.** It opens one WebSocket client to `BACKEND_URL`
  authenticated with `X-Device-Key`. It does not listen on any port.
- **TLS is mandatory for `wss://`.** `BACKEND_CA_CERT` is required and
  certificate verification cannot be disabled. `ws://` is accepted only for an
  isolated lab network.
- **Signed OTA only.** Updates are downloaded over HTTPS, and installed only
  after both the SHA-256 digest and the digital signature (verified against
  `OTA_PUBLIC_KEY_PEM`) match. Unverified images are aborted before the boot
  partition is switched.

## Requirements

- Arduino IDE 2.x or `arduino-cli` with the **ESP32 Arduino core 3.x or 4.x**
  and board package `esp32:esp32`. The sketch has compatibility branches for
  both APIs (core 4.0.0 compile-verified; see Verification status below).
- Libraries (Library Manager):
  - **ArduinoJson** 6.x (the code uses `DynamicJsonDocument` / `StaticJsonDocument`)
  - **WebSockets** by Markus Sattler (Links2004), 2.4.x or newer

## Board settings (Arduino IDE)

| Setting | Value |
| --- | --- |
| Board | ESP32S3 Dev Module |
| Flash Size | 16MB (128Mb) |
| PSRAM | OPI PSRAM |
| Partition Scheme | 16M Flash (3MB APP/9.9MB FATFS) with OTA (`app3M_fat9M_16MB`) |
| Upload Speed | 921600 (or 115200 if unstable) |

## Configuration

1. Copy `SentinelX/config.example.h` to `SentinelX/config.h` (git-ignored).
2. Fill in:
   - `WIFI_SSID` / `WIFI_PASSWORD` — 2.4 GHz network (defaults only; they can
     be overridden at runtime from the dashboard and are persisted in NVS).
   - `BACKEND_URL` — e.g. `wss://sentinel.example.com/ws/device`
   - `DEVICE_KEY` — the `sxk_...` device key shown once when registering the
     ESP32 device in the SENTINEL X dashboard.
   - `BACKEND_CA_CERT` — PEM of the CA that issued the backend TLS certificate
     (not the leaf certificate). Required for `wss://` and OTA.
   - `OTA_PUBLIC_KEY_PEM` — PEM public key used to verify OTA signatures.
     Leave empty to disable OTA updates.
3. Flash the sketch. Open the serial monitor at 115200 baud.

Never commit `config.h` or real credentials. The backend URL must be the
public HTTPS/WSS endpoint; the device connects outbound, so no port forwarding
toward the sensor is needed.

## Runtime behaviour

- Connects to Wi-Fi non-blockingly and reconnects indefinitely.
- Opens the WebSocket with exponential backoff (1 s → 60 s) and sends
  `hello` with firmware version, board, capabilities and sensor status.
- Runs passive Wi-Fi scans asynchronously (`WiFi.scanNetworks(true, true, true, ...)`).
- Runs non-blocking passive BLE scans and collects advertisements via callback.
- Pushes `telemetry` every `telemetry_interval_s` seconds. Telemetry contains
  the latest Wi-Fi scan (`ssid`, `bssid`, `rssi`, `channel`, `auth`, `hidden`)
  and BLE scan results (`address`, `name`, `rssi`, `address_type`, `type`),
  plus status (`rssi`, `ip`, uptime, heap, flash/PSRAM size, counts).
- Handles backend frames: `hello.ack`, `ping`, `scan.request`,
  `ble.scan.request`, `config.update`, `ota.update`.
- Persists runtime settings in NVS namespace `sentinelx`.

### Remote configuration keys

Apply from the dashboard (Devices → remote configuration) which calls
`POST /api/device/{device_id}/config`:

| Key | Range / default | Notes |
| --- | --- | --- |
| `telemetry_interval_s` | 5–3600 (default 15) | Telemetry push interval |
| `wifi_scan_interval_s` | 10–3600 (default 60) | Passive Wi-Fi scan interval |
| `ble_scan_interval_s` | 10–3600 (default 30) | Passive BLE scan interval |
| `ble_scan_window_s` | 2–20 (default 5) | Duration of each BLE scan window |
| `ble_enabled` | bool (default true) | Runtime BLE toggle |
| `wifi_ssid`, `wifi_password` | SSID 1–32 bytes, password ≤ 64 bytes | Rotates Wi-Fi without reflashing |

The device replies with `config.ack` (`applied`, current values, `error` on
invalid input). Invalid values are rejected and reported, not silently applied.

## OTA updates

Generate a signing key pair **once** and keep the private key offline:

```bash
openssl ecparam -name prime256v1 -genkey -noout -out ota-private.pem
openssl ec -in ota-private.pem -pubout -out ota-public.pem
```

Paste the contents of `ota-public.pem` into `OTA_PUBLIC_KEY_PEM` in `config.h`
and rebuild the installed base firmware. Sign a built image:

```bash
sha256sum firmware.bin
openssl dgst -sha256 -sign ota-private.pem -out firmware.sig firmware.bin
python3 -c "print(open('firmware.sig','rb').read().hex())"
```

Serve `firmware.bin` over HTTPS (certificate trusted by `BACKEND_CA_CERT`), then
trigger the update through the authenticated API:

```http
POST /api/device/{device_id}/ota
{
  "url": "https://ota.example.com/firmware.bin",
  "sha256": "<64 hex chars from sha256sum>",
  "signature": "<hex signature from firmware.sig>"
}
```

The backend relays the manifest as an `ota.update` frame. The device downloads
the image, computes SHA-256, verifies the signature, and only then calls
`Update.end(true)` and reboots. On any mismatch it calls `Update.abort()` and
reports an `ota.failed` event.

## Watchdog and recovery

- The cooperative Arduino loop feeds a 15 s task watchdog (`WDT_TIMEOUT_S`) and
  never blocks on scans, BLE, Wi-Fi or WebSocket (OTA runs in its own task).
- If Wi-Fi drops, the WebSocket is closed and reopened once Wi-Fi returns.
- After a crash/reboot the device restores NVS settings and reconnects
  automatically.

## Verification status

**Compile-verified on Linux** with `arduino-cli 1.6.1`, Arduino-ESP32 4.0.0,
ArduinoJson 6.21.5 and WebSockets 2.6.1 using:

```bash
arduino-cli compile \
  --fqbn "esp32:esp32:esp32s3:FlashSize=16M,PSRAM=opi,PartitionScheme=app3M_fat9M_16MB" \
  firmware/arduino/SentinelX
```

Result: sketch uses 1,362,176 bytes (43%) of the 3 MB app partition; global
variables use 102,944 bytes (31%) of dynamic memory (224,736 bytes free). No
errors or warnings. This also caught and fixed two real build bugs: `config.h`
must be included before the optional BLE headers, and core 4.x uses PSA Crypto
and the unified `BLE` API (compatibility branches were added for core 3.x).

The firmware has **not** been flashed or run on a physical ESP32-S3 N16R8
board in this environment, so runtime behaviour is still unverified. Before
production use:

1. Flash the compiled sketch, confirm the serial log and Wi-Fi connection.
2. Confirm `hello.ack` and telemetry arrival on the dashboard Wi-Fi /
   Bluetooth pages, NVS persistence after power cycle, and remote
   `config.update` acknowledgement.
3. Test OTA with a correctly signed image and confirm unsigned/tampered images
   are rejected and the previous firmware keeps running.
4. Confirm the loop task rebuilds event frames after OTA and the hardware
   watchdog behaves under a real scan load.
