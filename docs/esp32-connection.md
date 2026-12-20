# ESP32-S3 connection guide

The ESP32-S3 N16R8 is a passive 2.4 GHz Wi-Fi / BLE sensor. It opens one
outbound WebSocket to `/ws/device` and never listens on an inbound port. Full
firmware build and OTA instructions are in
[`firmware/arduino/README.md`](../firmware/arduino/README.md).

## 1. Register the device

1. Open the dashboard and sign in as an administrator.
2. Open **Devices** and select **Register device**.
3. Choose kind `esp32`.
4. Copy the returned `sxk_...` key immediately — the backend shows it once.

## 2. Configure the sketch

```bash
cd sentinel-x/firmware/arduino/SentinelX
cp config.example.h config.h        # config.h is git-ignored
```

Fill in `config.h`:

- `WIFI_SSID` / `WIFI_PASSWORD` — 2.4 GHz network defaults (can later be
  changed from the dashboard and persisted in NVS).
- `BACKEND_URL` — e.g. `wss://sentinel.example.com/ws/device` (use `ws://`
  only on an isolated loopback/lab network).
- `DEVICE_KEY` — the one-time `sxk_...` key from step 1.
- `BACKEND_CA_CERT` — PEM of the CA that issued the backend TLS certificate.
  Required for `wss://`; there is no insecure TLS fallback.
- `OTA_PUBLIC_KEY_PEM` — PEM public key used to verify OTA signatures (leave
  empty to disable OTA).

## 3. Build and flash

Requirements: Arduino IDE 2.x or `arduino-cli` with **ESP32 Arduino core 3.x
or 4.x**, **ArduinoJson 6.x**, and **WebSockets** by Markus Sattler (2.4.x+).
The sketch compiles cleanly with `arduino-cli 1.6.1` and core 4.0.0 (see
[`firmware/arduino/README.md`](../firmware/arduino/README.md#verification-status)).

Board settings: **ESP32S3 Dev Module**, Flash Size **16MB**, PSRAM **OPI
PSRAM**, an OTA-capable 16MB partition scheme, upload speed 921600.

Arduino IDE: open `SentinelX.ino`, select the board/port and upload.

`arduino-cli` equivalent:

```bash
arduino-cli core install esp32:esp32
arduino-cli lib install "ArduinoJson@6.21.5" "WebSockets@2.6.1"
arduino-cli compile --fqbn esp32:esp32:esp32s3:FlashSize=16M,PSRAM=opi,PartitionScheme=app3M_fat9M_16MB \
  firmware/arduino/SentinelX
arduino-cli upload -p /dev/ttyUSB0 --fqbn esp32:esp32:esp32s3:FlashSize=16M,PSRAM=opi,PartitionScheme=app3M_fat9M_16MB \
  firmware/arduino/SentinelX
```

Use the correct serial port on your system (for example `COM3` on Windows).
Open the serial monitor at 115200 baud after flashing.

## 4. Protocol

The device sends `hello`, `telemetry`, `pong`, `config.ack` and `event` JSON
frames over the outbound WebSocket. Authentication uses the `X-Device-Key`
header.

```json
{"type":"hello","data":{
  "firmware_version":"2.2.0",
  "platform":"esp32s3",
  "board":"esp32-s3-devkitc-1-n16r8",
  "capabilities":["wifi.scan","ble.scan","nvs.config","ota.verified"]
}}
```

The backend replies with `hello.ack` and sends `ping` frames for heartbeat; the
device answers with `pong`. Telemetry contains the latest passive Wi-Fi scan
(`ssid`, `bssid`, `rssi`, `channel`, `auth`, `hidden`), BLE advertisements
(`address`, `name`, `rssi`, `address_type`, `type`) and status (`ip`, `rssi`,
`uptime_s`, `free_heap`, `flash_size`, `psram_size`, counters).

Backend frames handled by the firmware: `hello.ack`, `ping`, `pong`,
`scan.request`, `ble.scan.request`, `config.update` (replies `config.ack`) and
`ota.update`.

Remote configuration keys (`POST /api/device/{device_id}/config`):

| Key | Range / default |
| --- | --- |
| `telemetry_interval_s` | 5–3600 (default 15) |
| `wifi_scan_interval_s` | 10–3600 (default 60) |
| `ble_scan_interval_s` | 10–3600 (default 30) |
| `ble_scan_window_s` | 2–20 (default 5) |
| `ble_enabled` | bool (default true) |
| `wifi_ssid`, `wifi_password` | SSID 1–32 bytes, password ≤ 64 bytes |

## 5. Protocol validation without physical hardware

The backend can be exercised with the protocol-only virtual ESP32:

```bash
cd sentinel-x
python scripts/simulate_esp32.py --name "Virtual SENTINEL X"
```

The simulator logs in, registers an `esp32` device, connects to `/ws/device`
and keeps the session alive with `hello`, `telemetry` and `pong` frames. It
does not emit real RF observations.

## 6. Production security

Use `wss://` with a trusted TLS certificate and `BACKEND_CA_CERT` for any
non-loopback deployment. Never commit `config.h`, real Wi-Fi credentials or
`DEVICE_KEY`. OTA updates are accepted only after HTTPS download, SHA-256
verification and public-key signature verification succeed.
