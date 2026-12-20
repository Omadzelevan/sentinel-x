# ESP32-S3 firmware

The production-target firmware is the **Arduino sketch** in
[`arduino/SentinelX/SentinelX.ino`](arduino/SentinelX/SentinelX.ino) for an
**ESP32-S3 N16R8** board (16 MB flash, 8 MB PSRAM, 2.4 GHz Wi-Fi, Bluetooth LE)
using the Arduino-ESP32 core 3.x or 4.x (the sketch supports both the legacy
`BLEDevice` API / mbedTLS 3 and the unified BLE API / PSA Crypto in core 4.x).

Start with [`arduino/README.md`](arduino/README.md) for libraries, board
settings, configuration, OTA signing and verification status.

## Capabilities

- Passive 2.4 GHz Wi-Fi scanning (no injection/deauth) using asynchronous
  `WiFi.scanNetworks`.
- Passive BLE scanning (`setActiveScan(false)`; no scan requests).
- Outbound-only WSS client to `/ws/device` with `X-Device-Key`; mandatory CA
  validation for `wss://` (`BACKEND_CA_CERT`).
- `hello` / `hello.ack`, periodic `telemetry`, `ping` / `pong`,
  `scan.request`, `ble.scan.request`, `config.update` / `config.ack`.
- Runtime settings persisted in NVS namespace `sentinelx`.
- Task watchdog, non-blocking reconnect backoff and signed OTA (HTTPS +
  SHA-256 + public-key signature verification before `Update.end(true)`).

## Files

```
firmware/
├── README.md                          this overview
└── arduino/
    ├── README.md                      build, flash, OTA and verification guide
    └── SentinelX/
        ├── SentinelX.ino              firmware sketch
        └── config.example.h           copy to git-ignored config.h and fill in
```

## Verification status

The sketch compiles cleanly on Linux with `arduino-cli` and Arduino-ESP32
4.0.0 for the ESP32-S3 N16R8 target (16 MB flash, OPI PSRAM, OTA partition
scheme). It has **not** been flashed or run on a physical ESP32-S3 N16R8 board
in this workspace. Before claiming hardware readiness, follow the checklist in
[`arduino/README.md`](arduino/README.md#verification-status).

## Legacy ESP-IDF tree

The `firmware/components/`, `firmware/main/` and `firmware/sdkconfig.defaults`
files are early bring-up scaffolding from the first design phase. They are not
the production firmware path; use the Arduino sketch above.
