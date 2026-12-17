# ESP32-S3 firmware (Phase 5 — serial bring-up implemented)

Firmware for the SENTINEL X handheld. A serial-only `none` ESP-IDF profile is
implemented for safe board bring-up. The generic ESP32-S3 firmware now includes
menuconfig Wi-Fi settings, backend WebSocket URI/key configuration, a passive
Wi-Fi station scan, hello/telemetry/pong frames and reconnect handling.
Display, LVGL, buttons and exact board GPIO modules remain hardware-dependent
until exact parts and wiring are confirmed. The module breakdown and
board-profile contract are in
[`../docs/architecture.md`](../docs/architecture.md) and
[`../docs/hardware.md`](../docs/hardware.md).

Planned layout:

```
firmware/
├── CMakeLists.txt
├── sdkconfig.defaults
├── main/                  app_main, event loop wiring
├── boards/                board_select.c + profiles (none, devkitc_st7789, tdisplay_s3)
├── components/
│   ├── board/             board_profile.h, selection from Kconfig
│   ├── display/           LVGL port + dark SOC theme
│   ├── input/             buttons / encoder / touch abstraction
│   ├── wifi/              station connect + passive scan
│   ├── bluetooth/         NimBLE observer scan
│   ├── scanner/           scan scheduling + result formatting
│   ├── device/            identity, NVS-stored device key
│   ├── security/          safe-radio guards, key storage
│   ├── api_client/        HTTPS REST (registration / status)
│   ├── ws_client/         WSS to `/ws/device` (hello, telemetry, event, heartbeat)
│   ├── event_logger/      bounded ring buffer of events
│   └── settings/          persisted user settings
└── README.md
```

Rules the implementation will be verified against:

- **No hardcoded GPIO numbers**: every pin comes from the selected board profile
  (`firmware/boards/<profile>/board_profile.h`). The default `none` profile
  builds with only the serial console. Unknown combinations fail at compile time.
- Passive/standard radio use only: `esp_wifi_scan_start` and NimBLE observer
  scans. No monitor-mode injection, deauthentication, beacon flooding or
  evil-twin. No pairing or GATT reads of third-party devices.
- Connects to the backend as a client (outbound WSS) with its device key in the
  `X-Device-Key` header; never listens for inbound connections.
- No fake values: battery shows "USB / unknown" when no sensing is configured.

The hardware information still needed before finalising pins/drivers is listed
in `docs/hardware.md`. See `TODO.md` (Phase 5).
