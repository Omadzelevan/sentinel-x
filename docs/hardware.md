# SENTINEL X — Hardware Analysis & Board Profiles

## 0. Enclosure CAD status

A preliminary parametric enclosure package is available at
`hardware/cad/`. It includes an OpenSCAD source, individual STL files, exploded
and orthographic SVG views, assembly notes, BOM and component-clearance checklist.

The package uses the agreed 105 x 165 x 30 mm envelope. It does not assume final
ESP32-S3, TFT, battery or RF-module mounting-hole coordinates. Those parameters
must be updated after exact hardware measurements are supplied.

> Status: **Awaiting exact board + display confirmation.**
> No GPIO numbers are hardcoded in firmware. Every pin comes from a board
> profile selected at build time (`CONFIG_SENTINEL_BOARD_*`).

## 1. Why a board profile

The ESP32-S3 has a flexible GPIO matrix: almost any pin can carry SPI, I2C or
UART. That means a *wrong guess* about the board does not fail loudly — it
silently produces a blank display or a dead button. To avoid shipping firmware
that only works on one undocumented dev board, all hardware access goes through
`firmware/boards/<profile>/board_profile.h`:

```c
typedef struct {
    const char *name;
    int width, height;
    int mosi, sclk, cs, dc, rst, backlight; /* LCD, -1 = not wired */
    int bl;
    int btn_prev, btn_next, btn_select, btn_back; /* active-low, -1 = none */
    int i2c_sda, i2c_scl;
    int battery_adc;            /* -1 = no fuel gauge / divider */
    float battery_divider;
    bool has_touch;
    int touch_int;
} sentinel_board_t;
```

`firmware/boards/board_select.c` picks the profile from Kconfig. Unsupported or
unknown combinations are a **compile-time error**, never a runtime guess.

## 2. Information required before finalising hardware firmware

| # | Needed | Why |
|---|---|---|
| 1 | Exact ESP32-S3 board/module (DevKitC-1, T-Display-S3, custom PCB, …) | PSRAM, flash size, USB-UART vs native USB, available GPIOs |
| 2 | Display controller (ST7789, ILI9341, GC9A01, SSD1306, …) | Driver selection |
| 3 | Display resolution & orientation, RGB vs BGR, inversion | Init sequence |
| 4 | Display wiring: MOSI, SCLK, CS, DC, RST, backlight | Profile pins |
| 5 | Input: how many physical buttons / encoder / touch chip (CST816, FT6236…) | Input layer |
| 6 | Button pins and active level | Profile pins |
| 7 | Battery sensing (ADC pin + divider ratio) or fuel gauge (MAX17048…) | Battery module |
| 8 | BLE: external antenna / coexistence constraints | RF behaviour |
| 9 | Planned enclosure / button labels | UX layout |

Answers go into a new directory `firmware/boards/<profile>/` plus a Kconfig
choice; no other firmware file changes.

## 3. Candidate profiles (prepared, pins verified only when the board is known)

| Profile | Board | Display | Input | Notes |
|---|---|---|---|---|
| `none` | Generic ESP32-S3 devkit | none (serial console UI) | none | Always builds; used for CI and bring-up |
| `devkitc_st7789` | ESP32-S3-DevKitC-1 (N8R8) | ST7789 SPI 240×320, no touch | 3 tactile buttons + BOOT | Pin choices are *configurable placeholders*, marked unverified |
| `tdisplay_s3` | LilyGO T-Display-S3 | ST7789 170×320 | BOOT + side button | Pins must be taken from LilyGO's schematic before enabling |

Only `none` is enabled by default. The other profiles compile only if the user
explicitly selects them via `idf.py menuconfig → SENTINEL X board profile`.

## 4. Power and RF notes

- ESP32-S3 Wi-Fi TX peaks near 300 mA; the handheld needs a buck/LDO capable of
  ≥ 600 mA and a Li-ion cell with protection. Brown-outs during Wi-Fi scans are
  the most common bring-up failure.
- BLE and Wi-Fi share the 2.4 GHz radio. The firmware serialises scans
  (Wi-Fi scan then BLE scan) instead of running both concurrently.
- Battery voltage is sampled through a divider / fuel gauge from the profile;
  if `battery_adc == -1` the UI shows "USB / unknown" rather than a fake value.

## 5. What the firmware will and will not do with the radio

Allowed (passive / standard API):

- `esp_wifi_scan_start` for nearby APs (SSID, BSSID, RSSI, channel, auth mode).
- Active subnet discovery only against the subnet the device is connected to
  and only inside the backend's lab allowlist.
- BLE scan via NimBLE observer role: address, address type, RSSI, advertised name.

Not implemented, by design: monitor-mode frame injection, deauthentication,
beacon flooding, evil-twin, pairing/bonding with strangers, GATT reads of
third-party devices.
