# SENTINEL X — Hardware Notes

## 0. Chosen sensor board

The production firmware target is **ESP32-S3 N16R8**:

- 16 MB flash, 8 MB OPI PSRAM
- 2.4 GHz Wi-Fi (passive scan only)
- Bluetooth LE (passive scan only)
- USB-UART or native USB for flashing/serial monitor

Firmware source: `firmware/arduino/SentinelX/SentinelX.ino` with build settings
and verification status in `firmware/arduino/README.md`. No display, buttons or
battery sensing are required for the passive sensor firmware; the board acts as
a headless outbound WSS sensor.

> Hardware verification status: the sketch compiles cleanly with `arduino-cli`
> and Arduino-ESP32 4.0.0 for the 16 MB flash / OPI PSRAM / OTA partition
> configuration, but has **not been flashed or run on a physical N16R8 board**
> in this workspace.

## 1. Legacy ESP-IDF scaffolding

`firmware/main/`, `firmware/components/` and `firmware/sdkconfig.defaults` are
early ESP-IDF bring-up files from the first design phase. They are kept for
reference only and are not the production firmware path. The old serial-only
board-profile/display/LVGL plan is superseded by the Arduino sketch.

## 2. Power and RF notes

- ESP32-S3 Wi-Fi TX peaks near 300 mA; use a USB supply / Li-ion board capable
  of ≥ 600 mA. Brown-outs during Wi-Fi scans are a common bring-up failure.
- BLE and Wi-Fi share the 2.4 GHz radio. Keep scans scheduled separately and
  avoid running BLE and Wi-Fi scans at the exact same moment if instability is
  observed.
- No fake battery values: the Arduino sensor firmware does not report battery
  percentage; the virtual simulator reports `null`.
- Only passive/standard radio APIs are allowed: `WiFi.scanNetworks` with
  `passive=true` and BLE `setActiveScan(false)`. No deauth, injection, beacon
  flooding, evil-twin, pairing or third-party GATT reads.

## 3. Enclosure CAD status

A preliminary parametric enclosure package is available at `hardware/cad/`:
OpenSCAD source, STL exports, exploded/orthographic SVG views, assembly notes,
BOM and component-clearance checklist.

The package uses the agreed 105 x 165 x 30 mm envelope. It does not assume final
board/antenna mounting-hole coordinates; those parameters must be updated after
the exact N16R8 devkit dimensions are measured. Printed-fit verification is
still pending.
