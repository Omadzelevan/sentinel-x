#pragma once

// Copy this file to config.h (ignored by git) and fill in local values.
// Never commit real Wi-Fi credentials or device keys.

#define WIFI_SSID "YOUR_2_4GHZ_WIFI_SSID"
#define WIFI_PASSWORD "YOUR_WIFI_PASSWORD"

// Production: wss:// with a valid certificate. ws:// is for isolated lab use only.
#define BACKEND_URL "wss://sentinel.example.com/ws/device"
#define DEVICE_KEY "sxk_replace_with_dashboard_issued_device_key"

// --- TLS (required for wss://) ---------------------------------------------
// PEM-encoded CA certificate that issued the backend TLS certificate.
// Certificate verification is always enabled; there is no insecure fallback.
// You may define BACKEND_CA_CERT as a raw string literal:
//   #define BACKEND_CA_CERT R"PEM(-----BEGIN CERTIFICATE-----
//   ...
//   -----END CERTIFICATE-----
//   )PEM"
#define BACKEND_CA_CERT ""

// --- BLE (ESP32-S3, 2.4 GHz) -----------------------------------------------
// Set to 0 only on boards without Bluetooth or to disable BLE scanning.
#define SENTINEL_ENABLE_BLE 1

// --- Defaults (overridable at runtime via NVS / config.update) -------------
#define FW_VERSION "2.2.0"
#define TELEMETRY_INTERVAL_S 15
#define WIFI_SCAN_INTERVAL_S 60
#define BLE_SCAN_INTERVAL_S 30
#define BLE_SCAN_WINDOW_S 5

// Scan limits (must match the backend limits).
#define MAX_WIFI_RESULTS 128
#define MAX_BLE_RESULTS 128

// --- OTA (signed firmware updates) -----------------------------------------
// PEM-encoded public key (ECDSA P-256 or RSA) that matches the private key used
// by the backend/release pipeline to sign the firmware SHA-256 digest. Leave
// empty to disable OTA updates entirely.
#define OTA_PUBLIC_KEY_PEM ""

// Watchdog timeout in seconds. The cooperative loop and OTA task feed it.
#define WDT_TIMEOUT_S 15

// Optional board profile name reported in hello.
#define BOARD_NAME "esp32-s3-devkitc-1-n16r8"
