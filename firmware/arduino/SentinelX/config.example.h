#pragma once

// Copy this file to config.h (ignored by git) and fill in local values.
#define WIFI_SSID "SILK_9E29E1"
#define WIFI_PASSWORD "c4177181bb"
#define BACKEND_URL "wss://sentinel.local/ws/device"
#define DEVICE_KEY "paste-your-sxk-device-key-here"

// For wss:// only: PEM CA certificate that issued the backend's server cert.
// Keep certificate verification enabled. No insecure fallback is provided.
#define BACKEND_CA_CERT ""

// BLE scanning configuration
#define BLE_SCAN_INTERVAL_S 10    // BLE scan interval in seconds
#define BLE_SCAN_WINDOW_S 5       // BLE scan window in seconds

// Telemetry configuration
#define TELEMETRY_INTERVAL_S 15   // Telemetry send interval in seconds
#define WIFI_SCAN_INTERVAL_S 60   // Wi-Fi passive scan interval in seconds

// Firmware capabilities
#define FW_VERSION "2.0.0"

// Board profile
// #define CONFIG_SENTINEL_BOARD_NONE  // Serial-only (no display/GPIO assumptions)
// #define CONFIG_BT_ENABLED           // BLE enabled (requires ESP32-S3 with Bluetooth)

// Security scan limits (must match backend settings)
#define MAX_WIFI_RESULTS 128      // Maximum Wi-Fi scan results
#define MAX_BLE_RESULTS 128       // Maximum BLE advertisement results

// OTA update configuration
#define OTA_TIMEOUT_S 120         // OTA update timeout in seconds