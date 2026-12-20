/*
 * SENTINEL X passive sensor firmware for ESP32-S3 N16R8.
 *
 * Board: ESP32-S3, 16 MB flash, 8 MB PSRAM, 2.4 GHz Wi-Fi, Bluetooth LE.
 * Framework: Arduino-ESP32 core 3.x (ESP-IDF 5.x) or 4.x, ArduinoJson 6.x,
 *            WebSockets by Markus Sattler (Links2004) 2.4.x/2.7.x.
 *            Both the legacy BLEDevice API (3.x) and the unified BLE API
 *            (4.x) are supported; see firmware/arduino/README.md.
 *
 * Security posture:
 *   - Passive monitoring only: it scans Wi-Fi beacons and BLE advertisements.
 *     It never transmits attack frames, deauths or jams, and never connects to
 *     observed access points or peripheral devices.
 *   - Outbound-only WebSocket client authenticated with X-Device-Key.
 *   - wss:// requires a valid CA certificate (BACKEND_CA_CERT); TLS
 *     verification is never disabled.
 *   - OTA updates are accepted only over HTTPS and only after the SHA-256
 *     digest and the digital signature (embedded public key) both verify.
 *   - Runtime settings are persisted in NVS (Preferences).
 *   - Cooperative, non-blocking loop with a hardware watchdog.
 */

#include <Arduino.h>
#include <WiFi.h>
#include <WebSocketsClient.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <Update.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <esp_idf_version.h>
#include <esp_arduino_version.h>
#include <esp_task_wdt.h>
#include <mbedtls/build_info.h>
#include <mbedtls/pk.h>
#include <mbedtls/base64.h>

// Arduino-ESP32 core 4.x uses mbedTLS 4.x (PSA Crypto) and the new unified BLE
// API; core 3.x uses mbedTLS 3.x and the BLEDevice API. This sketch builds
// against both, and the exact core versions verified are documented in
// firmware/arduino/README.md.
#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 4
#define SENTINEL_CORE_V4 1
#else
#define SENTINEL_CORE_V4 0
#endif

#if SENTINEL_CORE_V4
#include <psa/crypto.h>
#endif

// config.h must precede the optional BLE includes because it controls
// SENTINEL_ENABLE_BLE.
#include "config.h"

#if SENTINEL_ENABLE_BLE
#if SENTINEL_CORE_V4
#include <BLE.h>
#else
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>
#endif
#endif

#ifndef BOARD_NAME
#define BOARD_NAME "esp32-s3-devkitc-1-n16r8"
#endif
#ifndef TELEMETRY_INTERVAL_S
#define TELEMETRY_INTERVAL_S 15
#endif
#ifndef WIFI_SCAN_INTERVAL_S
#define WIFI_SCAN_INTERVAL_S 60
#endif
#ifndef SENTINEL_ENABLE_BLE
#define SENTINEL_ENABLE_BLE 1
#endif
#ifndef BLE_SCAN_INTERVAL_S
#define BLE_SCAN_INTERVAL_S 30
#endif
#ifndef BLE_SCAN_WINDOW_S
#define BLE_SCAN_WINDOW_S 5
#endif
#ifndef MAX_WIFI_RESULTS
#define MAX_WIFI_RESULTS 128
#endif
#ifndef MAX_BLE_RESULTS
#define MAX_BLE_RESULTS 128
#endif
#ifndef OTA_PUBLIC_KEY_PEM
#define OTA_PUBLIC_KEY_PEM ""
#endif
#ifndef WDT_TIMEOUT_S
#define WDT_TIMEOUT_S 15
#endif

// ---------------------------------------------------------------------------
// Constants and types
// ---------------------------------------------------------------------------
static constexpr uint32_t CONNECT_TIMEOUT_MS = 15000;
static constexpr uint32_t BACKOFF_MIN_MS = 1000;
static constexpr uint32_t BACKOFF_MAX_MS = 60000;
static constexpr uint32_t WIFI_RETRY_MS = 10000;
static constexpr size_t TELEMETRY_DOC_CAPACITY = 32768;
static constexpr size_t FRAME_BUFFER_SIZE = 32768;
static constexpr uint32_t MIN_TELEMETRY_S = 5;
static constexpr uint32_t MAX_TELEMETRY_S = 3600;
static constexpr uint32_t MIN_SCAN_S = 10;
static constexpr uint32_t MAX_SCAN_S = 3600;

struct AccessPoint {
  char ssid[33];
  char bssid[18];
  char auth[20];
  int16_t rssi;
  uint8_t channel;
  bool hidden;
  bool wpa3;
};

struct BleAdvertisement {
  char address[18];
  char name[33];
  int8_t rssi;
  uint8_t address_type;
  char type[20];
};

struct RuntimeConfig {
  uint32_t telemetryIntervalS;
  uint32_t wifiScanIntervalS;
  uint32_t bleScanIntervalS;
  uint32_t bleScanWindowS;
  bool bleEnabled;
  String wifiSsid;
  String wifiPassword;
};

RuntimeConfig cfg;
Preferences prefs;
WebSocketsClient socketClient;

static AccessPoint wifiResults[MAX_WIFI_RESULTS];
static size_t wifiResultCount = 0;

static BleAdvertisement bleResults[MAX_BLE_RESULTS];
static size_t bleResultCount = 0;

static char frameBuffer[FRAME_BUFFER_SIZE];
static DynamicJsonDocument telemetryDoc(TELEMETRY_DOC_CAPACITY);

// WebSocket state
enum WsState : uint8_t { WS_IDLE, WS_WAITING_RETRY, WS_CONNECTING, WS_CONNECTED };
static WsState wsState = WS_IDLE;
static bool helloAcked = false;
static uint32_t connectStartedAt = 0;
static uint32_t retryAt = 0;
static uint32_t backoffMs = BACKOFF_MIN_MS;
static uint32_t lastTelemetryAt = 0;
static bool configurationInvalid = false;

// Scan scheduling
static bool wifiScanInProgress = false;
static uint32_t lastWifiScanAt = 0;
static bool wifiScanRequested = false;

#if SENTINEL_ENABLE_BLE
#if SENTINEL_CORE_V4
static BLEScan bleScan;
#else
static BLEScan *bleScan = nullptr;
#endif
static bool bleInitialized = false;
static bool bleScanInProgress = false;
static uint32_t bleScanStartedAt = 0;
static uint32_t lastBleScanAt = 0;
static bool bleScanRequested = false;
#endif

// OTA state. The OTA task only downloads/verifies/writes flash; the loop task
// owns every WebSocket call and sends the result event, so WebSocketsClient is
// never touched concurrently from two tasks.
static volatile bool otaRunning = false;
static bool otaTaskActive = false;
static volatile bool otaResultReady = false;
static volatile bool otaResultSuccess = false;
static char otaResultMessage[160] = {0};

// Wi-Fi link state
static bool wifiWasConnected = false;
static bool wifiStarted = false;
static uint32_t lastWifiAttemptAt = 0;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
static bool isSecureBackend() { return strncmp(BACKEND_URL, "wss://", 6) == 0; }

static void feedWatchdog() { esp_task_wdt_reset(); }

static bool sendJson(JsonDocument &doc) {
  if (wsState != WS_CONNECTED || !helloAcked) return false;
  if (doc.overflowed()) {
    Serial.println("JSON document overflow; frame dropped");
    return false;
  }
  const size_t length = measureJson(doc);
  if (length == 0 || length >= sizeof(frameBuffer)) {
    Serial.println("Frame too large; dropped");
    return false;
  }
  serializeJson(doc, frameBuffer, sizeof(frameBuffer));
  return socketClient.sendTXT(frameBuffer, length);
}

static void sendSimple(const char *type) {
  if (wsState != WS_CONNECTED) return;
  StaticJsonDocument<160> doc;
  doc["type"] = type;
  doc.createNestedObject("data");
  if (doc.overflowed()) return;
  const size_t length = measureJson(doc);
  serializeJson(doc, frameBuffer, sizeof(frameBuffer));
  socketClient.sendTXT(frameBuffer, length);
}

static void sendEvent(const char *severity, const char *eventType, const char *title,
                      const char *description) {
  if (wsState != WS_CONNECTED) return;
  StaticJsonDocument<512> doc;
  doc["type"] = "event";
  JsonObject data = doc.createNestedObject("data");
  data["severity"] = severity;
  data["event_type"] = eventType;
  data["title"] = title;
  data["description"] = description;
  if (doc.overflowed()) return;
  const size_t length = measureJson(doc);
  if (length >= sizeof(frameBuffer)) return;
  serializeJson(doc, frameBuffer, sizeof(frameBuffer));
  socketClient.sendTXT(frameBuffer, length);
}

static const char *authName(wifi_auth_mode_t mode) {
  switch (mode) {
    case WIFI_AUTH_OPEN: return "open";
    case WIFI_AUTH_WEP: return "wep";
    case WIFI_AUTH_WPA_PSK: return "wpa";
    case WIFI_AUTH_WPA2_PSK: return "wpa2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "wpa_wpa2";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "wpa2_enterprise";
#ifdef WIFI_AUTH_WPA3_PSK
    case WIFI_AUTH_WPA3_PSK: return "wpa3";
#endif
#ifdef WIFI_AUTH_WPA2_WPA3_PSK
    case WIFI_AUTH_WPA2_WPA3_PSK: return "wpa2_wpa3";
#endif
#ifdef WIFI_AUTH_OWE
    case WIFI_AUTH_OWE: return "owe";
#endif
#ifdef WIFI_AUTH_WAPI_PSK
    case WIFI_AUTH_WAPI_PSK: return "wapi";
#endif
    default: return "secured";
  }
}

// ---------------------------------------------------------------------------
// NVS configuration
// ---------------------------------------------------------------------------
static void loadConfigDefaults() {
  cfg.telemetryIntervalS = TELEMETRY_INTERVAL_S;
  cfg.wifiScanIntervalS = WIFI_SCAN_INTERVAL_S;
  cfg.bleScanIntervalS = BLE_SCAN_INTERVAL_S;
  cfg.bleScanWindowS = BLE_SCAN_WINDOW_S;
  cfg.bleEnabled = SENTINEL_ENABLE_BLE != 0;
  cfg.wifiSsid = WIFI_SSID;
  cfg.wifiPassword = WIFI_PASSWORD;
}

static uint32_t clampU32(uint32_t value, uint32_t lo, uint32_t hi) {
  if (value < lo) return lo;
  if (value > hi) return hi;
  return value;
}

static void loadConfigFromNvs() {
  if (!prefs.begin("sentinelx", true)) return;
  cfg.telemetryIntervalS = clampU32(prefs.getUInt("tel_s", cfg.telemetryIntervalS),
                                    MIN_TELEMETRY_S, MAX_TELEMETRY_S);
  cfg.wifiScanIntervalS = clampU32(prefs.getUInt("wifi_s", cfg.wifiScanIntervalS),
                                   MIN_SCAN_S, MAX_SCAN_S);
  cfg.bleScanIntervalS = clampU32(prefs.getUInt("ble_s", cfg.bleScanIntervalS),
                                  MIN_SCAN_S, MAX_SCAN_S);
  cfg.bleScanWindowS = clampU32(prefs.getUInt("ble_w", cfg.bleScanWindowS), 2, 20);
  cfg.bleEnabled = prefs.getBool("ble_en", cfg.bleEnabled);
  String ssid = prefs.getString("wifi_ssid", "");
  String pass = prefs.getString("wifi_pass", "");
  if (ssid.length() > 0 && ssid.length() <= 32) {
    cfg.wifiSsid = ssid;
    cfg.wifiPassword = pass;
  }
  prefs.end();
}

static void saveConfigToNvs() {
  if (!prefs.begin("sentinelx", false)) {
    Serial.println("Could not open NVS for writing");
    return;
  }
  prefs.putUInt("tel_s", cfg.telemetryIntervalS);
  prefs.putUInt("wifi_s", cfg.wifiScanIntervalS);
  prefs.putUInt("ble_s", cfg.bleScanIntervalS);
  prefs.putUInt("ble_w", cfg.bleScanWindowS);
  prefs.putBool("ble_en", cfg.bleEnabled);
  prefs.putString("wifi_ssid", cfg.wifiSsid);
  prefs.putString("wifi_pass", cfg.wifiPassword);
  prefs.end();
}

// ---------------------------------------------------------------------------
// Wi-Fi connection management (non-blocking)
// ---------------------------------------------------------------------------
static void beginWifiConnection() {
  lastWifiAttemptAt = millis();
  wifiStarted = true;
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.persistent(false);
  WiFi.begin(cfg.wifiSsid.c_str(), cfg.wifiPassword.c_str());
}

static void serviceWifi(uint32_t now) {
  if (WiFi.status() == WL_CONNECTED) return;
  if (!wifiStarted || (now - lastWifiAttemptAt >= WIFI_RETRY_MS)) {
    Serial.println("Connecting to configured 2.4 GHz Wi-Fi");
    beginWifiConnection();
  }
}

// ---------------------------------------------------------------------------
// Passive Wi-Fi scan (asynchronous, never transmits)
// ---------------------------------------------------------------------------
static void startWifiScan() {
  if (wifiScanInProgress || WiFi.status() != WL_CONNECTED) return;
  // async=true, show_hidden=true, passive=true, max_ms_per_chan=120, channel=0 (all)
  int16_t result = WiFi.scanNetworks(true, true, true, 120, 0);
  if (result == WIFI_SCAN_RUNNING) {
    wifiScanInProgress = true;
    wifiScanRequested = false;
  } else if (result == WIFI_SCAN_FAILED) {
    WiFi.scanDelete();
    wifiScanRequested = false;
    Serial.println("Could not start passive Wi-Fi scan");
  } else {
    // Completed immediately (zero networks or synchronous result).
    wifiScanRequested = false;
    lastWifiScanAt = millis();
  }
}

static void pollWifiScan() {
  if (!wifiScanInProgress) return;
  int16_t count = WiFi.scanComplete();
  if (count == WIFI_SCAN_RUNNING) return;
  wifiScanInProgress = false;
  lastWifiScanAt = millis();
  if (count < 0) {
    WiFi.scanDelete();
    return;
  }
  size_t limit = min(static_cast<size_t>(count), static_cast<size_t>(MAX_WIFI_RESULTS));
  wifiResultCount = 0;
  for (size_t i = 0; i < limit; ++i) {
    AccessPoint &ap = wifiResults[wifiResultCount];
    String ssid = WiFi.SSID(static_cast<int>(i));
    String bssid = WiFi.BSSIDstr(static_cast<int>(i));
    wifi_auth_mode_t mode = WiFi.encryptionType(static_cast<int>(i));
    snprintf(ap.ssid, sizeof(ap.ssid), "%s", ssid.c_str());
    snprintf(ap.bssid, sizeof(ap.bssid), "%s", bssid.c_str());
    snprintf(ap.auth, sizeof(ap.auth), "%s", authName(mode));
    ap.rssi = static_cast<int16_t>(WiFi.RSSI(static_cast<int>(i)));
    ap.channel = static_cast<uint8_t>(WiFi.channel(static_cast<int>(i)));
    ap.hidden = ssid.length() == 0;
#ifdef WIFI_AUTH_WPA3_PSK
    ap.wpa3 = (mode == WIFI_AUTH_WPA3_PSK)
#ifdef WIFI_AUTH_WPA2_WPA3_PSK
              || (mode == WIFI_AUTH_WPA2_WPA3_PSK)
#endif
        ;
#else
    ap.wpa3 = false;
#endif
    ++wifiResultCount;
  }
  WiFi.scanDelete();
  Serial.printf("Passive Wi-Fi scan complete: %u network(s)\n",
                static_cast<unsigned>(wifiResultCount));
}

// ---------------------------------------------------------------------------
// Passive BLE scan (non-blocking, passive scanning - no scan requests)
// ---------------------------------------------------------------------------
#if SENTINEL_ENABLE_BLE

static void storeBleResult(const String &address, const String &name, int rssi,
                           uint8_t addressType) {
  if (address.length() == 0) return;
  // Update an existing entry, otherwise append up to the fixed-size table.
  size_t index = bleResultCount;
  for (size_t i = 0; i < bleResultCount; ++i) {
    if (strncmp(bleResults[i].address, address.c_str(), sizeof(bleResults[i].address)) == 0) {
      index = i;
      break;
    }
  }
  if (index >= MAX_BLE_RESULTS) return;
  if (index == bleResultCount) ++bleResultCount;
  BleAdvertisement &entry = bleResults[index];
  snprintf(entry.address, sizeof(entry.address), "%s", address.c_str());
  snprintf(entry.name, sizeof(entry.name), "%s", name.c_str());
  entry.rssi = static_cast<int8_t>(rssi);
  entry.address_type = addressType;
  snprintf(entry.type, sizeof(entry.type), "%s", "advertisement");
}

#if SENTINEL_CORE_V4
static void recordBleAdvertisement(const BLEAdvertisedDevice &device) {
  if (!cfg.bleEnabled) return;
  String address = device.getAddress().toString();
  String name = device.getName();
  if (name.length() > 32) name = name.substring(0, 32);
  uint8_t addressType = static_cast<uint8_t>(device.getAddressType());
  storeBleResult(address, name, device.getRSSI(), addressType);
}
#else
class SentinelBleCallbacks : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice device) override {
    if (!cfg.bleEnabled) return;
    String address = device.getAddress().toString();
    String name = device.haveName() ? String(device.getName().c_str()) : String("");
    if (name.length() > 32) name = name.substring(0, 32);
    uint8_t addressType = static_cast<uint8_t>(device.getAddress().getType());
    storeBleResult(address, name, device.getRSSI(), addressType);
  }
};

static SentinelBleCallbacks bleCallbacks;
#endif

static void stopBleScan() {
  if (bleScanInProgress) {
#if SENTINEL_CORE_V4
    bleScan.stop();
#else
    bleScan->stop();
#endif
    bleScanInProgress = false;
  }
}

static void initBle() {
  if (bleInitialized || !cfg.bleEnabled) return;
#if SENTINEL_CORE_V4
  BTStatus beginStatus = BLE.begin("");
  if (!beginStatus) {
    Serial.printf("BLE init failed: %s\n", beginStatus.toString());
    return;
  }
  bleScan = BLE.getScan();
  if (!bleScan) {
    Serial.println("BLE scan object unavailable");
    return;
  }
  bleScan.onResult(recordBleAdvertisement);
  bleScan.setActiveScan(false);  // passive scan only
  bleScan.setInterval(100);
  bleScan.setWindow(80);
#else
  BLEDevice::init("");
  bleScan = BLEDevice::getScan();
  if (bleScan == nullptr) {
    Serial.println("BLE scan object unavailable");
    return;
  }
  bleScan->setAdvertisedDeviceCallbacks(&bleCallbacks, true);
  bleScan->setActiveScan(false);  // passive scan only
  bleScan->setInterval(100);
  bleScan->setWindow(80);
#endif
  bleInitialized = true;
  Serial.println("BLE passive scanner initialized");
}

static void startBleScan() {
  if (!cfg.bleEnabled) return;
  if (!bleInitialized) initBle();
  if (!bleInitialized || !bleScan || bleScanInProgress) return;
  bleResultCount = 0;
  // duration=0 starts scanning and returns immediately (non-blocking); we stop
  // it explicitly after bleScanWindowS in serviceBle().
#if SENTINEL_CORE_V4
  bleScan.clearResults();
  bleScan.start(0, false);
  bool started = bleScan.isScanning();
#else
  bleScan->clearResults();
  bleScan->start(0, false);
  bool started = bleScan->isScanning();
#endif
  if (started) {
    bleScanInProgress = true;
    bleScanStartedAt = millis();
    bleScanRequested = false;
    lastBleScanAt = millis();
  } else {
    bleScanRequested = false;
    Serial.println("Could not start BLE passive scan");
  }
}

static void serviceBle(uint32_t now) {
  if (!bleInitialized || !cfg.bleEnabled) return;
  if (bleScanInProgress) {
    if (now - bleScanStartedAt >= cfg.bleScanWindowS * 1000UL) {
      stopBleScan();
      Serial.printf("BLE passive scan complete: %u advertisement(s)\n",
                    static_cast<unsigned>(bleResultCount));
    }
    return;
  }
  if (bleScanRequested || lastBleScanAt == 0 ||
      (now - lastBleScanAt >= cfg.bleScanIntervalS * 1000UL)) {
    startBleScan();
  }
}

#endif  // SENTINEL_ENABLE_BLE

// ---------------------------------------------------------------------------
// Backend frames: hello, telemetry, config.update, ota.update
// ---------------------------------------------------------------------------
static bool sendHello() {
  DynamicJsonDocument doc(768);
  doc["type"] = "hello";
  JsonObject data = doc.createNestedObject("data");
  data["firmware_version"] = FW_VERSION;
  data["platform"] = "esp32s3";
  data["board"] = BOARD_NAME;
  JsonArray caps = data.createNestedArray("capabilities");
  caps.add("wifi.scan");
  if (cfg.bleEnabled) caps.add("ble.scan");
  caps.add("nvs.config");
  caps.add("ota.verified");
  data["flash_size"] = ESP.getFlashChipSize();
  data["psram_size"] = ESP.getPsramSize();
  JsonObject sensor = data.createNestedObject("sensor_status");
  sensor["wifi_connected"] = WiFi.status() == WL_CONNECTED;
  sensor["ble_enabled"] = cfg.bleEnabled;
#if SENTINEL_ENABLE_BLE
  sensor["ble_initialized"] = bleInitialized;
  sensor["ble_scanning"] = bleScanInProgress;
  sensor["ble_results"] = bleResultCount;
#else
  sensor["ble_initialized"] = false;
  sensor["ble_scanning"] = false;
  sensor["ble_results"] = 0;
#endif
  sensor["wifi_results"] = wifiResultCount;
  sensor["wifi_scanning"] = wifiScanInProgress;
  sensor["free_heap"] = ESP.getFreeHeap();
  sensor["uptime_s"] = millis() / 1000UL;
  if (doc.overflowed()) return false;
  const size_t length = measureJson(doc);
  if (length == 0 || length >= sizeof(frameBuffer)) return false;
  serializeJson(doc, frameBuffer, sizeof(frameBuffer));
  return socketClient.sendTXT(frameBuffer, length);
}

static void sendTelemetry() {
  if (otaRunning) return;
  telemetryDoc.clear();
  telemetryDoc["type"] = "telemetry";
  JsonObject data = telemetryDoc.createNestedObject("data");
  JsonArray wifi = data.createNestedArray("wifi");
  for (size_t i = 0; i < wifiResultCount; ++i) {
    const AccessPoint &ap = wifiResults[i];
    JsonObject item = wifi.createNestedObject();
    item["ssid"] = ap.ssid;
    item["bssid"] = ap.bssid;
    item["rssi"] = ap.rssi;
    item["channel"] = ap.channel;
    item["auth"] = ap.auth;
    item["hidden"] = ap.hidden;
  }
  JsonArray ble = data.createNestedArray("ble");
  for (size_t i = 0; i < bleResultCount; ++i) {
    const BleAdvertisement &entry = bleResults[i];
    JsonObject item = ble.createNestedObject();
    item["address"] = entry.address;
    if (entry.name[0] != '\0') item["name"] = entry.name; else item["name"] = nullptr;
    item["rssi"] = entry.rssi;
    item["address_type"] = entry.address_type == 0 ? "public" : "random";
    item["type"] = entry.type;
  }
  JsonObject status = data.createNestedObject("status");
  status["rssi"] = WiFi.RSSI();
  status["ip"] = WiFi.localIP().toString();
  status["connected_ssid"] = WiFi.SSID();
  status["uptime_s"] = millis() / 1000UL;
  status["free_heap"] = ESP.getFreeHeap();
  status["flash_size"] = ESP.getFlashChipSize();
  status["psram_size"] = ESP.getPsramSize();
  status["wifi_count"] = wifiResultCount;
  status["ble_count"] = bleResultCount;
  status["ble_enabled"] = cfg.bleEnabled;

  if (telemetryDoc.overflowed()) {
    Serial.println("Telemetry JSON overflow; frame skipped");
    return;
  }
  const size_t length = measureJson(telemetryDoc);
  if (length == 0 || length >= sizeof(frameBuffer)) {
    Serial.println("Telemetry frame too large; frame skipped");
    return;
  }
  serializeJson(telemetryDoc, frameBuffer, sizeof(frameBuffer));
  if (socketClient.sendTXT(frameBuffer, length)) lastTelemetryAt = millis();
}

static void sendConfigAck(bool applied, const char *errorText) {
  StaticJsonDocument<384> doc;
  doc["type"] = "config.ack";
  JsonObject data = doc.createNestedObject("data");
  data["applied"] = applied;
  data["telemetry_interval_s"] = cfg.telemetryIntervalS;
  data["wifi_scan_interval_s"] = cfg.wifiScanIntervalS;
  data["ble_scan_interval_s"] = cfg.bleScanIntervalS;
  data["ble_scan_window_s"] = cfg.bleScanWindowS;
  data["ble_enabled"] = cfg.bleEnabled;
  if (errorText != nullptr) data["error"] = errorText;
  if (wsState != WS_CONNECTED) return;
  const size_t length = measureJson(doc);
  serializeJson(doc, frameBuffer, sizeof(frameBuffer));
  socketClient.sendTXT(frameBuffer, length);
}

static void handleConfigUpdate(const JsonObjectConst &config, bool force) {
  bool applied = false;
  bool wifiChanged = false;
  bool bleWasEnabled = cfg.bleEnabled;
  const char *errorText = nullptr;

  // Apply validated keys. Unknown keys are ignored safely.
  if (config.containsKey("telemetry_interval_s")) {
    uint32_t value = config["telemetry_interval_s"] | cfg.telemetryIntervalS;
    if (value >= MIN_TELEMETRY_S && value <= MAX_TELEMETRY_S) {
      cfg.telemetryIntervalS = value; applied = true;
    } else errorText = "telemetry_interval_s out of range";
  }
  if (config.containsKey("wifi_scan_interval_s")) {
    uint32_t value = config["wifi_scan_interval_s"] | cfg.wifiScanIntervalS;
    if (value >= MIN_SCAN_S && value <= MAX_SCAN_S) {
      cfg.wifiScanIntervalS = value; applied = true;
    } else errorText = "wifi_scan_interval_s out of range";
  }
  if (config.containsKey("ble_scan_interval_s")) {
    uint32_t value = config["ble_scan_interval_s"] | cfg.bleScanIntervalS;
    if (value >= MIN_SCAN_S && value <= MAX_SCAN_S) {
      cfg.bleScanIntervalS = value; applied = true;
    } else errorText = "ble_scan_interval_s out of range";
  }
  if (config.containsKey("ble_scan_window_s")) {
    uint32_t value = config["ble_scan_window_s"] | cfg.bleScanWindowS;
    if (value >= 2 && value <= 20) {
      cfg.bleScanWindowS = value; applied = true;
    } else errorText = "ble_scan_window_s out of range";
  }
  if (config.containsKey("ble_enabled")) {
    cfg.bleEnabled = config["ble_enabled"] | cfg.bleEnabled;
    applied = true;
  }
  if (config.containsKey("wifi_ssid")) {
    const char *ssid = config["wifi_ssid"] | "";
    const char *pass = config["wifi_password"] | cfg.wifiPassword.c_str();
    size_t ssidLen = strlen(ssid);
    size_t passLen = strlen(pass);
    if (ssidLen > 0 && ssidLen <= 32 && passLen <= 64) {
      cfg.wifiSsid = ssid;
      cfg.wifiPassword = pass;
      wifiChanged = true;
      applied = true;
    } else errorText = "invalid Wi-Fi credentials";
  }

  if (applied) saveConfigToNvs();

  if (wifiChanged) {
    Serial.println("Wi-Fi credentials updated; reconnecting");
    WiFi.disconnect();
    wifiStarted = false;
    lastWifiAttemptAt = 0;
  }

  if (force && errorText != nullptr) {
    // Forced updates cannot apply invalid values; report the error instead of
    // silently accepting them.
    sendConfigAck(false, errorText);
    return;
  }

#if SENTINEL_ENABLE_BLE
  if (!bleWasEnabled && cfg.bleEnabled) initBle();
  if (bleWasEnabled != cfg.bleEnabled) stopBleScan();
#endif
  Serial.printf("Config update applied=%s force=%s\n", applied ? "true" : "false",
                force ? "true" : "false");
  sendConfigAck(applied, errorText);
}

// ---------------------------------------------------------------------------
// OTA: HTTPS download + SHA-256 + public-key signature verification
// ---------------------------------------------------------------------------
static String toHexLower(const uint8_t *data, size_t length) {
  static const char *hex = "0123456789abcdef";
  String out;
  out.reserve(length * 2);
  for (size_t i = 0; i < length; ++i) {
    out += hex[(data[i] >> 4) & 0x0f];
    out += hex[data[i] & 0x0f];
  }
  return out;
}

static bool hexEqualsIgnoreCase(const String &a, const String &b) {
  if (a.length() != b.length()) return false;
  for (size_t i = 0; i < a.length(); ++i) {
    char ca = a[i];
    char cb = b[i];
    if (ca >= 'A' && ca <= 'F') ca = ca - 'A' + 'a';
    if (cb >= 'A' && cb <= 'F') cb = cb - 'A' + 'a';
    if (ca != cb) return false;
  }
  return true;
}

static int decodeHex(const String &hex, uint8_t *out, size_t maxLen) {
  if (hex.length() == 0 || (hex.length() % 2) != 0) return -1;
  size_t len = hex.length() / 2;
  if (len > maxLen) return -1;
  for (size_t i = 0; i < len; ++i) {
    char pair[3] = {hex[i * 2], hex[i * 2 + 1], 0};
    char *end = nullptr;
    long value = strtol(pair, &end, 16);
    if (end == pair || *end != '\0') return -1;
    out[i] = static_cast<uint8_t>(value);
  }
  return static_cast<int>(len);
}

static bool verifySignature(const uint8_t *digest, size_t digestLen,
                            const String &signatureHex) {
  if (strlen(OTA_PUBLIC_KEY_PEM) < 40) {
    Serial.println("OTA refused: OTA_PUBLIC_KEY_PEM is not configured");
    return false;
  }
  uint8_t signature[512];
  int sigLen = decodeHex(signatureHex, signature, sizeof(signature));
  if (sigLen <= 0) {
    Serial.println("OTA refused: invalid signature encoding (expected hex)");
    return false;
  }
  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);
  bool ok = false;
  int rc = mbedtls_pk_parse_public_key(
      &pk, reinterpret_cast<const unsigned char *>(OTA_PUBLIC_KEY_PEM),
      strlen(OTA_PUBLIC_KEY_PEM) + 1);
  if (rc != 0) {
    Serial.printf("OTA refused: could not parse public key (mbedtls %d)\n", rc);
  } else {
    // ECDSA signatures from OpenSSL are DER-encoded; RSA signatures (PKCS#1 v1.5)
    // also verify with mbedtls_pk_verify using SHA-256 over the digest.
    rc = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, digest, digestLen,
                           signature, static_cast<size_t>(sigLen));
    ok = (rc == 0);
    if (!ok) Serial.printf("OTA refused: signature verification failed (mbedtls %d)\n", rc);
  }
  mbedtls_pk_free(&pk);
  return ok;
}

static void otaTask(void *parameter) {
  char *urlArg = static_cast<char *>(parameter);
  String url(urlArg);
  free(urlArg);

  otaRunning = true;
  char errorMsg[160] = {0};
  String digestHex;
  String signatureHex;
  uint8_t digest[32];
  bool hasherReady = false;
#if SENTINEL_CORE_V4
  psa_hash_operation_t sha = PSA_HASH_OPERATION_INIT;
#else
  mbedtls_sha256_context sha;
#endif

  // Format: "<https-url>\n<sha256-hex>\n<signature-hex>"
  int nl1 = url.indexOf('\n');
  int nl2 = url.indexOf('\n', nl1 + 1);
  if (nl1 < 0 || nl2 < 0) {
    snprintf(errorMsg, sizeof(errorMsg), "malformed ota.update payload");
  } else {
    digestHex = url.substring(nl1 + 1, nl2);
    signatureHex = url.substring(nl2 + 1);
    url = url.substring(0, nl1);
  }

  size_t totalWritten = 0;
  if (errorMsg[0] == '\0' && !url.startsWith("https://")) {
    snprintf(errorMsg, sizeof(errorMsg), "OTA URL must use https://");
  }
  if (errorMsg[0] == '\0' && strlen(BACKEND_CA_CERT) < 40) {
    snprintf(errorMsg, sizeof(errorMsg), "OTA requires BACKEND_CA_CERT");
  }
  if (errorMsg[0] == '\0' && digestHex.length() != 64) {
    snprintf(errorMsg, sizeof(errorMsg), "sha256 must be 64 hex characters");
  }

  if (errorMsg[0] == '\0') {
    WiFiClientSecure client;
    client.setCACert(BACKEND_CA_CERT);
    HTTPClient http;
    http.setTimeout(15000);
    if (!http.begin(client, url)) {
      snprintf(errorMsg, sizeof(errorMsg), "could not open OTA HTTPS connection");
    } else {
      int code = http.GET();
      if (code != HTTP_CODE_OK) {
        snprintf(errorMsg, sizeof(errorMsg), "OTA download failed: HTTP %d", code);
      } else {
        int contentLength = http.getSize();
        if (!Update.begin(contentLength > 0 ? static_cast<size_t>(contentLength) : UPDATE_SIZE_UNKNOWN)) {
          snprintf(errorMsg, sizeof(errorMsg), "Update.begin failed: %s", Update.errorString());
        } else {
#if SENTINEL_CORE_V4
          if (psa_hash_setup(&sha, PSA_ALG_SHA_256) == PSA_SUCCESS) hasherReady = true;
#else
          mbedtls_sha256_init(&sha);
          mbedtls_sha256_starts(&sha, 0);
          hasherReady = true;
#endif
          WiFiClient *stream = http.getStreamPtr();
          uint8_t buffer[2048];
          uint32_t lastData = millis();
          while (http.connected() && (contentLength < 0 || totalWritten < static_cast<size_t>(contentLength))) {
            size_t available = stream->available();
            if (available > 0) {
              size_t toRead = min(available, sizeof(buffer));
              int readLen = stream->readBytes(buffer, toRead);
              if (readLen > 0) {
#if SENTINEL_CORE_V4
                if (psa_hash_update(&sha, buffer, static_cast<size_t>(readLen)) != PSA_SUCCESS) {
                  snprintf(errorMsg, sizeof(errorMsg), "SHA-256 update failed");
                  break;
                }
#else
                mbedtls_sha256_update(&sha, buffer, static_cast<size_t>(readLen));
#endif
                if (Update.write(buffer, static_cast<size_t>(readLen)) != static_cast<size_t>(readLen)) {
                  snprintf(errorMsg, sizeof(errorMsg), "flash write failed: %s", Update.errorString());
                  break;
                }
                totalWritten += static_cast<size_t>(readLen);
                lastData = millis();
              }
            } else {
              if (contentLength < 0 && millis() - lastData > 10000) break;
              delay(1);
            }
            // The Arduino loop task keeps feeding the watchdog while this OTA
            // task runs on the other core.
          }
          if (errorMsg[0] == '\0' && (contentLength > 0 && totalWritten != static_cast<size_t>(contentLength))) {
            snprintf(errorMsg, sizeof(errorMsg), "OTA download truncated (%u/%d bytes)",
                     static_cast<unsigned>(totalWritten), contentLength);
          }
        }
      }
      http.end();
    }
  }

  if (hasherReady && errorMsg[0] == '\0') {
#if SENTINEL_CORE_V4
    size_t digestLen = 0;
    if (psa_hash_finish(&sha, digest, sizeof(digest), &digestLen) != PSA_SUCCESS ||
        digestLen != sizeof(digest)) {
      snprintf(errorMsg, sizeof(errorMsg), "SHA-256 finalization failed");
    }
#else
    mbedtls_sha256_finish(&sha, digest);
    mbedtls_sha256_free(&sha);
#endif
  } else if (hasherReady) {
#if SENTINEL_CORE_V4
    psa_hash_abort(&sha);
#else
    mbedtls_sha256_free(&sha);
#endif
  }

  if (errorMsg[0] == '\0') {
    String actualHex = toHexLower(digest, sizeof(digest));
    if (!hexEqualsIgnoreCase(actualHex, digestHex)) {
      snprintf(errorMsg, sizeof(errorMsg), "SHA-256 mismatch: expected %s got %s",
               digestHex.c_str(), actualHex.c_str());
    }
  }
  if (errorMsg[0] == '\0' && !verifySignature(digest, sizeof(digest), signatureHex)) {
    snprintf(errorMsg, sizeof(errorMsg), "firmware signature verification failed");
  }

  if (errorMsg[0] == '\0') {
    if (!Update.end(true)) {
      snprintf(errorMsg, sizeof(errorMsg), "Update.end failed: %s", Update.errorString());
    }
  } else {
    Update.abort();
  }

  if (errorMsg[0] == '\0') {
    otaResultSuccess = true;
    otaResultMessage[0] = '\0';
  } else {
    Serial.printf("OTA failed: %s\n", errorMsg);
    otaResultSuccess = false;
    snprintf(otaResultMessage, sizeof(otaResultMessage), "%s", errorMsg);
  }
  otaResultReady = true;  // published last; loop task consumes the result
  otaTaskActive = false;
  vTaskDelete(nullptr);
}

// Runs only in the Arduino loop task (same task that calls socketClient.loop()).
static void serviceOtaResult() {
  if (!otaResultReady) return;
  if (otaResultSuccess) {
    Serial.println("OTA verified and written; rebooting");
    sendEvent("high", "ota.applied", "Firmware update applied",
              "Signed firmware verified (SHA-256 + signature) and written; device is rebooting.");
    delay(500);
    esp_restart();
  }
  sendEvent("medium", "ota.failed", "Firmware update rejected", otaResultMessage);
  otaRunning = false;
  otaResultReady = false;
}

static void handleOtaUpdate(const JsonObjectConst &data) {
  if (otaTaskActive) {
    Serial.println("OTA already in progress");
    return;
  }
  const char *url = data["url"] | "";
  const char *sha256 = data["sha256"] | "";
  const char *signature = data["signature"] | "";
  if (strlen(url) == 0 || strlen(sha256) != 64 || strlen(signature) < 64) {
    sendEvent("medium", "ota.failed", "Firmware update rejected",
              "ota.update requires url (https), sha256 (64 hex) and signature (hex)");
    return;
  }
  if (strncmp(url, "https://", 8) != 0) {
    sendEvent("medium", "ota.failed", "Firmware update rejected", "OTA URL must use https://");
    return;
  }
  String payload(url);
  payload += "\n";
  payload += sha256;
  payload += "\n";
  payload += signature;
  char *arg = static_cast<char *>(malloc(payload.length() + 1));
  if (arg == nullptr) {
    sendEvent("medium", "ota.failed", "Firmware update rejected", "out of memory");
    return;
  }
  strcpy(arg, payload.c_str());
  otaTaskActive = true;
  BaseType_t created = xTaskCreatePinnedToCore(otaTask, "sentinel_ota", 12288, arg, 1, nullptr, 0);
  if (created != pdPASS) {
    free(arg);
    otaTaskActive = false;
    sendEvent("medium", "ota.failed", "Firmware update rejected", "could not start OTA task");
  }
}

// ---------------------------------------------------------------------------
// WebSocket events
// ---------------------------------------------------------------------------
static void scheduleRetry(uint32_t now) {
  retryAt = now + backoffMs;
  wsState = WS_WAITING_RETRY;
  backoffMs = min(BACKOFF_MAX_MS, backoffMs * 2UL);
  if (backoffMs < BACKOFF_MIN_MS) backoffMs = BACKOFF_MIN_MS;
}

static void handleFrame(WStype_t type, uint8_t *payload, size_t length) {
  uint32_t now = millis();
  if (type == WStype_CONNECTED) {
    wsState = WS_CONNECTED;
    helloAcked = false;
    backoffMs = BACKOFF_MIN_MS;
    Serial.println("WebSocket connected; sending hello");
    if (!sendHello()) {
      Serial.println("Could not send hello; closing WebSocket");
      socketClient.disconnect();
    }
  } else if (type == WStype_DISCONNECTED) {
    if (wsState != WS_WAITING_RETRY) {
      Serial.println("WebSocket disconnected");
      helloAcked = false;
      scheduleRetry(now);
    }
  } else if (type == WStype_TEXT) {
    if (length == 0 || length > 4096) {
      Serial.println("Ignoring empty or oversized WebSocket frame");
      return;
    }
    DynamicJsonDocument msg(4096);
    if (deserializeJson(msg, payload, length)) {
      Serial.println("Ignoring malformed JSON frame");
      return;
    }
    const char *kind = msg["type"] | "";
    JsonObjectConst data = msg["data"].as<JsonObjectConst>();
    if (!strcmp(kind, "hello.ack")) {
      helloAcked = true;
      lastTelemetryAt = 0;  // send telemetry immediately on next loop
      Serial.println("Backend hello.ack received");
    } else if (!strcmp(kind, "ping")) {
      sendSimple("pong");
    } else if (!strcmp(kind, "pong")) {
      // heartbeat acknowledged
    } else if (!strcmp(kind, "error")) {
      Serial.printf("Backend error: %s\n", msg["data"]["message"] | "unknown");
    } else if (!strcmp(kind, "scan.request")) {
      if (now - lastWifiScanAt >= MIN_SCAN_S * 1000UL && !wifiScanInProgress)
        wifiScanRequested = true;
      else
        Serial.println("Wi-Fi scan request ignored by rate limit");
    } else if (!strcmp(kind, "ble.scan.request")) {
#if SENTINEL_ENABLE_BLE
      if (cfg.bleEnabled && now - lastBleScanAt >= MIN_SCAN_S * 1000UL && !bleScanInProgress)
        bleScanRequested = true;
      else
        Serial.println("BLE scan request ignored by rate limit or disabled BLE");
#endif
    } else if (!strcmp(kind, "config.update")) {
      JsonObjectConst config = data["config"].as<JsonObjectConst>();
      bool force = data["force"] | false;
      if (config.isNull()) {
        sendConfigAck(false, "config must be an object");
      } else {
        handleConfigUpdate(config, force);
      }
    } else if (!strcmp(kind, "ota.update")) {
      handleOtaUpdate(data);
    }
  } else if (type == WStype_ERROR) {
    Serial.println("WebSocket transport error");
  }
}

static void beginSocket() {
  String url(BACKEND_URL);
  bool secure = isSecureBackend();
  String scheme = secure ? "wss://" : "ws://";
  if (!url.startsWith(scheme) || url.indexOf("/ws/device") < 0 ||
      url.indexOf("?") >= 0 || strlen(DEVICE_KEY) < 40) {
    Serial.println("Invalid BACKEND_URL or DEVICE_KEY; check config.h");
    configurationInvalid = true;
    return;
  }
  String rest = url.substring(scheme.length());
  int slash = rest.indexOf('/');
  String hostPort = slash < 0 ? rest : rest.substring(0, slash);
  String path = slash < 0 ? "/ws/device" : rest.substring(slash);
  int colon = hostPort.lastIndexOf(':');
  String host = colon < 0 ? hostPort : hostPort.substring(0, colon);
  uint16_t port = colon < 0 ? (secure ? 443 : 80) : hostPort.substring(colon + 1).toInt();
  if (host.length() == 0 || port == 0 || path != "/ws/device") {
    Serial.println("Invalid backend host, port, or WebSocket path");
    configurationInvalid = true;
    return;
  }
  if (secure && (strlen(BACKEND_CA_CERT) < 40 || strstr(BACKEND_CA_CERT, "BEGIN CERTIFICATE") == nullptr)) {
    Serial.println("wss:// requires BACKEND_CA_CERT; refusing insecure TLS");
    configurationInvalid = true;
    return;
  }

  static char authHeader[160];
  snprintf(authHeader, sizeof(authHeader), "X-Device-Key: %s\r\n", DEVICE_KEY);
  socketClient.setExtraHeaders(authHeader);
  socketClient.onEvent(handleFrame);
  if (secure) socketClient.beginSslWithCA(host.c_str(), port, path.c_str(), BACKEND_CA_CERT);
  else socketClient.begin(host.c_str(), port, path.c_str());
  wsState = WS_CONNECTING;
  connectStartedAt = millis();
  Serial.printf("Connecting to backend at %s:%u%s\n", host.c_str(), port, secure ? " (TLS)" : "");
}

// ---------------------------------------------------------------------------
// Watchdog
// ---------------------------------------------------------------------------
static void initWatchdog() {
#if ESP_IDF_VERSION_MAJOR >= 5
  esp_task_wdt_config_t config = {};
  config.timeout_ms = WDT_TIMEOUT_S * 1000UL;
  config.idle_core_mask = 0;
  config.trigger_panic = true;
  esp_err_t err = esp_task_wdt_init(&config);
  if (err == ESP_ERR_INVALID_STATE) esp_task_wdt_reconfigure(&config);
#else
  esp_task_wdt_init(WDT_TIMEOUT_S, true);
#endif
  esp_err_t addErr = esp_task_wdt_add(NULL);
  if (addErr != ESP_OK && addErr != ESP_ERR_INVALID_ARG) {
    Serial.printf("Watchdog add failed: %d\n", static_cast<int>(addErr));
  }
}

// ---------------------------------------------------------------------------
// setup() / loop()
// ---------------------------------------------------------------------------
void setup() {
  Serial.begin(115200);
  delay(100);
  Serial.println();
  Serial.printf("SENTINEL X ESP32-S3 passive sensor firmware v%s\n", FW_VERSION);
  Serial.printf("Chip: %s  flash=%u bytes  psram=%u bytes\n",
                ESP.getChipModel(), static_cast<unsigned>(ESP.getFlashChipSize()),
                static_cast<unsigned>(ESP.getPsramSize()));

  loadConfigDefaults();
  loadConfigFromNvs();
  Serial.printf("Config: telemetry=%us wifi_scan=%us ble_scan=%us ble_window=%us ble=%s\n",
                static_cast<unsigned>(cfg.telemetryIntervalS),
                static_cast<unsigned>(cfg.wifiScanIntervalS),
                static_cast<unsigned>(cfg.bleScanIntervalS),
                static_cast<unsigned>(cfg.bleScanWindowS),
                cfg.bleEnabled ? "enabled" : "disabled");

  initWatchdog();

#if SENTINEL_ENABLE_BLE
  if (cfg.bleEnabled) initBle();
#else
  cfg.bleEnabled = false;
#endif

  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.persistent(false);
  beginWifiConnection();

  beginSocket();
  if (!configurationInvalid) backoffMs = BACKOFF_MIN_MS;
}

void loop() {
  uint32_t now = millis();
  feedWatchdog();
  serviceOtaResult();

  serviceWifi(now);
  bool wifiConnected = (WiFi.status() == WL_CONNECTED);

  if (!wifiConnected) {
    if (wifiWasConnected) {
      if (wsState == WS_CONNECTED || wsState == WS_CONNECTING) socketClient.disconnect();
      wsState = WS_IDLE;
      helloAcked = false;
      wifiScanInProgress = false;
      wifiScanRequested = false;
#if SENTINEL_ENABLE_BLE
      stopBleScan();
      bleScanRequested = false;
#endif
      WiFi.scanDelete();
      Serial.println("Wi-Fi lost; WebSocket closed until Wi-Fi returns");
    }
    wifiWasConnected = false;
    // Still give the WebSocket state machine a chance to reset, then wait.
    if (!configurationInvalid && wifiStarted && now - lastWifiAttemptAt >= 1000) {
      // non-blocking; retry is scheduled by serviceWifi()
    }
    delay(5);
    return;
  }

  if (!wifiWasConnected) {
    Serial.printf("Wi-Fi connected, IP %s\n", WiFi.localIP().toString().c_str());
    wifiWasConnected = true;
  }

  // WebSocket state machine
  if (!configurationInvalid) {
    if (wsState == WS_CONNECTED) {
      socketClient.loop();
    } else if (wsState == WS_CONNECTING) {
      socketClient.loop();
      if (wsState == WS_CONNECTING && now - connectStartedAt >= CONNECT_TIMEOUT_MS) {
        Serial.println("WebSocket connection timed out");
        socketClient.disconnect();
        scheduleRetry(now);
      }
    } else if (wsState == WS_WAITING_RETRY) {
      if (static_cast<int32_t>(now - retryAt) >= 0) beginSocket();
    } else {
      beginSocket();
    }
  }

  // Passive Wi-Fi scanning (async, non-blocking)
  pollWifiScan();
  if (!wifiScanInProgress && helloAcked &&
      (wifiScanRequested || lastWifiScanAt == 0 ||
       now - lastWifiScanAt >= cfg.wifiScanIntervalS * 1000UL)) {
    if (wifiScanRequested || lastWifiScanAt == 0 ||
        now - lastWifiScanAt >= cfg.wifiScanIntervalS * 1000UL) {
      startWifiScan();
    }
  }

#if SENTINEL_ENABLE_BLE
  serviceBle(now);
#endif

  // Telemetry every telemetryIntervalS after hello.ack (or immediately once).
  if (wsState == WS_CONNECTED && helloAcked && !otaRunning &&
      (lastTelemetryAt == 0 || now - lastTelemetryAt >= cfg.telemetryIntervalS * 1000UL)) {
    sendTelemetry();
  }

  delay(2);
}
