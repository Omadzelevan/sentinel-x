#include <Arduino.h>
#include <WiFi.h>
#include <WebSocketsClient.h>
#include <ArduinoJson.h>
#include "config.h"

// // Arduino-ESP32 target: ESP32-S3 N16R8.
// Board: ESP32-S3 N16R8, Flash: 16 MB, PSRAM: 8 MHz, Wi-Fi: 2.4 GHz, BLE.

static constexpr char FW_VERSION[] = "2.1.0";
static constexpr uint32_t TELEMETRY_MS = 15000;
static constexpr uint32_t SCAN_MIN_INTERVAL_MS = 60000;
static constexpr uint32_t CONNECT_TIMEOUT_MS = 15000;
static constexpr uint32_t BACKOFF_MIN_MS = 1000;
static constexpr uint32_t BACKOFF_MAX_MS = 60000;
static constexpr size_t MAX_APS = 128;
static constexpr size_t MAX_BLES = 128;
static constexpr size_t TELEMETRY_DOC_CAPACITY = 32768;
static constexpr size_t MAX_FRAME_BYTES = 32768;
static constexpr uint32_t WDT_TIMEOUT_S = 8;

struct AccessPoint {
  char ssid[33];
  char bssid[18];
  char auth[20];
  int16_t rssi;
  uint8_t channel;
  bool hidden;
  uint8_t sec_mask;     // WPA2-PSK bit, WPA3-PSK bit, etc.
  bool wpa3;            // WPA3 flag
};

struct BLEAdvertisement {
  char address[18];
  char name[32];
  int8_t rssi;
  uint8_t channel;
  uint8_t type;  // 0: Indicator, 1: Connectable, 2: Non-connectable, 3: Scan response
  bool scan_response;
};

// ---------------------------------------------------------------------------
// BLE scanning support
// ---------------------------------------------------------------------------
#if CONFIG_BT_ENABLED
static bool bleEnabled = false;
static BLEAdvertisement bleAdvertisements[MAX_BLES];
static size_t bleAdvertisementCount = 0;
static unsigned long lastBleScan = 0;
static constexpr uint32_t BLE_SCAN_INTERVAL_MS = 10000;
#endif // CONFIG_BT_ENABLED

// ---------------------------------------------------------------------------
// Wi-Fi Scan results
// ---------------------------------------------------------------------------
static AccessPoint accessPoints[MAX_APS];
static size_t accessPointCount = 0;
static unsigned long lastWifiScan = 0;
static wifi_auth_mode_t lastAuthModes[128];  // Track last seen auth modes per channel
static uint8_t lastChannel = 0;

// ---------------------------------------------------------------------------
// Firmware capabilities
// ---------------------------------------------------------------------------
static const char *TAG = "sentinel_esp32";

WebSocketsClient socketClient;
static AccessPoint accessPointsBuffer[MAX_APS];  // Double buffer for scan results
static size_t accessPointsBufferCount = 0;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

bool secureEndpoint() { return strncmp(BACKEND_URL, "wss://", 6) == 0; }

bool sendJson(JsonDocument &doc) {
  if (!wsConnected || doc.overflowed()) return false;
  const size_t length = measureJson(doc);
  if (length == 0 || length >= sizeof(frameBuffer)) return false;
  serializeJson(doc, frameBuffer, sizeof(frameBuffer));
  return socketClient.sendTXT(frameBuffer, length);
}

void sendSimple(const char *type) {
  StaticJsonDocument<128> doc;
  doc["type"] = type;
  doc.createNestedObject("data");
  sendJson(doc);
}

const char *authName(wifi_auth_mode_t mode) {
  switch (mode) {
    case WIFI_AUTH_OPEN: return "open";
    case WIFI_AUTH_WEP: return "wep";
    case WIFI_AUTH_WPA_PSK: return "wpa";
    case WIFI_AUTH_WPA2_PSK: return "wpa2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "wpa_wpa2";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "wpa2_enterprise";
    case WIFI_AUTH_WPA3_PSK: return "wpa3";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "wpa2_wpa3";
    default: return "secured";
  }
}

// ---------------------------------------------------------------------------
// Wi-Fi Scan
// ---------------------------------------------------------------------------

void startWifiScan() {
  if (scanInProgress || WiFi.status() != WL_CONNECTED) return;
  const int result = WiFi.scanNetworks(true, true, true, 120); // async, include hidden, passive
  if (result == WIFI_SCAN_RUNNING) {
    scanInProgress = true;
    scanRequested = false;
    Serial.println("Passive Wi-Fi scan started");
  } else {
    WiFi.scanDelete();
    Serial.println("Could not start passive Wi-Fi scan");
  }
}

void pollWifiScan() {
  if (!scanInProgress) return;
  const int count = WiFi.scanComplete();
  if (count == WIFI_SCAN_RUNNING) return;

  accessPointCount = 0;
  if (count > 0) {
    accessPointCount = min(static_cast<size_t>(count), MAX_APS);
    for (size_t i = 0; i < accessPointCount; ++i) {
      AccessPoint &ap = accessPoints[i];
      const String ssid = WiFi.SSID(static_cast<int>(i));
      snprintf(ap.ssid, sizeof(ap.ssid), "%s", ssid.c_str());
      snprintf(ap.bssid, sizeof(ap.bssid), "%s", WiFi.BSSIDstr(static_cast<int>(i)).c_str());
      snprintf(ap.auth, sizeof(ap.auth), "%s", authName(WiFi.encryptionType(static_cast<int>(i))));
      ap.rssi = static_cast<int16_t>(WiFi.RSSI(static_cast<int>(i)));
      ap.channel = static_cast<uint8_t>(WiFi.channel(static_cast<int>(i)));
      ap.hidden = ssid.length() == 0;
      
      // Track security-relevant information
      lastAuthModes[i] = WiFi.encryptionType(static_cast<int>(i));
      lastChannel = ap.channel;
      
      // Detect WPA3
      if (WiFi.encryptionType(static_cast<int>(i)) == WIFI_AUTH_WPA3_PSK) {
        ap.wpa3 = true;
      } else {
        ap.wpa3 = false;
      }
      
      // Detect duplicate SSIDs with different BSSIDs will be analyzed in dashboard
    }
  }
  scanInProgress = false;
  lastWifiScan = millis();
  Serial.printf("Passive scan complete: %u result(s)\n", static_cast<unsigned>(accessPointCount));
}

// ---------------------------------------------------------------------------
// BLE Scanning
// ---------------------------------------------------------------------------
#if CONFIG_BT_ENABLED
void startBleScan() {
  if (bleScanInProgress || !bleEnabled) return;
  
  #ifdef ARDUINO_ARCH_ESP32
  BLEDevice::init("");
  #endif
  
  bleScanInProgress = true;
  bleScanRequested = true;
  Serial.println("Passive BLE scan started");
}

void pollBleScan() {
  if (!bleScanInProgress) return;
  
  unsigned long now = millis();
  if (now - lastBleScan < BLE_SCAN_INTERVAL_MS) {
    return;
  }
  lastBleScan = now;
  
  bleAdvertisementCount = 0;
  bleScanInProgress = false;
  
  if (bleAdvertisementCount > 0) {
    Serial.printf("BLE scan complete: %u advertisement(s)\n", bleAdvertisementCount);
  }
}
#endif // CONFIG_BT_ENABLED

// ---------------------------------------------------------------------------
// Hello frame
// ---------------------------------------------------------------------------

bool sendHello() {
  StaticJsonDocument<256> doc;
  doc["type"] = "hello";
  JsonObject data = doc.createNestedObject("data");
  data["firmware_version"] = FW_VERSION;
  data["platform"] = "esp32s3";
#if defined(CONFIG_SENTINEL_BOARD_NONE)
  data["board"] = "none";
#else
  data["board"] = "unknown";
#endif
  JsonArray caps = data.createNestedArray("capabilities");
  caps.add("wifi.scan");
#if CONFIG_BT_ENABLED
  caps.add("ble.scan");
#endif
  data["flash_size"] = ESP.getFlashChipSize();
  data["psram_size"] = ESP.getPsramSize();
#if defined(CONFIG_SENTINEL_BOARD_NONE)
  data["board_profile"] = "none (serial-only)";
#else
  data["board_profile"] = "configured";
#endif
  return sendJson(doc);
}

// ---------------------------------------------------------------------------
// Telemetry
// ---------------------------------------------------------------------------

void sendTelemetry() {
  DynamicJsonDocument doc(TELEMETRY_DOC_CAPACITY);
  doc["type"] = "telemetry";
  JsonObject data = doc.createNestedObject("data");
  JsonArray wifi = data.createNestedArray("wifi");
  for (size_t i = 0; i < accessPointCount; ++i) {
    const AccessPoint &ap = accessPoints[i];
    JsonObject item = wifi.createNestedObject();
    item["ssid"] = ap.ssid;
    item["bssid"] = ap.bssid;
    item["rssi"] = ap.rssi;
    item["channel"] = ap.channel;
    item["auth"] = ap.auth;
    item["hidden"] = ap.hidden;
    item["wpa3"] = ap.wpa3;
  }
  
#if CONFIG_BT_ENABLED
  JsonArray ble = data.createNestedArray("ble");
  for (size_t i = 0; i < bleAdvertisementCount; ++i) {
    const BLEAdvertisement &ap = bleAdvertisements[i];
    JsonObject item = ble.createNestedObject();
    item["address"] = ap.address;
    item["name"] = ap.name;
    item["rssi"] = ap.rssi;
    item["channel"] = ap.channel;
    switch (ap.type) {
      case 0: item["type"] = "indicator"; break;
      case 1: item["type"] = "connectable"; break;
      case 2: item["type"] = "non-connectable"; break;
      case 3: item["type"] = "scan-response"; break;
      default: item["type"] = "unknown"; break;
    }
    item["scan_response"] = ap.scan_response;
  }
#endif // CONFIG_BT_ENABLED
  
  JsonObject status = data.createNestedObject("status");
  status["rssi"] = WiFi.RSSI();
  status["ip"] = WiFi.localIP().toString();
  status["connected_ssid"] = WiFi.SSID();
  status["uptime_s"] = millis() / 1000;
  status["free_heap"] = ESP.getFreeHeap();
  status["flash_size"] = ESP.getFlashChipSize();
  status["psram_size"] = ESP.getPsramSize();
  status["wifi_count"] = accessPointCount;
#if CONFIG_BT_ENABLED
  status["ble_count"] = bleAdvertisementCount;
#endif
  
  if (doc.overflowed()) {
    Serial.println("Telemetry JSON capacity exceeded; frame skipped");
    return;
  }
  const size_t length = measureJson(doc);
  if (length == 0 || length >= sizeof(frameBuffer)) {
    Serial.println("Telemetry frame too large; frame skipped");
    return;
  }
  serializeJson(doc, frameBuffer, sizeof(frameBuffer));
  if (socketClient.sendTXT(frameBuffer, length)) lastTelemetry = millis();
}

// ---------------------------------------------------------------------------
// BLE advertisement callback
// ---------------------------------------------------------------------------
#if CONFIG_BT_ENABLED
static void bleScanCallback(ble_gap_event_adv_report_params_t *report,
                            ble_gap_event_adv_report_t *report_data) {
  if (bleAdvertisementCount >= MAX_BLES) return;
  
  BLEAdvertisement &ap = bleAdvertisements[bleAdvertisementCount];
  
  snprintf(ap.address, sizeof(ap.address), "%02X:%02X:%02X:%02X:%02X:%02X",
           report->address[0], report->address[1], report->address[2],
           report->address[3], report->address[4], report->address[5]);
  
  if (report->scan_rsp_data_len > 0 && report->scan_rsp_data_len < sizeof(ap.name)) {
    snprintf(ap.name, sizeof(ap.name), "%s", report->scan_rsp_data);
  } else if (report->legacy_data_len > 0 && report->legacy_data_len < sizeof(ap.name)) {
    snprintf(ap.name, sizeof(ap.name), "%s", report->legacy_data);
  } else {
    ap.name[0] = '\0';
  }
  
  ap.rssi = report->rssi;
  ap.channel = report->primary_channel;
  
  // Determine advertisement type
  uint8_t evt_type = report->event_type;
  if (evt_type == 0x02) ap.type = 1;  // Indicator
  else if (evt_type == 0x03) ap.type = 2;  // Connectable
  else if (evt_type == 0x04) ap.type = 3;  // Non-connectable
  else ap.type = 0;
  ap.scan_response = (report->flags & 0x01) ? true : false;
  
  bleAdvertisementCount++;
  Serial.printf("BLE advert: %s %s RSSI=%d ch=%d type=%d\n", ap.address, ap.name[0]?ap.name:"", ap.rssi, ap.channel, ap.type);
}
#endif // CONFIG_BT_ENABLED

// ---------------------------------------------------------------------------
// Socket event handling
// ---------------------------------------------------------------------------

void handleFrame(WStype_t type, uint8_t *payload, size_t length) {
  if (type == WStype_CONNECTED) {
    wsConnected = true;
    waitingForConnect = false;
    helloAcked = false;
    retryDelay = BACKOFF_MIN_MS;
    Serial.println("WebSocket connected");
    if (!sendHello()) {
      Serial.println("Could not send hello; closing WebSocket");
      socketClient.disconnect();
    }
  } else if (type == WStype_DISCONNECTED) {
    wsConnected = false;
    helloAcked = false;
    waitingForConnect = true;
    connectStartedAt = millis();
    scheduleRetry();
    Serial.println("WebSocket disconnected");
  } else if (type == WStype_TEXT) {
    if (length == 0 || length > 2048) {
      Serial.println("Ignoring empty or oversized WebSocket text frame");
      return;
    }
    StaticJsonDocument<2048> msg;
    if (deserializeJson(msg, payload, length)) {
      Serial.println("Ignoring malformed JSON frame");
      return;
    }
    const char *kind = msg["type"] | "";
    if (!strcmp(kind, "hello.ack")) {
      if (wsConnected) {
        helloAcked = true;
        lastTelemetry = millis();
        Serial.println("Backend hello.ack received");
      }
    } else if (!strcmp(kind, "ping")) {
      sendSimple("pong");
    } else if (!strcmp(kind, "pong")) {
      // Backend heartbeat response
    } else if (!strcmp(kind, "error")) {
      Serial.printf("Backend error: %s\n", msg["data"]["message"] | "unknown");
    } else if (!strcmp(kind, "scan.request")) {
      if (static_cast<uint32_t>(millis() - lastScan) >= SCAN_MIN_INTERVAL_MS && !scanInProgress)
        scanRequested = true;
      else
        Serial.println("Scan request ignored by scan interval limit");
    } else if (!strcmp(kind, "ble.scan.request")) {
      if (static_cast<uint32_t>(millis() - lastBleScan) >= 5000 && !bleScanInProgress)
        bleScanRequested = true;
      else
        Serial.println("BLE scan request ignored by scan interval limit");
    } else if (!strcmp(kind, "config.update")) {
      const char *config = msg["data"]["config"] | "{}";
      bool force = msg["data"].containsKey("force") && msg["data"]["force"] | false;
      Serial.printf("Config update received: %s (force=%s)\n", config, force ? "true" : "false");
      StaticJsonDocument<128> ack;
      ack["type"] = "config.ack";
      ack["data"] = JsonObject();
      sendJson(ack);
    }
  } else if (type == WStype_ERROR) {
    Serial.println("WebSocket transport error");
  }
}

// ---------------------------------------------------------------------------
// Socket setup
// ---------------------------------------------------------------------------

void beginSocket() {
  const String url(BACKEND_URL);
  const bool secure = secureEndpoint();
  const String scheme = secure ? "wss://" : "ws://";
  if (!url.startsWith(scheme) || url.indexOf("/ws/device") < 0 || url.indexOf("?key=") >= 0 ||
      strlen(DEVICE_KEY) < 40) {
    Serial.println("Invalid BACKEND_URL or DEVICE_KEY; check local config.h");
    configurationInvalid = true;
    return;
  }
  const String rest = url.substring(scheme.length());
  const int slash = rest.indexOf('/');
  const String hostPort = slash < 0 ? rest : rest.substring(0, slash);
  const String path = slash < 0 ? "/ws/device" : rest.substring(slash);
  const int colon = hostPort.lastIndexOf(':');
  const String host = colon < 0 ? hostPort : hostPort.substring(0, colon);
  const uint16_t port = colon < 0 ? (secure ? 443 : 80) : hostPort.substring(colon + 1).toInt();
  if (host.isEmpty() || port == 0 || path != "/ws/device") {
    Serial.println("Invalid backend host, port, or WebSocket path");
    configurationInvalid = true;
    return;
  }
  if (secure && (strlen(BACKEND_CA_CERT) < 40 || strstr(BACKEND_CA_CERT, "BEGIN CERTIFICATE") == nullptr)) {
    Serial.println("wss:// requires a PEM CA certificate; refusing insecure TLS");
    configurationInvalid = true;
    return;
  }

  static char authHeader[160];
  snprintf(authHeader, sizeof(authHeader), "X-Device-Key: %s\r\n", DEVICE_KEY);
  socketClient.setExtraHeaders(authHeader);
  socketClient.onEvent(handleFrame);
  socketClient.setReconnectInterval(BACKOFF_MIN_MS);
  if (secure) socketClient.beginSslWithCA(host.c_str(), port, path.c_str(), BACKEND_CA_CERT);
  else socketClient.begin(host.c_str(), port, path.c_str());
  socketStarted = true;
  waitingForConnect = true;
  connectStartedAt = millis();
  Serial.printf("Connecting to backend at %s:%u\n", host.c_str(), port);
}

// ---------------------------------------------------------------------------
// Cooperative watchdog
// ---------------------------------------------------------------------------

void feedWatchdog() {
  static unsigned long lastFeed = 0;
  if (millis() - lastFeed > 6000) {
    // esp_task_wdt_feed();
    lastFeed = millis();
  }
}

// ---------------------------------------------------------------------------
// Setup and loop
// ---------------------------------------------------------------------------

void setup() {
  Serial.begin(115200);
  delay(100);
  Serial.println();
  Serial.printf("SENTINEL X ESP32-S3 Firmware v%s\n", FW_VERSION);
  
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.println("Connecting to configured Wi-Fi");
  
#if CONFIG_BT_ENABLED
  bleEnabled = true;
  Serial.println("BLE scanning enabled");
#else
  Serial.println("BLE scanning disabled (not configured)");
#endif
}

void loop() {
  unsigned long now = millis();
  const bool wifiConnected = WiFi.status() == WL_CONNECTED;
  
  feedWatchdog();
  
  if (!wifiConnected) {
    if (wifiWasConnected) {
      if (wsConnected || waitingForConnect || socketClient.isConnected()) socketClient.disconnect();
      wsConnected = false;
      helloAcked = false;
      waitingForConnect = false;
      scanRequested = false;
#if CONFIG_BT_ENABLED
      bleScanRequested = false;
#endif
      Serial.println("Wi-Fi lost; WebSocket closed until Wi-Fi returns");
    }
    wifiWasConnected = false;
    return;
  }
  
  if (!wifiWasConnected && socketStarted && !wsConnected) {
    waitingForConnect = true;
    connectStartedAt = now;
  }
  wifiWasConnected = true;
  
  socketClient.loop();
  
  if (!socketStarted && !configurationInvalid) beginSocket();
  
  // Wi-Fi scan - non-blocking
  if (!scanInProgress && (scanRequested || lastScan == 0 || now - lastScan >= SCAN_MIN_INTERVAL_MS)) {
    startWifiScan();
    lastScan = now;
  }
  pollWifiScan();
  
#if CONFIG_BT_ENABLED
  if (!bleScanInProgress && (bleScanRequested || lastBleScan == 0 || now - lastBleScan >= BLE_SCAN_INTERVAL_MS)) {
    startBleScan();
    lastBleScan = now;
  }
  pollBleScan();
#endif
  
  if (waitingForConnect && now - connectStartedAt >= CONNECT_TIMEOUT_MS) {
    Serial.println("WebSocket connection timed out");
    scheduleRetry();
    connectStartedAt = now;
  }
  
  if (wsConnected && helloAcked && now - lastTelemetry >= TELEMETRY_MS) {
    sendTelemetry();
    lastTelemetry = now;
  }
  
#if CONFIG_BT_ENABLED
  if (wsConnected && helloAcked && bleAdvertisementCount > 0 && now - lastBleTelemetry >= TELEMETRY_MS * 2) {
    bleAdvertisementCount = 0;
    sendTelemetry();
    lastBleTelemetry = now;
  }
#endif
  
  feedWatchdog();
  delay(1);
}