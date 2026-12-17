#include <Arduino.h>
#include <WiFi.h>
#include <WebSocketsClient.h>
#include <ArduinoJson.h>
#include "config.h"

// Arduino-ESP32 target: ESP32 Dev Module / NodeMCU-32S (classic ESP32).
static constexpr char FW_VERSION[] = "1.0.0";
static constexpr uint32_t TELEMETRY_MS = 15000;
static constexpr uint32_t SCAN_MIN_INTERVAL_MS = 60000;
static constexpr uint32_t CONNECT_TIMEOUT_MS = 15000;
static constexpr uint32_t BACKOFF_MIN_MS = 1000;
static constexpr uint32_t BACKOFF_MAX_MS = 60000;
static constexpr size_t MAX_APS = 128;
static constexpr size_t TELEMETRY_DOC_CAPACITY = 24576;
static constexpr size_t MAX_FRAME_BYTES = 24576;

struct AccessPoint {
  char ssid[33];
  char bssid[18];
  char auth[20];
  int16_t rssi;
  uint8_t channel;
  bool hidden;
};

WebSocketsClient socketClient;
static AccessPoint accessPoints[MAX_APS];
static char frameBuffer[MAX_FRAME_BYTES];
static size_t accessPointCount = 0;
static bool wsConnected = false;
static bool helloAcked = false;
static bool waitingForConnect = false;
static bool socketStarted = false;
static bool configurationInvalid = false;
static bool wifiWasConnected = false;
static bool scanInProgress = false;
static bool scanRequested = false;
static uint32_t lastTelemetry = 0;
static uint32_t lastScan = 0;
static uint32_t retryDelay = BACKOFF_MIN_MS;
static uint32_t connectStartedAt = 0;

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
    }
  }
  WiFi.scanDelete();
  scanInProgress = false;
  lastScan = millis();
  Serial.printf("Passive scan complete: %u result(s)\n", static_cast<unsigned>(accessPointCount));
}

bool sendHello() {
  StaticJsonDocument<256> doc;
  doc["type"] = "hello";
  JsonObject data = doc.createNestedObject("data");
  data["firmware_version"] = FW_VERSION;
  data["platform"] = "esp32";
  data["board"] = "nodemcu-32s";
  JsonArray caps = data.createNestedArray("capabilities");
  caps.add("wifi.scan");
  return sendJson(doc);
}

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
  }
  JsonObject status = data.createNestedObject("status");
  status["rssi"] = WiFi.RSSI();
  status["ip"] = WiFi.localIP().toString();
  status["connected_ssid"] = WiFi.SSID();
  status["uptime_s"] = millis() / 1000;
  status["free_heap"] = ESP.getFreeHeap();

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

void scheduleRetry() {
  socketClient.setReconnectInterval(retryDelay);
  retryDelay = min(retryDelay * 2, BACKOFF_MAX_MS);
}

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
        lastTelemetry = millis(); // first telemetry follows a full 15-second period
        Serial.println("Backend hello.ack received");
      }
    } else if (!strcmp(kind, "ping")) {
      sendSimple("pong");
    } else if (!strcmp(kind, "pong")) {
      // Backend heartbeat response; connection status is tracked by WebSocket events.
    } else if (!strcmp(kind, "error")) {
      Serial.printf("Backend error: %s\n", msg["data"]["message"] | "unknown");
    } else if (!strcmp(kind, "scan.request")) {
      if (static_cast<uint32_t>(millis() - lastScan) >= SCAN_MIN_INTERVAL_MS && !scanInProgress)
        scanRequested = true;
      else
        Serial.println("Scan request ignored by scan interval limit");
    }
  } else if (type == WStype_ERROR) {
    Serial.println("WebSocket transport error");
  }
}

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
  socketClient.setReconnectInterval(BACKOFF_MIN_MS); // library retries; interval is raised on failure
  if (secure) socketClient.beginSslWithCA(host.c_str(), port, path.c_str(), BACKEND_CA_CERT);
  else socketClient.begin(host.c_str(), port, path.c_str());
  socketStarted = true;
  waitingForConnect = true;
  connectStartedAt = millis();
  Serial.printf("Connecting to backend at %s:%u\n", host.c_str(), port);
}

void setup() {
  Serial.begin(115200);
  delay(100);
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.println("Connecting to configured Wi-Fi");
}

void loop() {
  const uint32_t now = millis();
  const bool wifiConnected = WiFi.status() == WL_CONNECTED;

  if (!wifiConnected) {
    if (wifiWasConnected) {
      if (wsConnected || waitingForConnect || socketClient.isConnected()) socketClient.disconnect();
      wsConnected = false;
      helloAcked = false;
      waitingForConnect = false;
      scanRequested = false;
      Serial.println("Wi-Fi lost; WebSocket closed until Wi-Fi returns");
    }
    wifiWasConnected = false;
    delay(10);
    return;
  }
  if (!wifiWasConnected && socketStarted && !wsConnected) {
    waitingForConnect = true;
    connectStartedAt = now;
  }
  wifiWasConnected = true;
  socketClient.loop();

  if (!socketStarted && !configurationInvalid) beginSocket();

  pollWifiScan();
  if (!scanInProgress && (scanRequested || lastScan == 0 || now - lastScan >= SCAN_MIN_INTERVAL_MS))
    startWifiScan();

  if (waitingForConnect && now - connectStartedAt >= CONNECT_TIMEOUT_MS) {
    Serial.println("WebSocket connection timed out");
    scheduleRetry();
    connectStartedAt = now;
  }
  if (wsConnected && helloAcked && now - lastTelemetry >= TELEMETRY_MS) sendTelemetry();
  delay(10);
}
