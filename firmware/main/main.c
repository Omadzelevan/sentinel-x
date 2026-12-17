#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_wifi_types.h"
#include "nvs_flash.h"
#include "esp_websocket_client.h"
#include "esp_wifi_types.h"
#include "board_profile.h"

static const char *TAG = "sentinel_x";
static esp_websocket_client_handle_t websocket;
static bool wifi_connected;
static bool websocket_connected;

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_connected = false;
        ESP_LOGW(TAG, "Wi-Fi disconnected; retrying");
        esp_wifi_connect();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        wifi_connected = true;
        ESP_LOGI(TAG, "Wi-Fi connected");
    }
}

static esp_err_t initialize_network(void)
{
    if (strlen(CONFIG_SENTINEL_WIFI_SSID) == 0) {
        ESP_LOGE(TAG, "CONFIG_SENTINEL_WIFI_SSID is empty");
        return ESP_ERR_INVALID_ARG;
    }

    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event_handler, NULL));

    wifi_config_t config = {0};
    strlcpy((char *)config.sta.ssid, CONFIG_SENTINEL_WIFI_SSID, sizeof(config.sta.ssid));
    strlcpy((char *)config.sta.password, CONFIG_SENTINEL_WIFI_PASSWORD, sizeof(config.sta.password));
    config.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &config));
    ESP_ERROR_CHECK(esp_wifi_start());
    return ESP_OK;
}

static void websocket_event_handler(void *arg, esp_event_base_t base, int32_t id, void *event)
{
    esp_websocket_event_data_t *data = (esp_websocket_event_data_t *)event;
    if (id == WEBSOCKET_EVENT_CONNECTED) {
        websocket_connected = true;
        ESP_LOGI(TAG, "Connected to SENTINEL X backend");

        char hello[700];
        snprintf(
            hello,
            sizeof(hello),
            "{\"type\":\"hello\",\"data\":{\"firmware_version\":\"%s\",\"platform\":\"esp32s3\","
            "\"board\":\"%s\",\"capabilities\":[\"wifi.scan\"]}}",
            PROJECT_VER,
            CONFIG_SENTINEL_BOARD_NONE ? "none" : "unknown"
        );
        esp_websocket_client_send_text(websocket, hello, (int)strlen(hello), portMAX_DELAY);
    } else if (id == WEBSOCKET_EVENT_DISCONNECTED) {
        websocket_connected = false;
        ESP_LOGW(TAG, "Backend WebSocket disconnected");
    } else if (id == WEBSOCKET_EVENT_DATA) {
        if (data && data->data_ptr && data->data_len > 0) {
            char frame[512];
            size_t len = data->data_len < sizeof(frame) - 1 ? data->data_len : sizeof(frame) - 1;
            memcpy(frame, data->data_ptr, len);
            frame[len] = '\0';

            if (strstr(frame, "\"type\":\"ping\"") != NULL) {
                esp_websocket_client_send_text(websocket, "{\"type\":\"pong\",\"data\":{}}", 23, portMAX_DELAY);
            } else if (strstr(frame, "\"type\":\"scan.request\"") != NULL) {
                ESP_LOGI(TAG, "Scan request received; passive Wi-Fi scan will run");
            }
        }
    } else if (id == WEBSOCKET_EVENT_ERROR) {
        ESP_LOGW(TAG, "Backend WebSocket error");
    }
}

static void start_websocket(void)
{
    if (strlen(CONFIG_SENTINEL_DEVICE_KEY) < 40) {
        ESP_LOGE(TAG, "CONFIG_SENTINEL_DEVICE_KEY is missing or invalid");
        return;
    }

    esp_websocket_client_config_t config = {
        .uri = CONFIG_SENTINEL_BACKEND_URI,
        .disable_auto_reconnect = false,
        .reconnect_timeout_ms = 5000,
        .network_timeout_ms = 10000,
    };
    websocket = esp_websocket_client_init(&config);

    esp_websocket_client_append_header(websocket, "X-Device-Key", CONFIG_SENTINEL_DEVICE_KEY);
    esp_websocket_register_events(websocket, WEBSOCKET_EVENT_ANY, websocket_event_handler, NULL);
    esp_err_t err = esp_websocket_client_start(websocket);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "WebSocket start failed: %s", esp_err_to_name(err));
    }
}

static void build_wifi_telemetry(char *out, size_t out_size)
{
    wifi_ap_record_t ap_records[CONFIG_SENTINEL_WIFI_SCAN_MAX];
    memset(ap_records, 0, sizeof(ap_records));
    uint16_t count = CONFIG_SENTINEL_WIFI_SCAN_MAX;

    wifi_scan_config_t scan = {
        .show_hidden = false,
        .scan_type = WIFI_SCAN_TYPE_PASSIVE,
    };
    esp_err_t scan_err = esp_wifi_scan_start(&scan, true);
    if (scan_err != ESP_OK) {
        ESP_LOGW(TAG, "Passive Wi-Fi scan failed: %s", esp_err_to_name(scan_err));
        count = 0;
    } else {
        esp_wifi_scan_get_ap_records(&count, ap_records);
    }

    size_t used = (size_t)snprintf(
        out,
        out_size,
        "{\"type\":\"telemetry\",\"data\":{\"wifi\":["
    );
    for (uint16_t i = 0; i < count && used < out_size - 2; i++) {
        const char *auth = ap_records[i].authmode == WIFI_AUTH_OPEN ? "open" : "secured";
        int nchars = snprintf(
            out + used,
            out_size - used,
            "%s{\"ssid\":\"%.*s\",\"bssid\":\"%02x:%02x:%02x:%02x:%02x:%02x\","
            "\"rssi\":%d,\"channel\":%d,\"auth\":\"%s\",\"hidden\":%s}",
            i == 0 ? "" : ",",
            32,
            (char *)ap_records[i].ssid,
            ap_records[i].bssid[0], ap_records[i].bssid[1], ap_records[i].bssid[2],
            ap_records[i].bssid[3], ap_records[i].bssid[4], ap_records[i].bssid[5],
            ap_records[i].rssi,
            ap_records[i].primary,
            auth,
            ap_records[i].ssid[0] == 0 ? "true" : "false"
        );
        if (nchars > 0) used += (size_t)nchars;
    }

    snprintf(
        out + used,
        out_size - used,
        "],\"status\":{\"battery_percent\":null,\"battery_mv\":null,"
        "\"charging\":null,\"rssi\":%d,\"uptime_s\":%" PRIu32 ",\"free_heap\":%" PRIu32 "}}}",
        0,
        (uint32_t)(esp_log_timestamp() / 1000),
        (uint32_t)esp_get_free_heap_size()
    );
}

static void telemetry_task(void *arg)
{
    char telemetry[8192];
    while (true) {
        vTaskDelay(pdMS_TO_TICKS(CONFIG_SENTINEL_TELEMETRY_SECONDS * 1000));
        if (!wifi_connected || !websocket_connected) continue;
        build_wifi_telemetry(telemetry, sizeof(telemetry));
        esp_websocket_client_send_text(websocket, telemetry, (int)strlen(telemetry), portMAX_DELAY);
    }
}

void app_main(void)
{
    ESP_LOGI(TAG, "SENTINEL X ESP32-S3 firmware");
    const sentinel_board_t *board = sentinel_board_get();
    ESP_LOGI(TAG, "Board profile: %s", board ? board->name : "unknown");

    if (initialize_network() != ESP_OK) {
        ESP_LOGE(TAG, "Network configuration is incomplete");
        return;
    }

    start_websocket();
    xTaskCreate(telemetry_task, "sentinel_telemetry", 8192, NULL, 5, NULL);
}
