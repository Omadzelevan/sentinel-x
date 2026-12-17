idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "."
    REQUIRES board nvs_flash esp_netif esp_event esp_wifi esp_websocket_client
)
