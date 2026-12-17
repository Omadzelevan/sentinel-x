# Arduino IDE firmware (ESP32 DevKit / NodeMCU-32S)

This standalone sketch targets the classic ESP32, not ESP32-S3. It connects
outbound to the existing `/ws/device` endpoint and does not start an HTTP server.
Backend, Windows Agent, and dashboard source are unchanged.

## Required software and libraries

- Espressif **esp32** board platform, current 3.x release; select **ESP32 Dev
  Module** for classic ESP32.
- **WebSockets** by Markus Sattler (Links2004), **2.7.2** (or a compatible 2.x
  release providing `beginSslWithCA()`).
- **ArduinoJson** by Benoit Blanchon, **6.21.6**; the sketch uses ArduinoJson 6
  APIs.

Install the board platform and libraries through Arduino IDE Boards Manager and
Library Manager.

## Configuration

Open the `SentinelX` sketch folder and copy `config.example.h` to `config.h`.
Set Wi-Fi SSID/password, the backend URL, and the device key issued by the
existing dashboard. `config.h` is git-ignored. The key is sent only through the
`X-Device-Key` WebSocket header. No key query parameter is used or accepted.

`ws://host:port/ws/device` is for isolated lab networks only. For production,
use `wss://host:port/ws/device` and put the PEM CA certificate that validates
the backend certificate in `BACKEND_CA_CERT`. The sketch refuses WSS when the
CA is missing; certificate verification is never disabled.

Example values (replace locally):

```cpp
#define WIFI_SSID "Lab-AP"
#define WIFI_PASSWORD "replace-locally"
#define BACKEND_URL "ws://192.168.1.10:8000/ws/device"
#define DEVICE_KEY "sxk_replace-with-dashboard-issued-key"
#define BACKEND_CA_CERT ""
```

For WSS, `BACKEND_CA_CERT` must contain the full PEM CA certificate string.

## Upload

1. Open `firmware/arduino/SentinelX/SentinelX.ino` in Arduino IDE.
2. Install the software and libraries above and create local `config.h`.
3. Select **ESP32 Dev Module**, the correct serial port, and a flash setting
   appropriate for the board. Confirm the selected target is classic ESP32,
   not ESP32-S3.
4. Compile and upload. Open Serial Monitor at **115200 baud**.

If upload stalls, hold BOOT while the IDE starts connecting, then release it.

## Verify backend connection

1. Register an `esp32` device in the existing dashboard and copy its one-time
   `sxk_...` key into local `config.h`.
2. Ensure the ESP32 and backend host can reach each other. Set the backend URL
   to the address ending exactly in `/ws/device`.
3. Upload and check Serial Monitor for `WebSocket connected` followed by
   `Backend hello.ack received`.
4. Telemetry starts only after `hello.ack`, then sends every 15 seconds. In the
   dashboard Devices view, verify online status and platform `esp32`, board
   `nodemcu-32s`, firmware `1.0.0`.
5. Wi-Fi scans are passive, asynchronous, request hidden networks, are limited
   to 128 results, and run no more than once every 60 seconds. The fixed-size
   result array uses about 9.5 KiB; telemetry JSON capacity and serialized
   length are checked before sending.

## Serial Monitor troubleshooting and limitations

- `Connecting to configured Wi-Fi`: check local credentials and 2.4 GHz Wi-Fi
  availability. The sketch does not print the password or SSID.
- `Invalid BACKEND_URL or DEVICE_KEY`: check scheme, exact `/ws/device` path,
  and local device key. URL query parameters are rejected.
- `wss:// requires a PEM CA certificate`: set the correct issuing CA and use a
  backend hostname that matches its TLS certificate.
- Reconnects use the WebSockets library loop; the retry interval increases up
  to 60 seconds after connection timeouts or disconnects and resets after a
  successful WebSocket connection.
- Scanning is asynchronous. The WebSockets library's TCP/TLS connection attempt
  itself can briefly occupy the Arduino loop.
- Firmware will queue a throttled scan if an incoming `scan.request` arrives.
  This only documents device behavior; the existing backend's active route or
  capability for sending that message has not been verified.
- No physical board test or compile result is implied by these instructions.

## Difference from `firmware/main/main.c`

| Area | Existing ESP-IDF `main.c` | Arduino sketch |
|---|---|---|
| Target identity | Logs ESP32-S3 and sends `platform: esp32s3`; board profile is configurable | Classic ESP32, `platform: esp32`, `board: nodemcu-32s` |
| Runtime/toolchain | ESP-IDF `app_main`, FreeRTOS, sdkconfig | Arduino `setup()`/`loop()`, local `config.h` |
| WebSocket | ESP-IDF client with automatic reconnect | Arduino WebSockets client retry loop; interval grows from 1 to 60 seconds |
| Authentication | Adds `X-Device-Key` header | Same header; no query key |
| TLS | URI and ESP-IDF client defaults; source does not configure a CA | WSS requires CA verification; WS intended only for isolated lab testing |
| Hello | Project version and board macro | Fixed version `1.0.0`, requested board identity |
| Telemetry timing | sdkconfig interval | Fixed 15 seconds, gated on `hello.ack` |
| Status | Battery values null, RSSI hardcoded `0`, uptime and heap | Real RSSI, IP, connected SSID, uptime, heap; battery omitted |
| Wi-Fi scan | Passive; hidden SSIDs excluded; sdkconfig result maximum | Asynchronous passive scan, hidden networks included, fixed maximum 128, 60-second minimum interval |
| Incoming frames | Replies to ping; scan request only logged | Handles `hello.ack`, ping/pong, error, and throttled `scan.request` if received |

Both versions use the same `/ws/device` envelope and telemetry field names
consumed by the existing backend. The backend also permits a legacy query key,
but this firmware rejects and never uses one.
