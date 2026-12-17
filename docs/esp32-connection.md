# ESP32-S3 connection guide

## 1. Register the handheld

1. Open the dashboard and sign in as an administrator.
2. Open **Devices** and select **Register device**.
3. Choose kind `esp32`.
4. Copy the returned `sxk_...` key immediately. The backend shows it once.

## 2. Configure ESP-IDF firmware

```powershell
cd C:\Users\Lea\Desktop\cyberesp32\sentinel-x\firmware
idf.py set-target esp32s3
idf.py menuconfig
```

Set under **SENTINEL X networking**:

- Lab Wi-Fi SSID
- Lab Wi-Fi password
- Backend WebSocket URI, for example `ws://192.168.1.10:8000/ws/device`
- The one-time `sxk_...` device key
- Telemetry interval

## 3. Build and flash

```powershell
idf.py build
idf.py -p COM3 flash monitor
```

Replace `COM3` with the ESP32-S3 serial port.

## 4. Protocol

The ESP32 sends `hello`, `telemetry` and `pong` JSON frames through the outbound
WebSocket. Authentication uses the `X-Device-Key` header.

```json
{"type":"hello","data":{
  "firmware_version":"0.1.0",
  "platform":"esp32s3",
  "board":"none",
  "capabilities":["wifi.scan"]
}}
```

The backend replies with `hello.ack` and sends `ping` frames for heartbeat.
The ESP32 sends `pong` in reply.

## 6. Protocol validation without physical hardware

The backend can be exercised with the protocol-only virtual ESP32:

```powershell
cd C:\Users\Lea\Desktop\cyberesp32\sentinel-x
.\.venv\Scripts\python.exe scripts\simulate_esp32.py --name "Virtual SENTINEL X"
```

The simulator registers an ESP32 device and keeps the WebSocket session live
with hello, telemetry and pong frames. It does not emit real RF observations.

## 5. Production security

Use `wss://` and a trusted TLS certificate for a non-loopback deployment.
Never place the API key in a public source repository or browser code.
