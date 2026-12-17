"""Register and connect a virtual SENTINEL X ESP32 device to the live lab backend.

This is a protocol-only lab simulator. It sends no radio frames or real Wi-Fi/BLE
observations and is intentionally distinct from the ESP32-S3 firmware.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from datetime import datetime, timezone

import httpx
import websockets


async def login(base_url: str, username: str, password: str) -> str:
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.post(
            f"{base_url}/api/auth/login",
            json={"username": username, "password": password},
        )
        response.raise_for_status()
        return response.json()["access_token"]


async def register(base_url: str, access_token: str, name: str) -> dict:
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.post(
            f"{base_url}/api/devices/register",
            headers={"Authorization": f"Bearer {access_token}"},
            json={"name": name, "kind": "esp32"},
        )
        response.raise_for_status()
        return response.json()


def ws_url(base_url: str) -> str:
    if base_url.startswith("https://"):
        return base_url.replace("https://", "wss://", 1) + "/ws/device"
    return base_url.replace("http://", "ws://", 1) + "/ws/device"


async def run(base_url: str, name: str, username: str, password: str, iterations: int) -> None:
    access_token = await login(base_url, username, password)
    registration = await register(base_url, access_token, name)
    key = registration["api_key"]
    url = ws_url(base_url)

    uptime = 0
    while True:
        try:
            async with websockets.connect(
                url,
                additional_headers={"X-Device-Key": key},
                ping_interval=20,
                ping_timeout=10,
            ) as socket:
                await socket.send(json.dumps({
                    "type": "hello",
                    "data": {
                        "firmware_version": "0.1.0-virtual",
                        "platform": "esp32s3",
                        "board": "virtual",
                        "capabilities": ["wifi.scan"],
                    },
                }))
                print(f"Connected virtual ESP32: {registration['device']['device_id']}")

                for index in range(iterations):
                    uptime += 15
                    await socket.send(json.dumps({
                        "type": "telemetry",
                        "data": {
                            "wifi": [],
                            "status": {
                                "battery_percent": None,
                                "battery_mv": None,
                                "charging": None,
                                "rssi": None,
                                "uptime_s": uptime,
                                "free_heap": None,
                            },
                        },
                    }))
                    await socket.send(json.dumps({"type": "pong", "data": {}}))
                    try:
                        message = await asyncio.wait_for(socket.recv(), timeout=15)
                    except asyncio.TimeoutError:
                        continue
                    frame = json.loads(message)
                    frame_type = frame.get("type")
                    if frame_type == "ping":
                        await socket.send(json.dumps({"type": "pong", "data": {}}))
                    elif frame_type == "hello.ack":
                        print("Backend hello.ack received")
        except (websockets.exceptions.ConnectionClosed, OSError):
            print("Virtual ESP32 connection lost; reconnecting in 5 seconds")
            await asyncio.sleep(5)


def main() -> None:
    parser = argparse.ArgumentParser(description="Connect a virtual SENTINEL X ESP32")
    parser.add_argument("--base-url", default=os.getenv("SENTINEL_BASE_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--name", default="Virtual SENTINEL X")
    parser.add_argument("--username", default=os.getenv("SENTINEL_USERNAME", "admin"))
    parser.add_argument("--password", default=os.getenv("SENTINEL_PASSWORD"))
    parser.add_argument("--iterations", type=int, default=1)
    args = parser.parse_args()
    if not args.password:
        password_file = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "backend",
            "data",
            "initial_admin_password.txt",
        )
        if os.path.isfile(password_file):
            for line in open(password_file, encoding="utf-8"):
                if line.startswith("password:"):
                    args.password = line.split(":", 1)[1].strip()
                    break
    if not args.password:
        parser.error("Provide --password or SENTINEL_PASSWORD")
    asyncio.run(run(args.base_url, args.name, args.username, args.password, args.iterations))


if __name__ == "__main__":
    main()
