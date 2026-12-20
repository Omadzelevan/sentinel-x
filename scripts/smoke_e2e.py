"""End-to-end smoke test: real backend process + real agent WebSocket client.

The consent provider here auto-approves *for this test harness only* so the
script can exercise remote terminal and file RPCs without a human at the
keyboard. The product agent never auto-approves.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from websockets.asyncio.client import connect as ws_connect

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
AGENT = ROOT / "windows-agent"
sys.path.insert(0, str(AGENT))

from sentinel_agent.config import AgentConfig  # noqa: E402
from sentinel_agent.ws_client import AgentRuntime  # noqa: E402

PORT = 8127
BASE = f"http://127.0.0.1:{PORT}"
PASSWORD = "SmokeTestPass123!"


class AlwaysConsent:
    async def request(self, session_id: str, kind: str, timeout: float) -> bool:
        print(f"  [harness] auto-consent for {kind} session {session_id}")
        return True


async def wait_for(fn, timeout=15.0, label="condition"):
    started = time.monotonic()
    last = None
    while time.monotonic() - started < timeout:
        try:
            value = await fn()
            if value:
                return value
        except Exception as exc:  # noqa: BLE001
            last = exc
        await asyncio.sleep(0.2)
    raise RuntimeError(f"timeout waiting for {label} (last error: {last!r})")


def start_backend(tmp: Path) -> subprocess.Popen:
    env = dict(os.environ)
    db = (tmp / "smoke.db").as_posix()
    env.update(
        {
            "SENTINEL_DATABASE_URL": f"sqlite:///{db}",
            "SENTINEL_DATA_DIR": str(tmp),
            "SENTINEL_AUTO_CREATE_SCHEMA": "true",
            "SENTINEL_SECRET_KEY": "smoke-test-secret-key-not-for-production",
            "SENTINEL_ENVIRONMENT": "test",
            "SENTINEL_BOOTSTRAP_ADMIN_PASSWORD": PASSWORD,
            "SENTINEL_BOOTSTRAP_ADMIN_USERNAME": "admin",
            "SENTINEL_RATE_LIMIT_ENABLED": "false",
            "SENTINEL_LOGIN_MAX_ATTEMPTS": "50",
        }
    )
    log = (tmp / "backend.log").open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(PORT),
            "--log-level",
            "warning",
        ],
        cwd=BACKEND,
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    proc._log = log  # type: ignore[attr-defined]
    return proc


async def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="sentinel-e2e-"))
    share = tmp / "share"
    share.mkdir()
    (share / "hello.txt").write_text("hello from the lab", encoding="utf-8")
    comms = {"share": share}
    backend = start_backend(tmp)
    runtime = None
    try:
        async with httpx.AsyncClient(base_url=BASE, timeout=30.0) as client:
            async def health():
                r = await client.get("/api/health")
                return r.status_code == 200 and r.json().get("database") == "ok"

            await wait_for(health, label="backend health")

            login = await client.post(
                "/api/auth/login", json={"username": "admin", "password": PASSWORD}
            )
            assert login.status_code == 200, login.text
            token = login.json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}

            created = await client.post(
                "/api/devices/register", json={"name": "SMOKE-PC", "kind": "agent"}, headers=headers
            )
            assert created.status_code == 201, created.text
            device = created.json()
            print(f"registered agent {device['agent_id']}")

            raw = {
                "server_url": BASE,
                "api_key": device["api_key"],
                "file_roots": [str(share)],
                "allow_insecure_ws": True,
                "gui": False,
                "consent_mode": "prompt",
                "telemetry_interval_seconds": 2.0,
                "arp_interval_seconds": 30.0,
            }
            config = AgentConfig.from_dict(raw)
            runtime = AgentRuntime(
                config,
                consent_provider=AlwaysConsent(),
                telemetry_interval=2.0,
                arp_interval=30.0,
            )
            agent_task = asyncio.create_task(runtime.run(), name="agent-runtime")

            async def agent_online():
                r = await client.get("/api/devices", headers=headers)
                for item in r.json():
                    if item["device_id"] == device["device"]["device_id"]:
                        return item["status"] == "online"
                return False

            await wait_for(agent_online, label="agent online")
            print("agent connected and marked online")

            system = await client.get("/api/monitor/system", headers=headers)
            assert system.status_code == 200, system.text
            stats = system.json()
            assert stats["memory"]["total"] > 0
            assert stats["captured_at"]
            print(f"monitor/system OK cpu={stats['cpu_percent']}% mem={stats['memory']['percent']}%")

            network = await client.get("/api/monitor/network", headers=headers)
            assert network.status_code == 200, network.text
            print(f"monitor/network OK interfaces={len(network.json()['interfaces'])}")

            processes = await client.get("/api/monitor/processes", headers=headers)
            assert processes.status_code == 200, processes.text
            assert processes.json()["total"] >= 1
            print(f"monitor/processes OK total={processes.json()['total']}")

            async def create_session(kind: str) -> str:
                r = await client.post(
                    "/api/remote/sessions",
                    json={"agent_id": device["agent_id"], "kind": kind},
                    headers=headers,
                )
                assert r.status_code == 201, r.text
                session_id = r.json()["session_id"]
                # The harness consent provider may answer before this response is
                # parsed, so the session can already be active on fast machines.
                assert r.json()["state"] in ("pending_consent", "active"), r.json()

                async def active():
                    rows = await client.get("/api/remote/sessions", headers=headers)
                    for row in rows.json():
                        if row["session_id"] == session_id:
                            return row["state"] == "active"
                    return False

                await wait_for(active, label=f"{kind} consent")
                return session_id

            ticket_resp = await client.post("/api/auth/ws-ticket", headers=headers)
            assert ticket_resp.status_code == 200, ticket_resp.text
            ticket = ticket_resp.json()["ticket"]
            ws_url = f"ws://127.0.0.1:{PORT}/ws/dashboard?ticket={ticket}"
            async with ws_connect(ws_url) as dash:
                hello_msg = json.loads(await dash.recv())
                assert hello_msg["type"] == "hello.ack", hello_msg

                screen_id = await create_session("screen")

                async def next_frame():
                    while True:
                        raw = await dash.recv()
                        msg = json.loads(raw)
                        if msg.get("type") == "session.frame" and msg["data"]["session_id"] == screen_id:
                            return msg
                    return None

                frame_msg = await asyncio.wait_for(next_frame(), timeout=20)
                assert frame_msg is not None
                frame_data = frame_msg["data"]
                jpeg = base64.b64decode(frame_data["data_b64"])
                assert jpeg[:2] == b"\xff\xd8", "frame is not JPEG"
                assert frame_data["width"] > 0 and frame_data["height"] > 0
                print(
                    f"remote screen OK frame={frame_data['width']}x{frame_data['height']} "
                    f"{len(jpeg)} bytes seq={frame_data['seq']}"
                )
                stopped = await client.delete(f"/api/remote/sessions/{screen_id}", headers=headers)
                assert stopped.status_code == 200, stopped.text
                print("remote screen session stopped")

            terminal_id = await create_session("terminal")
            run = await client.post(
                f"/api/remote/sessions/{terminal_id}/terminal",
                json={"command": "hostname"},
                headers=headers,
            )
            assert run.status_code == 200, run.text
            result = run.json()["result"]
            assert result["exit_code"] == 0
            assert result["stdout"].strip()
            print(f"remote terminal OK stdout={result['stdout'].strip()!r}")

            refused = await client.post(
                f"/api/remote/sessions/{terminal_id}/terminal",
                json={"command": "cmd /c whoami"},
                headers=headers,
            )
            assert refused.status_code == 502, refused.text
            assert refused.json()["error"]["code"] == "command_not_allowed"
            print("remote terminal refused cmd /c (agent allowlist enforced)")

            file_id = await create_session("file")
            listing = await client.get(
                f"/api/remote/sessions/{file_id}/files", params={"path": ""}, headers=headers
            )
            assert listing.status_code == 200, listing.text
            names = [e["name"] for e in listing.json()["result"]["entries"]]
            assert "hello.txt" in names
            print(f"remote file list OK entries={names}")

            read = await client.post(
                f"/api/remote/sessions/{file_id}/files/read",
                json={"path": "hello.txt"},
                headers=headers,
            )
            assert read.status_code == 200, read.text
            assert read.json()["result"]["text"] == "hello from the lab"
            print("remote file read OK")

            write = await client.put(
                f"/api/remote/sessions/{file_id}/files/write",
                json={
                    "path": "written.txt",
                    "content_b64": base64.b64encode(b"agent wrote this").decode(),
                },
                headers=headers,
            )
            assert write.status_code == 200, write.text
            assert (share / "written.txt").read_text(encoding="utf-8") == "agent wrote this"
            print("remote file write OK")

            traversal = await client.post(
                f"/api/remote/sessions/{file_id}/files/read",
                json={"path": "../smoke.db"},
                headers=headers,
            )
            assert traversal.status_code == 502, traversal.text
            assert traversal.json()["error"]["code"] in ("path_traversal", "path_outside_jail")
            print("path traversal refused")

            events = await client.get(
                "/api/security/events", params={"event_type": "remote.file.write"}, headers=headers
            )
            assert events.status_code == 200 and events.json()["total"] >= 1
            print("security events received from agent")

            for session_id in (terminal_id, file_id):
                stopped = await client.delete(f"/api/remote/sessions/{session_id}", headers=headers)
                assert stopped.status_code == 200, stopped.text
            print("sessions stopped")

            runtime.request_stop("smoke test complete")
            await asyncio.wait_for(agent_task, timeout=15)
            print("\nE2E SMOKE TEST PASSED")
            return 0
    finally:
        if runtime is not None:
            try:
                await runtime.stop("cleanup")
            except Exception:
                pass
        backend.terminate()
        try:
            backend.wait(timeout=10)
        except subprocess.TimeoutExpired:
            backend.kill()
        log = getattr(backend, "_log", None)
        if log is not None:
            log.close()
        print(f"temp files: {tmp}")
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except Exception:
        import traceback

        traceback.print_exc()
        raise SystemExit(1)
