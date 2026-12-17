from __future__ import annotations

import asyncio
from pathlib import Path

from sentinel_agent.config import AgentConfig

VALID_KEY = "sxk_0123456789ab_ABCDEFGHIJKLMNOPQRSTUVWX"


def make_config(tmp_path: Path, *, roots: list[Path] | None = None, **overrides) -> AgentConfig:
    raw = {
        "server_url": "https://sentinel.lab",
        "api_key": VALID_KEY,
        "file_roots": [str(p) for p in (roots or [])],
        "consent_mode": "prompt",
        "gui": False,
        "telemetry_interval_seconds": 5.0,
        "arp_interval_seconds": 60.0,
    }
    raw.update(overrides)
    return AgentConfig.from_dict(raw)


class FakeSender:
    def __init__(self) -> None:
        self.messages: list[tuple[str, dict, str | None]] = []
        self.events: list[dict] = []

    async def send(self, msg_type: str, data: dict, msg_id: str | None = None) -> None:
        self.messages.append((msg_type, data, msg_id))

    async def emit_event(
        self,
        event_type: str,
        severity: str,
        title: str,
        description: str = "",
        data: dict | None = None,
    ) -> None:
        self.events.append(
            {
                "event_type": event_type,
                "severity": severity,
                "title": title,
                "description": description,
                "data": data or {},
            }
        )

    def messages_of(self, msg_type: str) -> list[dict]:
        return [data for t, data, _ in self.messages if t == msg_type]


class FakeConsent:
    def __init__(self, granted: bool, *, delay: float = 0.0) -> None:
        self.granted = granted
        self.delay = delay
        self.calls: list[tuple[str, str]] = []

    async def request(self, session_id: str, kind: str, timeout: float) -> bool:
        self.calls.append((session_id, kind))
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.granted


async def wait_for(predicate, *, timeout: float = 3.0, interval: float = 0.01):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        value = predicate()
        if value:
            return value
        await asyncio.sleep(interval)
    raise AssertionError("condition was not met before timeout")
