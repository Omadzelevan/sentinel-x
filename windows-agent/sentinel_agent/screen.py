"""Consent-gated screen capture (JPEG frames, never written to disk)."""

from __future__ import annotations

import base64
import io
import logging

from sentinel_agent.errors import AgentError

logger = logging.getLogger("sentinel.agent.screen")

MAX_WIDTH = 1600


def capture_jpeg(monitor_index: int = 1, quality: int = 55) -> dict:
    """Grab one monitor and return base64 JPEG plus metadata.

    ``mss`` instances are created inside the worker thread per call because
    their GDI handles are thread-affine on Windows.
    """
    try:
        import mss
        from PIL import Image
    except ImportError as exc:  # pragma: no cover - dependency missing
        raise AgentError("screen_unavailable", "Screen capture dependencies are not installed") from exc

    try:
        with mss.mss() as sct:
            monitors = sct.monitors
            if monitor_index < 1 or monitor_index >= len(monitors):
                raise AgentError(
                    "invalid_monitor",
                    f"Monitor {monitor_index} is not available ({max(0, len(monitors) - 1)} detected)",
                )
            monitor = monitors[monitor_index]
            shot = sct.grab(monitor)
            image = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
    except AgentError:
        raise
    except Exception as exc:
        raise AgentError("screen_unavailable", f"Screen capture failed: {exc}") from exc

    if image.width > MAX_WIDTH:
        ratio = MAX_WIDTH / float(image.width)
        image = image.resize((MAX_WIDTH, max(1, int(image.height * ratio))), Image.Resampling.LANCZOS)

    data = b""
    used_quality = int(quality)
    # Keep each frame comfortably under the backend's WebSocket frame limit.
    for q in (int(quality), max(20, int(quality) - 15), 35, 25):
        used_quality = q
        buffer = io.BytesIO()
        image.save(buffer, format="JPEG", quality=q, optimize=False)
        data = buffer.getvalue()
        if len(data) * 4 // 3 <= 900_000:
            break

    return {
        "format": "jpeg",
        "data_b64": base64.b64encode(data).decode("ascii"),
        "width": image.width,
        "height": image.height,
        "quality": used_quality,
    }
