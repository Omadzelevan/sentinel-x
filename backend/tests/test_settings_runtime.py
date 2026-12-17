from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.rate_limit import reset_all_limiters
from app.main import create_app
from app.models import (
    Agent,
    Device,
    RemoteKind,
    ScanStatus,
    SecurityEvent,
    Setting,
    Severity,
    TelemetrySample,
    User,
)
from app.schemas.security import ScanRequest
from app.services.allowlist import validate_scan_request
from app.services.remote import normalise_session_options
from app.services.retention import purge_expired
from app.services.scan import execute_scan
from app.services.settings_store import merge_settings, retention_days
from tests.conftest import OPERATOR_USERNAME, register_device


# --------------------------------------------------------------------------- settings validation
def test_settings_validation_rejects_bad_types_and_ranges(client, admin_headers):
    headers = admin_headers
    cases = [
        ("agent.screen_fps", "not-a-number"),
        ("agent.screen_fps", 16),
        ("agent.screen_fps", True),
        ("agent.screen_fps", 2.5),
        ("agent.screen_quality", 19),
        ("agent.screen_quality", 91),
        ("dashboard.refresh_ms", 500),
        ("dashboard.refresh_ms", 60001),
        ("telemetry.retention_days", 0),
        ("events.retention_days", "7"),
        ("security.scan_default_ports", []),
        ("security.scan_default_ports", ["22"]),
        ("security.scan_default_ports", [0]),
        ("security.scan_default_ports", list(range(1, 1026))),
        ("dashboard.default_agent", 123),
        ("dashboard.default_agent", "x" * 65),
        ("security.require_consent", False),
    ]
    for key, value in cases:
        response = client.put(f"/api/settings/{key}", json={"value": value}, headers=headers)
        assert response.status_code == 400, (key, value, response.text)
        assert response.json()["error"]["code"] in {"invalid_setting_value", "readonly_setting"}

    body = client.get("/api/settings", headers=headers).json()
    assert body["values"]["agent.screen_fps"] == 2
    assert body["values"]["agent.screen_quality"] == 55
    assert body["values"]["security.scan_default_ports"] == [22, 80, 443, 445, 3389, 5900, 8080]
    assert "security.require_consent" not in body["values"]
    assert body["readonly"]["security.require_consent"] is True
    assert body["readonly"]["security.scan_max_probes"] == 2048


def test_settings_valid_updates_are_normalised(client, admin_headers):
    response = client.put(
        "/api/settings/security.scan_default_ports",
        json={"value": [8443, 8000, 8443]},
        headers=admin_headers,
    )
    assert response.status_code == 200
    assert response.json()["value"] == [8000, 8443]

    assert client.put(
        "/api/settings/dashboard.default_agent", json={"value": "  "}, headers=admin_headers
    ).json()["value"] is None
    assert client.put(
        "/api/settings/dashboard.default_agent", json={"value": "abc123"}, headers=admin_headers
    ).json()["value"] == "abc123"
    assert client.put(
        "/api/settings/agent.screen_fps", json={"value": 10}, headers=admin_headers
    ).status_code == 200


def test_invalid_stored_setting_falls_back_to_default(client, admin_headers, app):
    db = app.state.db.session()
    try:
        db.add(Setting(scope="global", scope_id="", key="agent.screen_fps", value="not-a-number"))
        db.add(Setting(scope="global", scope_id="", key="security.require_consent", value=False))
        db.commit()
        merged = merge_settings(db)
        assert merged["agent.screen_fps"] == 2
    finally:
        db.close()

    body = client.get("/api/settings", headers=admin_headers).json()
    assert body["values"]["agent.screen_fps"] == 2
    assert body["readonly"]["security.require_consent"] is True


# --------------------------------------------------------------------------- scans
def test_bruteforce_scan_is_rejected_up_front(client, operator_headers):
    response = client.post(
        "/api/security/scan",
        json={"kind": "bruteforce", "targets": ["127.0.0.1"], "ports": [80]},
        headers=operator_headers,
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "unsupported_scan"
    # No job row was created for the rejected request.
    assert client.get("/api/security/scans", headers=operator_headers).json() == []


def test_scan_probe_budget_enforced_before_agent_lookup(client, operator_headers):
    response = client.post(
        "/api/security/scan",
        json={
            "kind": "port",
            "targets": ["192.168.56.1", "192.168.56.2", "192.168.56.3"],
            "ports": list(range(1, 701)),
        },
        headers=operator_headers,
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "too_many_probes"


def test_scan_uses_configured_default_ports(app, client, admin_headers, operator_headers):
    response = client.put(
        "/api/settings/security.scan_default_ports",
        json={"value": [8443, 8000]},
        headers=admin_headers,
    )
    assert response.status_code == 200

    created = register_device(client, admin_headers)
    db = app.state.db.session()
    try:
        device = db.scalar(select(Device).where(Device.device_id == created["device"]["device_id"]))
        agent = db.scalar(select(Agent).where(Agent.device_pk == device.id))
        assert agent is not None
        user = db.scalar(select(User).where(User.username == OPERATOR_USERNAME))
        captured: dict = {}

        class FakeHub:
            async def rpc(self, key, method, params=None, *, timeout=5.0):
                captured.update({"key": key, "method": method, "params": params})
                return {"results": [], "hosts_scanned": 1, "ports_scanned": 2, "duration_ms": 1.0}

            async def broadcast(self, *args, **kwargs):
                return 0

        job, findings = asyncio.run(
            execute_scan(
                db,
                FakeHub(),
                app.state.settings,
                user,
                ScanRequest(kind="port", targets=["127.0.0.1"]),
                agent,
                ip_address="127.0.0.1",
            )
        )
        assert job.status == ScanStatus.COMPLETED
        assert job.ports == [8000, 8443]
        assert captured["params"]["ports"] == [8000, 8443]
        assert captured["params"]["targets"] == ["127.0.0.1"]
        assert captured["method"] == "scan.port"
        assert findings == []
    finally:
        db.close()


def test_validate_scan_request_uses_supplied_default_ports(settings):
    validated = validate_scan_request(
        settings, ["127.0.0.1"], None, None, default_ports=[9000, 9001]
    )
    assert validated.ports == [9000, 9001]


# --------------------------------------------------------------------------- remote session options
def test_remote_options_validation_happens_before_agent_lookup(client, admin_headers):
    created = register_device(client, admin_headers)
    bad_fps = client.post(
        "/api/remote/sessions",
        json={"agent_id": created["agent_id"], "kind": "screen", "options": {"fps": 99}},
        headers=admin_headers,
    )
    assert bad_fps.status_code == 400
    assert bad_fps.json()["error"]["code"] == "invalid_session_options"

    unknown = client.post(
        "/api/remote/sessions",
        json={"agent_id": created["agent_id"], "kind": "screen", "options": {"fps": 2, "x": 1}},
        headers=admin_headers,
    )
    assert unknown.status_code == 400

    terminal_options = client.post(
        "/api/remote/sessions",
        json={"agent_id": created["agent_id"], "kind": "terminal", "options": {"fps": 2}},
        headers=admin_headers,
    )
    assert terminal_options.status_code == 400


def test_screen_options_apply_configured_defaults(app, client, admin_headers):
    assert client.put(
        "/api/settings/agent.screen_fps", json={"value": 6}, headers=admin_headers
    ).status_code == 200
    assert client.put(
        "/api/settings/agent.screen_quality", json={"value": 70}, headers=admin_headers
    ).status_code == 200

    db = app.state.db.session()
    try:
        assert normalise_session_options(db, RemoteKind.SCREEN, {}) == {"fps": 6, "quality": 70}
        assert normalise_session_options(db, RemoteKind.SCREEN, {"fps": 3}) == {
            "fps": 3,
            "quality": 70,
        }
        assert normalise_session_options(
            db, RemoteKind.SCREEN, {"fps": 15, "quality": 20, "monitor": 1}
        ) == {"fps": 15, "quality": 20, "monitor": 1}
        assert normalise_session_options(db, RemoteKind.TERMINAL, {}) == {}
        assert normalise_session_options(db, RemoteKind.FILE, {}) == {}
    finally:
        db.close()


# --------------------------------------------------------------------------- retention
def test_retention_purges_only_expired_rows(app, client, admin_headers):
    assert client.put(
        "/api/settings/telemetry.retention_days", json={"value": 14}, headers=admin_headers
    ).status_code == 200
    assert client.put(
        "/api/settings/events.retention_days", json={"value": 30}, headers=admin_headers
    ).status_code == 200

    created = register_device(client, admin_headers)
    db = app.state.db.session()
    try:
        assert retention_days(db, app.state.settings) == (14, 30)
        device = db.scalar(select(Device).where(Device.device_id == created["device"]["device_id"]))
        agent = db.scalar(select(Agent).where(Agent.device_pk == device.id))
        assert agent is not None
        now = datetime.now(UTC)
        db.add_all(
            [
                TelemetrySample(
                    agent_pk=agent.id,
                    captured_at=now - timedelta(days=20),
                    cpu_percent=1.0,
                    memory_percent=1.0,
                    disk_percent=None,
                    net_sent_bps=0,
                    net_recv_bps=0,
                    process_count=1,
                ),
                TelemetrySample(
                    agent_pk=agent.id,
                    captured_at=now - timedelta(days=2),
                    cpu_percent=1.0,
                    memory_percent=1.0,
                    disk_percent=None,
                    net_sent_bps=0,
                    net_recv_bps=0,
                    process_count=1,
                ),
                SecurityEvent(
                    event_type="old.event",
                    severity=Severity.INFO,
                    source="test",
                    title="old",
                    description="",
                    created_at=now - timedelta(days=45),
                ),
                SecurityEvent(
                    event_type="new.event",
                    severity=Severity.INFO,
                    source="test",
                    title="new",
                    description="",
                    created_at=now - timedelta(days=2),
                ),
            ]
        )
        db.commit()

        removed = purge_expired(db, telemetry_days=14, event_days=30, now=now)
        assert removed == {"telemetry_samples": 1, "security_events": 1}

        samples = db.scalars(select(TelemetrySample)).all()
        assert len(samples) == 1
        events = db.scalars(select(SecurityEvent)).all()
        assert {e.event_type for e in events} == {"new.event"}
    finally:
        db.close()


# --------------------------------------------------------------------------- dashboard hosting
def test_backend_serves_built_dashboard_with_spa_fallback(settings, tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<html><body>SENTINEL dashboard shell</body></html>", encoding="utf-8")
    (dist / "assets" / "app.js").write_text("console.log('sentinel');", encoding="utf-8")
    (dist / "favicon.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>", encoding="utf-8")
    settings.dashboard_dist = str(dist)
    reset_all_limiters()
    with TestClient(create_app(settings)) as served:
        root = served.get("/")
        assert root.status_code == 200
        assert "SENTINEL dashboard shell" in root.text

        deep_link = served.get("/remote")
        assert deep_link.status_code == 200
        assert "SENTINEL dashboard shell" in deep_link.text

        asset = served.get("/assets/app.js")
        assert asset.status_code == 200
        assert "sentinel" in asset.text

        icon = served.get("/favicon.svg")
        assert icon.status_code == 200

        api_404 = served.get("/api/does-not-exist")
        assert api_404.status_code == 404
        assert api_404.json()["error"]["code"] == "not_found"

        assert served.get("/api/health").json()["status"] == "ok"

        traversal = served.get("/..%2f..%2fsecret.txt")
        assert "SENTINEL dashboard shell" in traversal.text
