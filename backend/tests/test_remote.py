from __future__ import annotations

import json
import threading

from tests.conftest import recv_until, register_device, wait_until


def _start_agent(client, admin_headers):
    created = register_device(client, admin_headers)
    return created


def _call_in_thread(fn):
    box: dict = {}

    def runner():
        try:
            box["response"] = fn()
        except Exception as exc:  # pragma: no cover - surfaced by caller
            box["error"] = exc

    thread = threading.Thread(target=runner)
    thread.start()
    return thread, box


def test_remote_screen_session_consent_flow(client, admin_headers, operator_headers):
    created = _start_agent(client, admin_headers)
    agent_id = created["agent_id"]
    ticket = client.post("/api/auth/ws-ticket", headers=admin_headers).json()["ticket"]

    with client.websocket_connect(f"/ws/dashboard?ticket={ticket}") as dash, client.websocket_connect(
        "/ws/agent", headers={"X-Agent-Key": created["api_key"]}
    ) as ws:
        json.loads(ws.receive_text())  # hello.ack
        assert json.loads(dash.receive_text())["type"] == "hello.ack"

        def open_session():
            return client.post(
                "/api/remote/sessions",
                json={"agent_id": agent_id, "kind": "screen", "options": {"fps": 5}},
                headers=operator_headers,
            )

        worker, box = _call_in_thread(open_session)
        request = recv_until(ws, "rpc.request")
        assert request["data"]["method"] == "session.start"
        params = request["data"]["params"]
        assert params["kind"] == "screen"
        # Explicit options are merged with server defaults (agent.screen_quality = 55).
        assert params["options"] == {"fps": 5, "quality": 55}
        session_id = params["session_id"]

        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"consent_required": True, "consented": False}},
            }
        )
        worker.join(timeout=15)
        assert "response" in box, box.get("error")
        response = box["response"]
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["state"] == "pending_consent"
        assert body["kind"] == "screen"
        assert body["consented_at"] is None
        assert body["options"] == {"fps": 5, "quality": 55}

        # Still "active" from the API's perspective (awaiting consent).
        active = client.get(
            "/api/remote/sessions", params={"active": True}, headers=operator_headers
        ).json()
        assert [s["session_id"] for s in active] == [session_id]

        # Frames are rejected until consent is granted.
        ws.send_json(
            {
                "type": "session.frame",
                "data": {"session_id": session_id, "format": "jpeg", "data_b64": "AAAA"},
            }
        )
        error = recv_until(ws, "error")
        assert error["data"]["code"] == "session_not_active"

        # The local user accepts on the monitored host.
        ws.send_json({"type": "session.consent", "data": {"session_id": session_id, "consented": True}})
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong")

        sessions = client.get("/api/remote/sessions", headers=operator_headers).json()
        session = next(s for s in sessions if s["session_id"] == session_id)
        assert session["state"] == "active"
        assert session["consented_at"] is not None
        assert session["started_at"] is not None

        # Consent is one-way: a second consent frame is ignored.
        ws.send_json({"type": "session.consent", "data": {"session_id": session_id, "consented": False}})
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong")
        sessions = client.get("/api/remote/sessions", headers=operator_headers).json()
        assert next(s for s in sessions if s["session_id"] == session_id)["state"] == "active"

        # Frames for an active session are forwarded (and never stored).
        frame = "iVBORw0KGgoAAAANSUhEUg=="
        ws.send_json(
            {
                "type": "session.frame",
                "data": {
                    "session_id": session_id,
                    "format": "jpeg",
                    "data_b64": frame,
                    "width": 1920,
                    "height": 1080,
                    "seq": 7,
                },
            }
        )
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong")

        forwarded = recv_until(dash, "session.frame")
        assert forwarded["data"]["session_id"] == session_id
        assert forwarded["data"]["data_b64"] == frame
        assert forwarded["data"]["format"] == "jpeg"
        assert forwarded["data"]["width"] == 1920
        assert forwarded["data"]["height"] == 1080
        assert forwarded["data"]["seq"] == 7
        assert forwarded["data"]["agent_id"] == created["agent_id"]

        # Operator stops the session.
        def stop_session():
            return client.delete(f"/api/remote/sessions/{session_id}", headers=operator_headers)

        worker, box = _call_in_thread(stop_session)
        request = recv_until(ws, "rpc.request")
        assert request["data"]["method"] == "session.stop"
        assert request["data"]["params"]["session_id"] == session_id
        ws.send_json({"id": request["id"], "type": "rpc.response", "data": {"ok": True, "result": {}}})
        worker.join(timeout=15)
        assert "response" in box, box.get("error")
        stopped = box["response"]
        assert stopped.status_code == 200, stopped.text
        assert stopped.json()["state"] == "stopped"
        assert stopped.json()["ended_reason"] == "stopped by operator"

    active = client.get("/api/remote/sessions", params={"active": True}, headers=operator_headers).json()
    assert active == []


    events = client.get(
        "/api/security/events", params={"event_type": "remote.session.started"}, headers=admin_headers
    ).json()
    assert events["total"] == 1
    assert events["items"][0]["data"]["kind"] == "screen"

    audit_actions = {
        item["action"] for item in client.get("/api/audit", headers=admin_headers).json()["items"]
    }
    assert {"remote.session.start", "remote.session.stop"} <= audit_actions


def test_remote_session_consent_denied_sets_denied_state(client, admin_headers, operator_headers):
    created = _start_agent(client, admin_headers)

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())

        worker, box = _call_in_thread(
            lambda: client.post(
                "/api/remote/sessions",
                json={"agent_id": created["agent_id"], "kind": "terminal"},
                headers=operator_headers,
            )
        )
        request = recv_until(ws, "rpc.request")
        session_id = request["data"]["params"]["session_id"]
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"consent_required": True, "consented": False}},
            }
        )
        worker.join(timeout=15)
        assert box["response"].status_code == 201

        ws.send_json({"type": "session.consent", "data": {"session_id": session_id, "consented": False}})
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong")

    session = next(
        s
        for s in client.get("/api/remote/sessions", headers=operator_headers).json()
        if s["session_id"] == session_id
    )
    assert session["state"] == "denied"
    assert session["ended_at"] is not None
    events = client.get(
        "/api/security/events", params={"event_type": "remote.session.denied"}, headers=admin_headers
    ).json()
    assert events["total"] == 1
    assert events["items"][0]["severity"] == "medium"


def test_remote_session_immediate_denial_is_502_and_not_created_active(
    client, admin_headers, operator_headers
):
    created = _start_agent(client, admin_headers)

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())

        worker, box = _call_in_thread(
            lambda: client.post(
                "/api/remote/sessions",
                json={"agent_id": created["agent_id"], "kind": "file"},
                headers=operator_headers,
            )
        )
        request = recv_until(ws, "rpc.request")
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": False, "error": {"code": "consent_denied", "message": "User declined"}},
            }
        )
        worker.join(timeout=15)

    response = box["response"]
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "remote_session_failed"

    sessions = client.get("/api/remote/sessions", headers=operator_headers).json()
    assert len(sessions) == 1
    assert sessions[0]["state"] == "denied"
    assert sessions[0]["ended_reason"] == "consent denied"


def test_remote_session_unknown_session_stop_is_404(client, operator_headers):
    response = client.delete("/api/remote/sessions/nope", headers=operator_headers)
    assert response.status_code == 404


def test_remote_session_viewer_cannot_start(client, admin_headers, viewer_headers):
    created = _start_agent(client, admin_headers)
    response = client.post(
        "/api/remote/sessions",
        json={"agent_id": created["agent_id"], "kind": "screen"},
        headers=viewer_headers,
    )
    assert response.status_code == 403


def test_remote_session_requires_online_agent(client, admin_headers, operator_headers):
    created = _start_agent(client, admin_headers)
    response = client.post(
        "/api/remote/sessions",
        json={"agent_id": created["agent_id"], "kind": "screen"},
        headers=operator_headers,
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "agent_offline"


def test_agent_disconnect_stops_active_sessions(client, admin_headers, operator_headers):
    created = _start_agent(client, admin_headers)

    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())

        worker, box = _call_in_thread(
            lambda: client.post(
                "/api/remote/sessions",
                json={"agent_id": created["agent_id"], "kind": "screen"},
                headers=operator_headers,
            )
        )
        request = recv_until(ws, "rpc.request")
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"consent_required": False, "consented": True}},
            }
        )
        worker.join(timeout=15)
        assert box["response"].status_code == 201
        session_id = box["response"].json()["session_id"]
        assert box["response"].json()["state"] == "active"

    # Closing the socket must close the session (cleanup runs in a supervised task).
    def stopped_session():
        sessions = client.get("/api/remote/sessions", headers=operator_headers).json()
        found = next(s for s in sessions if s["session_id"] == session_id)
        return found if found["state"] == "stopped" else None

    session = wait_until(stopped_session)
    assert session is not None, "session was not stopped after agent disconnected"
    assert session["ended_reason"] == "agent disconnected"


def _open_active_session(client, ws, agent_id: str, kind: str, headers) -> str:
    """Open a remote session through the API and consent on the fake agent."""
    worker, box = _call_in_thread(
        lambda: client.post(
            "/api/remote/sessions",
            json={"agent_id": agent_id, "kind": kind},
            headers=headers,
        )
    )
    request = recv_until(ws, "rpc.request")
    session_id = request["data"]["params"]["session_id"]
    ws.send_json(
        {
            "id": request["id"],
            "type": "rpc.response",
            "data": {"ok": True, "result": {"consent_required": True, "consented": False}},
        }
    )
    worker.join(timeout=15)
    assert "response" in box, box.get("error")
    assert box["response"].status_code == 201, box["response"].text
    ws.send_json({"type": "session.consent", "data": {"session_id": session_id, "consented": True}})
    ws.send_json({"type": "ping"})
    recv_until(ws, "pong")
    return session_id


def _rpc_roundtrip(client, ws, request_fn):
    worker, box = _call_in_thread(request_fn)
    rpc = recv_until(ws, "rpc.request")
    return worker, box, rpc


def test_remote_session_immediate_consent_is_not_overwritten(client, admin_headers, operator_headers):
    """A very fast local consent must not be clobbered by the pending default."""
    created = _start_agent(client, admin_headers)
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())
        worker, box = _call_in_thread(
            lambda: client.post(
                "/api/remote/sessions",
                json={"agent_id": created["agent_id"], "kind": "terminal"},
                headers=operator_headers,
            )
        )
        request = recv_until(ws, "rpc.request")
        session_id = request["data"]["params"]["session_id"]
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"consent_required": True, "consented": False}},
            }
        )
        # Consent arrives before the HTTP handler has necessarily resumed.
        ws.send_json({"type": "session.consent", "data": {"session_id": session_id, "consented": True}})
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong")
        worker.join(timeout=15)
        assert "response" in box, box.get("error")
        assert box["response"].status_code == 201
        session = next(
            s
            for s in client.get("/api/remote/sessions", headers=operator_headers).json()
            if s["session_id"] == session_id
        )
        assert session["state"] == "active"
        assert session["consented_at"] is not None


def test_remote_terminal_endpoint_roundtrip_and_audit(
    client, admin_headers, operator_headers, viewer_headers
):
    created = _start_agent(client, admin_headers)
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())
        session_id = _open_active_session(
            client, ws, created["agent_id"], "terminal", operator_headers
        )

        # wrong session kind is refused before any RPC is sent
        wrong = client.post(
            f"/api/remote/sessions/{session_id}/files/read",
            json={"path": "a.txt"},
            headers=operator_headers,
        )
        assert wrong.status_code == 409
        assert wrong.json()["error"]["code"] == "wrong_session_kind"

        worker, box, rpc = _rpc_roundtrip(
            client,
            ws,
            lambda: client.post(
                f"/api/remote/sessions/{session_id}/terminal",
                json={"command": "hostname"},
                headers=operator_headers,
            ),
        )
        assert rpc["data"]["method"] == "terminal.run"
        assert rpc["data"]["params"] == {"session_id": session_id, "command": "hostname"}
        ws.send_json(
            {
                "id": rpc["id"],
                "type": "rpc.response",
                "data": {
                    "ok": True,
                    "result": {"command": "hostname", "exit_code": 0, "stdout": "LAB-PC\n", "stderr": "", "truncated": False, "timed_out": False},
                },
            }
        )
        worker.join(timeout=15)
        assert box["response"].status_code == 200, box["response"].text
        body = box["response"].json()
        assert body["session_id"] == session_id
        assert body["result"]["stdout"] == "LAB-PC\n"

        # Agent-side refusal is surfaced as an error and still audited.
        worker, box, rpc = _rpc_roundtrip(
            client,
            ws,
            lambda: client.post(
                f"/api/remote/sessions/{session_id}/terminal",
                json={"command": "cmd /c whoami"},
                headers=operator_headers,
            ),
        )
        ws.send_json(
            {
                "id": rpc["id"],
                "type": "rpc.response",
                "data": {"ok": False, "error": {"code": "command_not_allowed", "message": "Refused"}},
            }
        )
        worker.join(timeout=15)
        assert box["response"].status_code == 502
        assert box["response"].json()["error"]["code"] == "command_not_allowed"

        # Viewer cannot use the terminal.
        forbidden = client.post(
            f"/api/remote/sessions/{session_id}/terminal",
            json={"command": "hostname"},
            headers=viewer_headers,
        )
        assert forbidden.status_code == 403

    audit_items = client.get(
        "/api/audit", params={"action": "remote.terminal.command"}, headers=admin_headers
    ).json()["items"]
    assert len(audit_items) == 2
    outcomes = [item["details"].get("outcome", "success") for item in audit_items]
    assert sorted(outcomes) == ["failed", "success"]


def test_remote_file_endpoints_roundtrip(client, admin_headers, operator_headers, viewer_headers):
    created = _start_agent(client, admin_headers)
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())
        session_id = _open_active_session(client, ws, created["agent_id"], "file", operator_headers)

        # Viewer is refused on file operations.
        assert client.get(
            f"/api/remote/sessions/{session_id}/files", headers=viewer_headers
        ).status_code == 403

        # list
        worker, box, rpc = _rpc_roundtrip(
            client,
            ws,
            lambda: client.get(
                f"/api/remote/sessions/{session_id}/files",
                params={"path": "sub"},
                headers=operator_headers,
            ),
        )
        assert rpc["data"]["method"] == "file.list"
        assert rpc["data"]["params"] == {"session_id": session_id, "path": "sub"}
        ws.send_json(
            {
                "id": rpc["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"path": "C:/share/sub", "entries": [], "truncated": False}},
            }
        )
        worker.join(timeout=15)
        assert box["response"].status_code == 200, box["response"].text
        assert box["response"].json()["result"]["path"] == "C:/share/sub"

        # read
        worker, box, rpc = _rpc_roundtrip(
            client,
            ws,
            lambda: client.post(
                f"/api/remote/sessions/{session_id}/files/read",
                json={"path": "hello.txt", "max_bytes": 4096},
                headers=operator_headers,
            ),
        )
        assert rpc["data"]["method"] == "file.read"
        assert rpc["data"]["params"] == {"session_id": session_id, "path": "hello.txt", "max_bytes": 4096}
        ws.send_json(
            {
                "id": rpc["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"path": "C:/share/hello.txt", "text": "hello", "encoding": "utf-8", "bytes_returned": 5, "truncated": False}},
            }
        )
        worker.join(timeout=15)
        assert box["response"].status_code == 200
        assert box["response"].json()["result"]["text"] == "hello"

        # write
        worker, box, rpc = _rpc_roundtrip(
            client,
            ws,
            lambda: client.put(
                f"/api/remote/sessions/{session_id}/files/write",
                json={"path": "new.txt", "content_b64": "aGVsbG8="},
                headers=operator_headers,
            ),
        )
        assert rpc["data"]["method"] == "file.write"
        ws.send_json(
            {
                "id": rpc["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"path": "C:/share/new.txt", "size": 5}},
            }
        )
        worker.join(timeout=15)
        assert box["response"].status_code == 200
        assert box["response"].json()["result"]["size"] == 5

    audit_actions = {
        item["action"] for item in client.get("/api/audit", headers=admin_headers).json()["items"]
    }
    assert {"remote.file.list", "remote.file.read", "remote.file.write"} <= audit_actions


def test_remote_operation_requires_consent_and_online_agent(client, admin_headers, operator_headers):
    created = _start_agent(client, admin_headers)
    with client.websocket_connect("/ws/agent", headers={"X-Agent-Key": created["api_key"]}) as ws:
        json.loads(ws.receive_text())
        worker, box = _call_in_thread(
            lambda: client.post(
                "/api/remote/sessions",
                json={"agent_id": created["agent_id"], "kind": "terminal"},
                headers=operator_headers,
            )
        )
        request = recv_until(ws, "rpc.request")
        session_id = request["data"]["params"]["session_id"]
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"consent_required": True, "consented": False}},
            }
        )
        worker.join(timeout=15)
        pending = client.post(
            f"/api/remote/sessions/{session_id}/terminal",
            json={"command": "hostname"},
            headers=operator_headers,
        )
        assert pending.status_code == 409
        assert pending.json()["error"]["code"] == "consent_required"

        ws.send_json({"type": "session.consent", "data": {"session_id": session_id, "consented": True}})
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong")

    def stopped():
        found = next(
            s for s in client.get("/api/remote/sessions", headers=operator_headers).json()
            if s["session_id"] == session_id
        )
        return found if found["state"] == "stopped" else None

    assert wait_until(stopped) is not None
    offline = client.post(
        f"/api/remote/sessions/{session_id}/terminal",
        json={"command": "hostname"},
        headers=operator_headers,
    )
    assert offline.status_code == 409
    assert offline.json()["error"]["code"] == "session_not_active"


def test_screen_frames_are_not_broadcast_to_viewers(
    client, admin_headers, operator_headers, viewer_headers
):
    created = _start_agent(client, admin_headers)
    admin_ticket = client.post("/api/auth/ws-ticket", headers=admin_headers).json()["ticket"]
    viewer_ticket = client.post("/api/auth/ws-ticket", headers=viewer_headers).json()["ticket"]

    with client.websocket_connect(f"/ws/dashboard?ticket={admin_ticket}") as admin_dash, \
            client.websocket_connect(f"/ws/dashboard?ticket={viewer_ticket}") as viewer_dash, \
            client.websocket_connect(
                "/ws/agent", headers={"X-Agent-Key": created["api_key"]}
            ) as ws:
        json.loads(ws.receive_text())  # hello.ack
        assert json.loads(admin_dash.receive_text())["type"] == "hello.ack"
        assert json.loads(viewer_dash.receive_text())["type"] == "hello.ack"

        def open_session():
            return client.post(
                "/api/remote/sessions",
                json={"agent_id": created["agent_id"], "kind": "screen", "options": {}},
                headers=operator_headers,
            )

        worker, box = _call_in_thread(open_session)
        request = recv_until(ws, "rpc.request", limit=80)
        session_id = request["data"]["params"]["session_id"]
        ws.send_json(
            {
                "id": request["id"],
                "type": "rpc.response",
                "data": {"ok": True, "result": {"consent_required": True, "consented": False}},
            }
        )
        worker.join(timeout=15)
        assert "response" in box, box.get("error")
        assert box["response"].status_code == 201, box["response"].text

        ws.send_json({"type": "session.consent", "data": {"session_id": session_id, "consented": True}})
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong", limit=80)

        ws.send_json(
            {
                "type": "session.frame",
                "data": {"session_id": session_id, "format": "jpeg", "data_b64": "AAAA"},
            }
        )
        ws.send_json(
            {
                "type": "event",
                "data": {"event_type": "test.marker", "title": "marker", "severity": "info"},
            }
        )
        ws.send_json({"type": "ping"})
        recv_until(ws, "pong", limit=80)

        # Admin/operator dashboards receive the frame.
        frame = recv_until(admin_dash, "session.frame", limit=120)
        assert frame["data"]["session_id"] == session_id

        # The viewer dashboard receives the marker event but never the frame.
        seen_types: list[str] = []
        for _ in range(120):
            message = json.loads(viewer_dash.receive_text())
            seen_types.append(message["type"])
            if (
                message["type"] == "security.event"
                and message["data"].get("event_type") == "test.marker"
            ):
                break
        assert "security.event" in seen_types
        assert "session.frame" not in seen_types
