from __future__ import annotations

from tests.conftest import (
    ADMIN_PASSWORD,
    ADMIN_USERNAME,
    OPERATOR_PASSWORD,
    OPERATOR_USERNAME,
    auth,
    login,
)


def test_login_returns_tokens_and_safe_user(client):
    response = client.post(
        "/api/auth/login", json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"] and body["refresh_token"]
    assert body["expires_in"] == 15 * 60
    assert body["user"]["username"] == "admin"
    assert body["user"]["role"] == "admin"
    assert "password_hash" not in body["user"]
    assert "password" not in response.text.lower().replace("password_hash", "")


def test_login_accepts_email(client):
    response = client.post(
        "/api/auth/login", json={"username": "admin@sentinel.test", "password": ADMIN_PASSWORD}
    )
    assert response.status_code == 200


def test_login_rejects_wrong_password_with_generic_error(client):
    response = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
    assert response.status_code == 401
    error = response.json()["error"]
    assert error["code"] == "invalid_credentials"
    assert error["message"] == "Invalid username or password"
    assert "request_id" in error


def test_login_unknown_user_same_error(client):
    response = client.post("/api/auth/login", json={"username": "nobody", "password": "whatever-123"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_credentials"


def test_login_validation_error_shape(client):
    response = client.post("/api/auth/login", json={"username": "", "password": ""})
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert any(item["field"] == "username" for item in error["details"])


def test_me_requires_valid_bearer_token(client, admin_headers):
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers=auth("not-a-jwt")).status_code == 401
    response = client.get("/api/auth/me", headers=admin_headers)
    assert response.status_code == 200
    assert response.json()["username"] == "admin"


def test_refresh_rotates_and_detects_reuse(client):
    tokens = login(client, ADMIN_USERNAME, ADMIN_PASSWORD)
    old_access, old_refresh = tokens["access_token"], tokens["refresh_token"]

    rotated = client.post("/api/auth/refresh", json={"refresh_token": old_refresh})
    assert rotated.status_code == 200
    new_tokens = rotated.json()
    assert new_tokens["refresh_token"] != old_refresh
    assert new_tokens["access_token"] != old_access

    # Rotation immediately revokes the previous access token.
    assert client.get("/api/auth/me", headers=auth(old_access)).status_code == 401
    assert client.get("/api/auth/me", headers=auth(new_tokens["access_token"])).status_code == 200

    # Replaying the rotated refresh token is treated as theft: lineage revoked.
    replay = client.post("/api/auth/refresh", json={"refresh_token": old_refresh})
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "refresh_token_reused"
    assert client.get("/api/auth/me", headers=auth(new_tokens["access_token"])).status_code == 401
    assert client.post("/api/auth/refresh", json={"refresh_token": new_tokens["refresh_token"]}).status_code == 401


def test_refresh_rejects_garbage_and_access_tokens(client, admin_tokens):
    assert client.post("/api/auth/refresh", json={"refresh_token": "x" * 40}).status_code == 401
    # An access token is not a refresh token.
    response = client.post(
        "/api/auth/refresh", json={"refresh_token": admin_tokens["access_token"]}
    )
    assert response.status_code == 401


def test_logout_revokes_session(client):
    tokens = login(client, ADMIN_USERNAME, ADMIN_PASSWORD)
    headers = auth(tokens["access_token"])
    assert client.post("/api/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/auth/me", headers=headers).status_code == 401
    # Refresh token of the logged-out session is dead too.
    response = client.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert response.status_code == 401


def test_logout_with_refresh_token_only_revokes_session(client):
    """Sign-out still works when the access token is missing/expired and only the
    refresh token is presented (e.g. after the 15 minute access lifetime)."""
    tokens = login(client, ADMIN_USERNAME, ADMIN_PASSWORD)
    stale_header = auth("expired.or.garbage-token")
    response = client.post(
        "/api/auth/logout",
        json={"refresh_token": tokens["refresh_token"]},
        headers=stale_header,
    )
    assert response.status_code == 200
    assert client.get("/api/auth/me", headers=auth(tokens["access_token"])).status_code == 401
    assert client.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401
    # Repeating the call is idempotent, and garbage tokens are ignored.
    assert client.post("/api/auth/logout", json={"refresh_token": tokens["refresh_token"]}).status_code == 200
    assert client.post("/api/auth/logout", json={"refresh_token": "garbage"}).status_code == 200


def test_lockout_after_repeated_failures(client, operator_user, admin_headers):
    for _ in range(5):
        response = client.post(
            "/api/auth/login", json={"username": OPERATOR_USERNAME, "password": "bad-password"}
        )
        assert response.status_code == 401

    locked = client.post(
        "/api/auth/login", json={"username": OPERATOR_USERNAME, "password": OPERATOR_PASSWORD}
    )
    assert locked.status_code == 423
    error = locked.json()["error"]
    assert error["code"] == "account_locked"
    assert error["details"]["retry_after_seconds"] > 0
    assert int(locked.headers["Retry-After"]) > 0

    events = client.get(
        "/api/security/events", params={"event_type": "auth.account_locked"}, headers=admin_headers
    ).json()
    assert events["total"] == 1
    assert events["items"][0]["severity"] == "high"


def test_successful_login_resets_failure_counter(client, operator_user):
    for _ in range(3):
        client.post("/api/auth/login", json={"username": OPERATOR_USERNAME, "password": "nope-nope"})
    tokens = login(client, OPERATOR_USERNAME, OPERATOR_PASSWORD)
    assert tokens["user"]["username"] == OPERATOR_USERNAME
    # Counter was reset: four more failures do not lock the account yet.
    for _ in range(4):
        response = client.post(
            "/api/auth/login", json={"username": OPERATOR_USERNAME, "password": "nope-nope"}
        )
        assert response.status_code == 401
    assert login(client, OPERATOR_USERNAME, OPERATOR_PASSWORD)["user"]["role"] == "operator"


def test_password_change_rotates_and_revokes_other_sessions(client, operator_user):
    first = login(client, OPERATOR_USERNAME, OPERATOR_PASSWORD)
    second = login(client, OPERATOR_USERNAME, OPERATOR_PASSWORD)

    weak = client.post(
        "/api/auth/password",
        json={"current_password": OPERATOR_PASSWORD, "new_password": "short"},
        headers=auth(first["access_token"]),
    )
    assert weak.status_code == 422
    assert weak.json()["error"]["code"] == "weak_password"

    wrong_current = client.post(
        "/api/auth/password",
        json={"current_password": "not-it", "new_password": "BrandNew!Passw0rd"},
        headers=auth(first["access_token"]),
    )
    assert wrong_current.status_code == 400

    changed = client.post(
        "/api/auth/password",
        json={"current_password": OPERATOR_PASSWORD, "new_password": "BrandNew!Passw0rd"},
        headers=auth(first["access_token"]),
    )
    assert changed.status_code == 200
    fresh = changed.json()
    assert client.get("/api/auth/me", headers=auth(fresh["access_token"])).status_code == 200
    assert client.get("/api/auth/me", headers=auth(first["access_token"])).status_code == 401
    assert client.get("/api/auth/me", headers=auth(second["access_token"])).status_code == 401
    login(client, OPERATOR_USERNAME, "BrandNew!Passw0rd")


def test_ws_ticket_issues_unique_tickets(client, admin_headers):
    first = client.post("/api/auth/ws-ticket", headers=admin_headers)
    second = client.post("/api/auth/ws-ticket", headers=admin_headers)
    assert first.status_code == 200
    assert first.json()["url"].startswith("/ws/dashboard?ticket=")
    assert first.json()["ticket"] != second.json()["ticket"]
    assert client.post("/api/auth/ws-ticket").status_code == 401
