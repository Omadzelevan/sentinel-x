from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import forbidden, unauthorized
from app.core.security import decode_token
from app.models import AuthSession, Role, User

bearer_scheme = HTTPBearer(auto_error=False, description="JWT access token from /api/auth/login")


def now_utc() -> datetime:
    return datetime.now(UTC)


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    db: Session = request.app.state.db.session()
    try:
        yield db
    finally:
        db.close()


def get_hub(request: Request):
    return request.app.state.hub


def client_meta(request: Request) -> tuple[str | None, str | None]:
    from app.core.rate_limit import client_ip

    ip = client_ip(request)
    ua = request.headers.get("user-agent")
    return (ip if ip != "unknown" else None), (ua[:512] if ua else None)


@dataclass
class AuthContext:
    user: User
    session: AuthSession
    payload: dict[str, Any]


async def get_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> AuthContext:
    settings: Settings = request.app.state.settings
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized("Missing bearer token")
    payload = decode_token(credentials.credentials, settings, expected_type="access")
    try:
        user_id = int(payload["sub"])
        session_id = int(payload["sid"])
    except (KeyError, TypeError, ValueError):
        raise unauthorized("Malformed token claims") from None

    session = db.get(AuthSession, session_id)
    if session is None or session.user_id != user_id:
        raise unauthorized("Session is no longer valid")
    if session.revoked_at is not None:
        raise unauthorized("Session has been revoked")
    if session.access_expires_at <= now_utc():
        raise unauthorized("Session has expired")

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise unauthorized("Account is disabled")

    request.state.user_id = user.id
    return AuthContext(user=user, session=session, payload=payload)


def require_roles(*roles: Role):
    async def dependency(ctx: AuthContext = Depends(get_auth)) -> AuthContext:
        if ctx.user.role not in roles:
            raise forbidden(
                f"This action requires one of the roles: {', '.join(r.value for r in roles)}"
            )
        return ctx

    return dependency


# Convenience aliases
AnyAuth = Depends(get_auth)
AdminAuth = Depends(require_roles(Role.ADMIN))
OperatorAuth = Depends(require_roles(Role.ADMIN, Role.OPERATOR))
