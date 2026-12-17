from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, bearer_scheme, client_meta, get_auth, get_db
from app.core.config import Settings
from app.core.errors import AppError, unauthorized
from app.core.rate_limit import rate_limit
from app.core.security import (
    burn_password_check,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    new_jti,
    password_needs_rehash,
    validate_password_strength,
    verify_password,
)
from app.models import AuditOutcome, AuthSession, Severity, User
from app.models.base import utcnow
from app.schemas.auth import (
    LoginRequest,
    LogoutRequest,
    PasswordChangeRequest,
    RefreshRequest,
    TokenPair,
    TokenUser,
    WsTicket,
)
from app.services import audit
from app.services.events import emit_event

logger = logging.getLogger("sentinel.auth")

router = APIRouter(prefix="/auth", tags=["auth"])

login_limit = rate_limit("auth.login", lambda s: s.login_rate_limit_per_minute, 60)
refresh_limit = rate_limit("auth.refresh", lambda s: s.login_rate_limit_per_minute * 3, 60)


def _now() -> datetime:
    return datetime.now(UTC)


def _issue_session_tokens(
    db: Session,
    settings: Settings,
    user: User,
    *,
    ip: str | None,
    user_agent: str | None,
    rotated_from_id: int | None = None,
) -> tuple[AuthSession, str, str]:
    now = _now()
    session = AuthSession(
        user_id=user.id,
        jti=new_jti(),
        refresh_jti=new_jti(),
        access_expires_at=now + timedelta(minutes=settings.access_token_ttl_minutes),
        refresh_expires_at=now + timedelta(days=settings.refresh_token_ttl_days),
        ip_address=ip,
        user_agent=(user_agent or "")[:512] or None,
        rotated_from_id=rotated_from_id,
    )
    db.add(session)
    db.flush()  # assigns session.id
    access, _ = create_access_token(
        user_id=user.id, role=user.role.value, session_id=session.id, settings=settings
    )
    refresh, _ = create_refresh_token(
        user_id=user.id, session_id=session.id, refresh_jti=session.refresh_jti, settings=settings
    )
    return session, access, refresh


def _token_response(settings: Settings, user: User, access: str, refresh: str) -> TokenPair:
    return TokenPair(
        access_token=access,
        refresh_token=refresh,
        expires_in=settings.access_token_ttl_minutes * 60,
        user=TokenUser.model_validate(user),
    )


def _revoke_all_user_sessions(db: Session, user_id: int, reason: str) -> int:
    result = db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=_now(), revoked_reason=reason)
    )
    return int(result.rowcount or 0)


@router.post("/login", response_model=TokenPair)
async def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(login_limit),
) -> TokenPair:
    settings: Settings = request.app.state.settings
    hub = request.app.state.hub
    ip, user_agent = client_meta(request)
    identifier = payload.username.strip().lower()
    now = _now()

    user = db.scalar(
        select(User).where(
            or_(func.lower(User.username) == identifier, func.lower(User.email) == identifier)
        )
    )

    if user is None:
        burn_password_check(payload.password)  # equalise timing with the known-user path
        audit.record(
            db,
            action="auth.login",
            actor_label=identifier[:64],
            outcome=AuditOutcome.FAILURE,
            ip_address=ip,
            user_agent=user_agent,
            details={"reason": "unknown_user"},
        )
        db.commit()
        raise AppError(401, "invalid_credentials", "Invalid username or password")

    if user.locked_until is not None and user.locked_until > now:
        retry = int((user.locked_until - now).total_seconds())
        audit.record(
            db,
            action="auth.login",
            actor=user,
            outcome=AuditOutcome.DENIED,
            ip_address=ip,
            user_agent=user_agent,
            details={"reason": "account_locked"},
        )
        db.commit()
        raise AppError(
            423,
            "account_locked",
            "Account is temporarily locked after repeated failed logins",
            details={"retry_after_seconds": retry},
            headers={"Retry-After": str(retry)},
        )

    if not user.is_active:
        audit.record(
            db,
            action="auth.login",
            actor=user,
            outcome=AuditOutcome.DENIED,
            ip_address=ip,
            user_agent=user_agent,
            details={"reason": "account_disabled"},
        )
        db.commit()
        raise AppError(403, "account_disabled", "This account has been disabled")

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_count += 1
        locked_now = False
        if user.failed_login_count >= settings.login_max_attempts:
            user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
            user.failed_login_count = 0
            locked_now = True
        audit.record(
            db,
            action="auth.login",
            actor=user,
            outcome=AuditOutcome.FAILURE,
            ip_address=ip,
            user_agent=user_agent,
            details={"reason": "wrong_password", "locked": locked_now},
        )
        db.commit()
        if locked_now:
            await emit_event(
                db,
                hub,
                event_type="auth.account_locked",
                severity=Severity.HIGH,
                source="backend",
                title=f"Account '{user.username}' locked after repeated failed logins",
                description=f"Locked for {settings.login_lockout_minutes} minutes from {ip or 'unknown IP'}",
                data={"username": user.username, "ip": ip},
                commit=True,
            )
        raise AppError(401, "invalid_credentials", "Invalid username or password")

    # Success
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = utcnow()
    session, access, refresh = _issue_session_tokens(
        db, settings, user, ip=ip, user_agent=user_agent
    )
    audit.record(
        db,
        action="auth.login",
        actor=user,
        outcome=AuditOutcome.SUCCESS,
        ip_address=ip,
        user_agent=user_agent,
        details={"session_id": session.id},
    )
    db.commit()
    db.refresh(user)
    return _token_response(settings, user, access, refresh)


@router.post("/refresh", response_model=TokenPair)
async def refresh(
    payload: RefreshRequest,
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(refresh_limit),
) -> TokenPair:
    settings: Settings = request.app.state.settings
    hub = request.app.state.hub
    ip, user_agent = client_meta(request)
    claims = decode_token(payload.refresh_token, settings, expected_type="refresh")
    try:
        user_id = int(claims["sub"])
    except (KeyError, TypeError, ValueError):
        raise unauthorized("Malformed refresh token") from None

    session = db.scalar(select(AuthSession).where(AuthSession.refresh_jti == claims["jti"]))
    if session is None or session.user_id != user_id:
        raise AppError(401, "invalid_refresh_token", "Refresh token is not recognised")

    now = _now()
    if session.revoked_at is not None:
        # A rotated/revoked refresh token was replayed. Treat as theft: kill the lineage.
        revoked = _revoke_all_user_sessions(db, user_id, "refresh_reuse_detected")
        audit.record(
            db,
            action="auth.refresh_reuse",
            actor_label=str(user_id),
            outcome=AuditOutcome.DENIED,
            ip_address=ip,
            user_agent=user_agent,
            details={"session_id": session.id, "revoked_sessions": revoked},
        )
        db.commit()
        await emit_event(
            db,
            hub,
            event_type="auth.refresh_reuse",
            severity=Severity.HIGH,
            source="backend",
            title="Refresh token reuse detected - all sessions revoked",
            description=f"Possible token theft from {ip or 'unknown IP'}",
            data={"user_id": user_id, "revoked_sessions": revoked},
            commit=True,
        )
        raise AppError(
            401, "refresh_token_reused", "Refresh token reuse detected. All sessions were revoked."
        )

    if session.refresh_expires_at <= now:
        raise AppError(401, "refresh_expired", "Refresh token has expired; sign in again")

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise unauthorized("Account is disabled")

    session.revoked_at = now
    session.revoked_reason = "rotated"
    new_session, access, refresh_token = _issue_session_tokens(
        db, settings, user, ip=ip, user_agent=user_agent, rotated_from_id=session.id
    )
    audit.record(
        db,
        action="auth.refresh",
        actor=user,
        outcome=AuditOutcome.SUCCESS,
        ip_address=ip,
        user_agent=user_agent,
        details={"session_id": new_session.id, "rotated_from": session.id},
    )
    db.commit()
    return _token_response(settings, user, access, refresh_token)


@router.post("/logout")
async def logout(
    request: Request,
    payload: LogoutRequest | None = None,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> dict:
    """Revoke the calling session.

    Works with a valid access token, a refresh token in the body, or both. It
    stays successful (and idempotent) when the access token has already expired
    so the browser can always revoke its refresh token on sign-out.
    """
    settings: Settings = request.app.state.settings
    ip, user_agent = client_meta(request)
    now = _now()
    revoked_ids: list[int] = []
    actor: User | None = None

    if credentials is not None and credentials.scheme.lower() == "bearer":
        try:
            claims = decode_token(credentials.credentials, settings, expected_type="access")
            session_id = int(claims["sid"])
            user_id = int(claims["sub"])
            session = db.get(AuthSession, session_id)
            if session is not None and session.user_id == user_id:
                if session.revoked_at is None:
                    session.revoked_at = now
                    session.revoked_reason = "logout"
                    revoked_ids.append(session.id)
                actor = db.get(User, user_id)
        except (AppError, KeyError, TypeError, ValueError):
            pass  # expired or malformed access token: fall through to the refresh token

    if payload is not None and payload.refresh_token:
        try:
            claims = decode_token(payload.refresh_token, settings, expected_type="refresh")
            other = db.scalar(select(AuthSession).where(AuthSession.refresh_jti == claims["jti"]))
            if other is not None and other.revoked_at is None:
                other.revoked_at = now
                other.revoked_reason = "logout"
                revoked_ids.append(other.id)
                if actor is None:
                    actor = db.get(User, other.user_id)
        except (AppError, KeyError, TypeError, ValueError):
            pass  # an invalid companion token must not block logout

    audit.record(
        db,
        action="auth.logout",
        actor=actor,
        actor_label=actor.username if actor else "anonymous",
        outcome=AuditOutcome.SUCCESS,
        ip_address=ip,
        user_agent=user_agent,
        details={"session_ids": revoked_ids},
    )
    db.commit()
    return {"ok": True}


@router.get("/me", response_model=TokenUser)
async def me(ctx: AuthContext = Depends(get_auth)) -> TokenUser:
    return TokenUser.model_validate(ctx.user)


@router.post("/password", response_model=TokenPair)
async def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    ctx: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
) -> TokenPair:
    settings: Settings = request.app.state.settings
    ip, user_agent = client_meta(request)

    if not verify_password(payload.current_password, ctx.user.password_hash):
        audit.record(
            db,
            action="auth.password_change",
            actor=ctx.user,
            outcome=AuditOutcome.FAILURE,
            ip_address=ip,
            user_agent=user_agent,
            details={"reason": "wrong_current_password"},
        )
        db.commit()
        raise AppError(400, "invalid_current_password", "Current password is incorrect")

    validate_password_strength(payload.new_password, settings.password_min_length)
    if payload.new_password == payload.current_password:
        raise AppError(422, "weak_password", "New password must differ from the current one")

    ctx.user.password_hash = hash_password(payload.new_password)
    # Revoke every other session; keep the caller signed in with fresh tokens.
    db.execute(
        update(AuthSession)
        .where(
            AuthSession.user_id == ctx.user.id,
            AuthSession.id != ctx.session.id,
            AuthSession.revoked_at.is_(None),
        )
        .values(revoked_at=_now(), revoked_reason="password_changed")
    )
    ctx.session.revoked_at = _now()
    ctx.session.revoked_reason = "password_changed"
    db.flush()
    new_session, access, refresh_token = _issue_session_tokens(
        db, settings, ctx.user, ip=ip, user_agent=user_agent, rotated_from_id=ctx.session.id
    )
    audit.record(
        db,
        action="auth.password_change",
        actor=ctx.user,
        outcome=AuditOutcome.SUCCESS,
        ip_address=ip,
        user_agent=user_agent,
        details={"session_id": new_session.id},
    )
    db.commit()
    return _token_response(settings, ctx.user, access, refresh_token)


@router.post("/ws-ticket", response_model=WsTicket)
async def ws_ticket(request: Request, ctx: AuthContext = Depends(get_auth)) -> WsTicket:
    store = request.app.state.ws_tickets
    ticket = store.issue(ctx.user.id, ctx.session.id)
    return WsTicket(ticket=ticket, expires_in=store.ttl, url=f"/ws/dashboard?ticket={ticket}")
