"""Cryptographic primitives: password hashing, JWT issuing/verification, API keys."""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any, Literal

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import Settings
from app.core.errors import AppError

# OWASP-recommended argon2id parameters (19 MiB, t=2 is the minimum; we use more).
_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16)

_TOKEN_TYPE_ACCESS = "access"
_TOKEN_TYPE_REFRESH = "refresh"

# Small deny-list of trivially guessable passwords. Length + class rules do the rest.
_WEAK_PASSWORDS = frozenset(
    {
        "password1234",
        "password12345",
        "administrator",
        "administrator1",
        "qwertyuiop12",
        "123456789012",
        "sentinelx123",
        "sentinelx2026",
        "letmein12345",
        "welcome12345",
    }
)


# --------------------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return _hasher.hash(secrets.token_urlsafe(24))


def burn_password_check(password: str) -> None:
    """Spend the same time as a real verification (used for unknown usernames)."""
    verify_password(password, _dummy_hash())


def validate_password_strength(password: str, min_length: int = 12) -> None:
    if len(password) < min_length:
        raise AppError(
            422, "weak_password", f"Password must be at least {min_length} characters long"
        )
    if len(password) > 128:
        raise AppError(422, "weak_password", "Password must not exceed 128 characters")
    if password.lower() in _WEAK_PASSWORDS:
        raise AppError(422, "weak_password", "Password is too common; choose a unique passphrase")
    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3 or not any(c.isalpha() for c in password):
        raise AppError(
            422,
            "weak_password",
            "Password must combine at least three of: lowercase, uppercase, digits, symbols",
        )


# --------------------------------------------------------------------------- JWT
def _now() -> datetime:
    return datetime.now(UTC)


def _encode(claims: dict[str, Any], settings: Settings) -> str:
    return jwt.encode(claims, settings.secret_key, algorithm=settings.jwt_algorithm)


def create_access_token(
    *, user_id: int, role: str, session_id: int, settings: Settings, jti: str | None = None
) -> tuple[str, datetime]:
    now = _now()
    expires = now + timedelta(minutes=settings.access_token_ttl_minutes)
    token = _encode(
        {
            "sub": str(user_id),
            "role": role,
            "sid": str(session_id),
            "typ": _TOKEN_TYPE_ACCESS,
            "jti": jti or uuid.uuid4().hex,
            "iat": int(now.timestamp()),
            "exp": int(expires.timestamp()),
        },
        settings,
    )
    return token, expires


def create_refresh_token(
    *, user_id: int, session_id: int, refresh_jti: str, settings: Settings
) -> tuple[str, datetime]:
    now = _now()
    expires = now + timedelta(days=settings.refresh_token_ttl_days)
    token = _encode(
        {
            "sub": str(user_id),
            "sid": str(session_id),
            "typ": _TOKEN_TYPE_REFRESH,
            "jti": refresh_jti,
            "iat": int(now.timestamp()),
            "exp": int(expires.timestamp()),
        },
        settings,
    )
    return token, expires


def decode_token(token: str, settings: Settings, *, expected_type: Literal["access", "refresh"]) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["exp", "iat", "sub", "typ", "jti"]},
        )
    except jwt.ExpiredSignatureError:
        raise AppError(401, "token_expired", "Token has expired") from None
    except jwt.PyJWTError:
        raise AppError(401, "invalid_token", "Token is invalid") from None
    if payload.get("typ") != expected_type:
        raise AppError(401, "invalid_token", "Unexpected token type")
    return payload


# --------------------------------------------------------------------------- API keys
@dataclass(frozen=True)
class GeneratedKey:
    key: str  # full secret, shown to the operator exactly once
    prefix: str  # lookup handle stored in clear text
    key_hash: str  # argon2 hash stored in the database


KEY_PREFIX_LEN = 16  # "sxk_" + 12 hex chars


def generate_api_key() -> GeneratedKey:
    prefix = "sxk_" + secrets.token_hex(6)
    key = f"{prefix}_{secrets.token_urlsafe(32)}"
    return GeneratedKey(key=key, prefix=prefix, key_hash=hash_password(key))


def verify_api_key(key: str, key_hash: str) -> bool:
    return verify_password(key, key_hash)


def mask_key(prefix: str) -> str:
    return f"{prefix}…"


def new_jti() -> str:
    return secrets.token_urlsafe(24)
