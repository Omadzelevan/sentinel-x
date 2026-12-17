from __future__ import annotations

from pydantic import Field, field_validator

from app.models.enums import Role
from app.schemas.common import APIModel, ORMModel, UTCDateTime


class LoginRequest(APIModel):
    username: str = Field(min_length=1, max_length=255, description="Username or email")
    password: str = Field(min_length=1, max_length=128)

    @field_validator("username")
    @classmethod
    def _strip(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("username must not be blank")
        return value


class TokenUser(ORMModel):
    id: int
    username: str
    email: str
    role: Role
    is_active: bool
    created_at: UTCDateTime
    last_login_at: UTCDateTime | None = None


class TokenPair(APIModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: TokenUser


class RefreshRequest(APIModel):
    refresh_token: str = Field(min_length=20)


class LogoutRequest(APIModel):
    refresh_token: str | None = Field(default=None, description="Optional: also revoke this lineage")


class PasswordChangeRequest(APIModel):
    current_password: str = Field(min_length=1, max_length=128)
    # Policy (length, classes, deny-list) is enforced by validate_password_strength
    # so every weak password yields the same 'weak_password' error code.
    new_password: str = Field(min_length=1, max_length=128)


class WsTicket(APIModel):
    ticket: str
    expires_in: int
    url: str
