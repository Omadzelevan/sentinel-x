from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import JSON, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UTCDateTime, enum_column
from app.models.device import Agent
from app.models.enums import RemoteKind, RemoteState


def _uuid() -> str:
    return str(uuid.uuid4())


class RemoteSession(TimestampMixin, Base):
    __tablename__ = "remote_sessions"
    __table_args__ = (Index("ix_remote_sessions_state_started", "state", "started_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[str] = mapped_column(String(36), unique=True, index=True, default=_uuid, nullable=False)
    agent_pk: Mapped[int] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), index=True, nullable=False)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    kind: Mapped[RemoteKind] = mapped_column(enum_column(RemoteKind, 16), nullable=False)
    state: Mapped[RemoteState] = mapped_column(
        enum_column(RemoteState, 24), default=RemoteState.PENDING_CONSENT, nullable=False
    )
    options: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    consented_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    ended_reason: Mapped[str | None] = mapped_column(String(120), nullable=True)

    agent: Mapped[Agent] = relationship()
