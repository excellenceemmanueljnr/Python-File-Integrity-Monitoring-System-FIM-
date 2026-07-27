"""Audit records for security-sensitive FIM operations."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlmodel import Field, SQLModel


class AuditLog(SQLModel, table=True):
    """An immutable-intent record of a baseline or alert operation."""

    id: int | None = Field(default=None, primary_key=True)
    action: str = Field(index=True)
    reason: str
    actor: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), index=True)

