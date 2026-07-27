"""Audit records for security-sensitive FIM operations."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from sqlmodel import Field, SQLModel


class ChangeType(str, Enum):
    NEW = "NEW"
    MISSING = "MISSING"
    MODIFIED = "MODIFIED"
    PERMISSIONS_CHANGED = "PERMISSIONS_CHANGED"
    OWNERSHIP_CHANGED = "OWNERSHIP_CHANGED"
    TIMESTAMP_CHANGED = "TIMESTAMP_CHANGED"
    SYMLINK_CHANGED = "SYMLINK_CHANGED"


class Event(SQLModel, table=True):
    """One filesystem difference found during an integrity scan."""

    id: int | None = Field(default=None, primary_key=True)
    scan_id: str = Field(index=True)
    file_path: str = Field(index=True)
    change_type: str = Field(index=True)
    previous_hash: str | None = None
    current_hash: str | None = None
    previous_value: str | None = None
    current_value: str | None = None
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), index=True)


class AuditLog(SQLModel, table=True):
    """An immutable-intent record of a baseline or alert operation."""

    id: int | None = Field(default=None, primary_key=True)
    action: str = Field(index=True)
    reason: str
    actor: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), index=True)
