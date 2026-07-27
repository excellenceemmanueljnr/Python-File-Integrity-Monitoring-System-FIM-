"""Models for filesystem metadata and future baseline records."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict
from sqlmodel import Field, SQLModel

FileType = Literal["file", "dir", "symlink", "other"]


class FileMetadata(BaseModel):
    """A JSON-serializable snapshot of one filesystem entry."""

    model_config = ConfigDict(frozen=True)

    path: str
    filename: str
    extension: str
    size: int
    permissions: str
    owner_uid: int
    owner_username: str | None
    group_gid: int
    group_name: str | None
    created_at: datetime
    modified_at: datetime
    is_symlink: bool
    symlink_target: str | None
    file_type: FileType

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of this metadata."""

        return self.model_dump(mode="json")


class BaselineFile(SQLModel, table=True):
    """A persisted trusted snapshot of one regular file."""

    id: int | None = Field(default=None, primary_key=True)
    path: str = Field(index=True, unique=True)
    filename: str
    extension: str
    size: int
    sha256: str
    sha512: str | None = None
    permissions: str
    owner: str
    group: str
    created_at: datetime
    modified_at: datetime
    file_type: str
    is_symlink: bool = False
    symlink_target: str | None = None
    added_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    baseline_version: int = Field(default=1, index=True)


class BaselineSummary(BaseModel):
    """Statistics returned after a baseline capture."""

    total_files: int
    total_size: int
    skipped_files: int
    duration: float
    database_path: Path
