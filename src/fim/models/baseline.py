"""Models for filesystem metadata and future baseline records."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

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

