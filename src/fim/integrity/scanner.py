"""Filesystem metadata collection with symlink containment checks."""

from __future__ import annotations

import grp
import os
import pwd
import stat
from datetime import datetime, timezone
from pathlib import Path

from fim.models.baseline import FileMetadata, FileType
from fim.utils.paths import FIMPathValidationError, resolve_and_validate


class FIMPathError(FIMPathValidationError):
    """Raised when a path is invalid or escapes its allowed root."""


def _name_for_uid(uid: int) -> str | None:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


def _name_for_gid(gid: int) -> str | None:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return None


def _file_type(mode: int) -> FileType:
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    return "other"


def collect_metadata(path: Path, *, allowed_root: Path | None = None) -> FileMetadata:
    """Collect metadata without following symlinks.

    ``lstat`` is essential here: unlike ``stat``, it describes the link itself,
    allowing a monitor to detect links and record their target without silently
    treating the target as the monitored entry. The path's parent is the default
    allowed root; callers scanning a tree should pass that tree explicitly.
    """

    root = allowed_root if allowed_root is not None else path.expanduser().absolute().parent
    lexical = path.expanduser()
    if not lexical.is_absolute():
        lexical = root / lexical
    try:
        candidate = resolve_and_validate(lexical, [root], preserve_symlink=True)
    except FIMPathValidationError as exc:
        if lexical.is_symlink() and "escapes allowed roots" in str(exc):
            raise FIMPathError(f"Symlink target escapes allowed root: {lexical}") from exc
        if lexical.is_symlink():
            raise FIMPathError(f"Broken or invalid symlink: {lexical}") from exc
        raise FIMPathError(str(exc)) from exc
    try:
        details = os.lstat(candidate)
        is_symlink = stat.S_ISLNK(details.st_mode)
        target = os.readlink(candidate) if is_symlink else None
    except OSError as exc:
        raise FIMPathError(f"Cannot collect metadata for {candidate}: {exc}") from exc

    return FileMetadata(
        path=str(candidate),
        filename=candidate.name,
        extension=candidate.suffix,
        size=details.st_size,
        permissions=oct(stat.S_IMODE(details.st_mode)),
        owner_uid=details.st_uid,
        owner_username=_name_for_uid(details.st_uid),
        group_gid=details.st_gid,
        group_name=_name_for_gid(details.st_gid),
        created_at=datetime.fromtimestamp(details.st_ctime, tz=timezone.utc),
        modified_at=datetime.fromtimestamp(details.st_mtime, tz=timezone.utc),
        is_symlink=is_symlink,
        symlink_target=target,
        file_type=_file_type(details.st_mode),
    )
