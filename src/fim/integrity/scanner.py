"""Filesystem metadata collection with symlink containment checks."""

from __future__ import annotations

import grp
import os
import pwd
import stat
from datetime import datetime, timezone
from pathlib import Path

from fim.models.baseline import FileMetadata, FileType


class FIMPathError(ValueError):
    """Raised when a path is invalid or escapes its allowed root."""


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _validate_path(path: Path, allowed_root: Path) -> Path:
    if "\x00" in os.fspath(path):
        raise FIMPathError("Path contains a null byte")

    root = allowed_root.expanduser().resolve(strict=True)
    lexical_path = path.expanduser()
    if not lexical_path.is_absolute():
        lexical_path = root / lexical_path
    absolute = Path(os.path.abspath(lexical_path))
    if not _is_relative_to(absolute, root):
        raise FIMPathError(f"Path escapes allowed root {root}: {path}")

    if absolute.is_symlink():
        try:
            target = absolute.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise FIMPathError(f"Broken or invalid symlink: {absolute}") from exc
        if not _is_relative_to(target, root):
            raise FIMPathError(f"Symlink target escapes allowed root {root}: {absolute}")
    return absolute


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
    candidate = _validate_path(path, root)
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

