"""Compare current filesystem state with the trusted baseline."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel
from sqlmodel import Session, select

from fim.config import FimConfig
from fim.integrity.hasher import FIMHashingError, compute_sha256
from fim.integrity.scanner import FIMPathError, collect_metadata
from fim.models.baseline import BaselineFile, FileMetadata
from fim.models.event import ChangeType, Event
from fim.utils.paths import resolve_and_validate


class ComparisonResult(BaseModel):
    """Events and timing information for one comparison run."""

    scan_id: str
    events: list[Event]
    duration: float
    files_checked: int

    @property
    def counts(self) -> dict[str, int]:
        return dict(Counter(event.change_type for event in self.events))


def _excluded(path: Path, root: Path, patterns: list[str]) -> bool:
    relative = path.relative_to(root).as_posix()
    return any(
        path.match(pattern)
        or fnmatch.fnmatch(relative, pattern)
        or fnmatch.fnmatch(path.name, pattern)
        for pattern in patterns
    )


def _timestamp_equal(previous: datetime, current: datetime) -> bool:
    # SQLite stores microseconds while filesystems may expose nanoseconds.
    if previous.tzinfo is None:
        previous = previous.replace(tzinfo=timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return abs(previous.timestamp() - current.timestamp()) < 1e-5


def _current_entries(root: Path, config: FimConfig) -> dict[str, FileMetadata]:
    entries: dict[str, FileMetadata] = {}
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(directory)
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not (current / name).is_symlink()
            and not _excluded(current / name, root, config.exclude_patterns)
        )
        for filename in sorted(filenames):
            candidate = current / filename
            if _excluded(candidate, root, config.exclude_patterns):
                continue
            try:
                metadata = collect_metadata(candidate, allowed_root=root)
            except FIMPathError:
                continue
            if metadata.file_type in {"file", "symlink"}:
                entries[metadata.path] = metadata
    return entries


def _event(
    scan_id: str,
    path: str,
    change_type: ChangeType,
    *,
    previous_hash: str | None = None,
    current_hash: str | None = None,
    previous_value: str | None = None,
    current_value: str | None = None,
) -> Event:
    return Event(
        scan_id=scan_id,
        file_path=path,
        change_type=change_type.value,
        previous_hash=previous_hash,
        current_hash=current_hash,
        previous_value=previous_value,
        current_value=current_value,
    )


def _hash_current(metadata: FileMetadata, config: FimConfig) -> str | None:
    if metadata.is_symlink:
        return hashlib.sha256((metadata.symlink_target or "").encode()).hexdigest()
    if metadata.size > config.max_file_size_bytes:
        return None
    try:
        return compute_sha256(metadata.path, max_file_size_bytes=config.max_file_size_bytes)
    except FIMHashingError:
        return None


def compare_to_baseline(root_path: Path, config: FimConfig, session: Session) -> ComparisonResult:
    """Diff a tree against baseline rows and persist classified events.

    Regular files with unchanged size and modification time take the fast path
    and are not re-hashed. Any size or timestamp difference triggers SHA-256,
    which remains the source of truth for content modification.
    """

    started = time.perf_counter()
    root_candidate = root_path.expanduser().absolute()
    root = resolve_and_validate(root_candidate, [root_candidate])
    if not root.is_dir():
        raise ValueError(f"Scan root is not a directory: {root}")
    scan_id = str(uuid.uuid4())
    baseline = {
        row.path: row
        for row in session.exec(select(BaselineFile)).all()
        if Path(row.path).is_relative_to(root)
    }
    current = _current_entries(root, config)
    events: list[Event] = []

    for path in sorted(baseline.keys() - current.keys()):
        row = baseline[path]
        events.append(
            _event(
                scan_id,
                path,
                ChangeType.MISSING,
                previous_hash=row.sha256,
                previous_value="present",
                current_value="missing",
            )
        )

    for path in sorted(current.keys() - baseline.keys()):
        metadata = current[path]
        events.append(
            _event(
                scan_id,
                path,
                ChangeType.NEW,
                current_hash=_hash_current(metadata, config),
                current_value=metadata.model_dump_json(),
            )
        )

    for path in sorted(current.keys() & baseline.keys()):
        metadata = current[path]
        row = baseline[path]
        if metadata.is_symlink or row.is_symlink:
            if metadata.symlink_target != row.symlink_target:
                events.append(
                    _event(
                        scan_id,
                        path,
                        ChangeType.SYMLINK_CHANGED,
                        previous_hash=row.sha256,
                        current_hash=_hash_current(metadata, config),
                        previous_value=row.symlink_target,
                        current_value=metadata.symlink_target,
                    )
                )
            continue

        timestamp_changed = not _timestamp_equal(row.modified_at, metadata.modified_at)
        size_changed = row.size != metadata.size
        current_hash: str | None = row.sha256
        content_changed = False
        if size_changed or timestamp_changed:
            current_hash = _hash_current(metadata, config)
            content_changed = current_hash is not None and current_hash != row.sha256
        if content_changed:
            events.append(
                _event(
                    scan_id,
                    path,
                    ChangeType.MODIFIED,
                    previous_hash=row.sha256,
                    current_hash=current_hash,
                    previous_value=str(row.size),
                    current_value=str(metadata.size),
                )
            )
        if metadata.permissions != row.permissions:
            events.append(
                _event(
                    scan_id,
                    path,
                    ChangeType.PERMISSIONS_CHANGED,
                    previous_hash=row.sha256,
                    current_hash=current_hash,
                    previous_value=row.permissions,
                    current_value=metadata.permissions,
                )
            )
        owner = metadata.owner_username or str(metadata.owner_uid)
        group = metadata.group_name or str(metadata.group_gid)
        if owner != row.owner or group != row.group:
            events.append(
                _event(
                    scan_id,
                    path,
                    ChangeType.OWNERSHIP_CHANGED,
                    previous_hash=row.sha256,
                    current_hash=current_hash,
                    previous_value=f"{row.owner}:{row.group}",
                    current_value=f"{owner}:{group}",
                )
            )
        if timestamp_changed and not content_changed:
            events.append(
                _event(
                    scan_id,
                    path,
                    ChangeType.TIMESTAMP_CHANGED,
                    previous_hash=row.sha256,
                    current_hash=current_hash,
                    previous_value=row.modified_at.isoformat(),
                    current_value=metadata.modified_at.isoformat(),
                )
            )

    session.add_all(events)
    session.flush()
    # Keep the returned result usable after callers commit/close the session.
    for persisted_event in events:
        session.expunge(persisted_event)
    return ComparisonResult(
        scan_id=scan_id,
        events=events,
        duration=time.perf_counter() - started,
        files_checked=len(current),
    )
