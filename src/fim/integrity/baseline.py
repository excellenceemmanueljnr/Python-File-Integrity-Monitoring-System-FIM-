"""Trusted baseline creation and replacement."""

from __future__ import annotations

import fnmatch
import getpass
import hashlib
import os
import time
from pathlib import Path

from sqlmodel import Session, delete, func, select

from fim.config import FimConfig
from fim.integrity.hasher import FIMHashingError, compute_sha256, compute_sha512
from fim.integrity.scanner import FIMPathError, collect_metadata
from fim.models.baseline import BaselineFile, BaselineSummary
from fim.models.event import AuditLog
from fim.storage.database import session_scope
from fim.utils.paths import FIMPathValidationError, resolve_and_validate


class FIMBaselineError(ValueError):
    """Raised when a baseline operation is invalid."""


def _is_excluded(path: Path, root: Path, patterns: list[str]) -> bool:
    relative = path.relative_to(root).as_posix()
    return any(
        path.match(pattern)
        or fnmatch.fnmatch(relative, pattern)
        or fnmatch.fnmatch(path.name, pattern)
        for pattern in patterns
    )


def _next_version(session: Session) -> int:
    current = session.exec(select(func.max(BaselineFile.baseline_version))).one()
    return int(current or 0) + 1


def _capture(root_path: Path, config: FimConfig, session: Session) -> BaselineSummary:
    started = time.perf_counter()
    try:
        candidate = root_path.expanduser().absolute()
        root = resolve_and_validate(candidate, [candidate])
    except (OSError, FIMPathValidationError) as exc:
        raise FIMBaselineError(f"Cannot scan root {root_path}: {exc}") from exc
    if not root.is_dir():
        raise FIMBaselineError(f"Baseline root is not a directory: {root}")

    version = _next_version(session)
    rows: list[BaselineFile] = []
    total_size = 0
    skipped = 0

    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(directory)
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not (current / name).is_symlink()
            and not _is_excluded(current / name, root, config.exclude_patterns)
        )
        for filename in sorted(filenames):
            candidate = current / filename
            if _is_excluded(candidate, root, config.exclude_patterns):
                skipped += 1
                continue
            try:
                metadata = collect_metadata(candidate, allowed_root=root)
                if metadata.file_type not in {"file", "symlink"}:
                    skipped += 1
                    continue
                if metadata.size > config.max_file_size_bytes:
                    skipped += 1
                    continue
                if metadata.is_symlink:
                    target_bytes = (metadata.symlink_target or "").encode()
                    sha256 = hashlib.sha256(target_bytes).hexdigest()
                    sha512 = (
                        hashlib.sha512(target_bytes).hexdigest()
                        if "sha512" in config.hash_algorithms
                        else None
                    )
                else:
                    sha256 = compute_sha256(
                        candidate, max_file_size_bytes=config.max_file_size_bytes
                    )
                    sha512 = (
                        compute_sha512(candidate, max_file_size_bytes=config.max_file_size_bytes)
                        if "sha512" in config.hash_algorithms
                        else None
                    )
            except (FIMHashingError, FIMPathError, OSError):
                skipped += 1
                continue

            rows.append(
                BaselineFile(
                    path=metadata.path,
                    filename=metadata.filename,
                    extension=metadata.extension,
                    size=metadata.size,
                    sha256=sha256,
                    sha512=sha512,
                    permissions=metadata.permissions,
                    owner=metadata.owner_username or str(metadata.owner_uid),
                    group=metadata.group_name or str(metadata.group_gid),
                    created_at=metadata.created_at,
                    modified_at=metadata.modified_at,
                    file_type=metadata.file_type,
                    is_symlink=metadata.is_symlink,
                    symlink_target=metadata.symlink_target,
                    baseline_version=version,
                )
            )
            total_size += metadata.size

    session.exec(delete(BaselineFile))
    session.add_all(rows)
    session.flush()
    return BaselineSummary(
        total_files=len(rows),
        total_size=total_size,
        skipped_files=skipped,
        duration=time.perf_counter() - started,
        database_path=config.database_path.expanduser().absolute(),
    )


def create_baseline(root_path: Path, config: FimConfig) -> BaselineSummary:
    """Create or replace the trusted snapshot."""

    with session_scope(config.database_path) as session:
        return _capture(root_path, config, session)


def update_baseline(root_path: Path, reason: str, config: FimConfig) -> BaselineSummary:
    """Replace the trusted snapshot and audit the required justification."""

    normalized_reason = reason.strip()
    if not normalized_reason:
        raise FIMBaselineError("A non-empty reason is required to update the baseline")
    with session_scope(config.database_path) as session:
        summary = _capture(root_path, config, session)
        session.add(
            AuditLog(
                action="baseline.update",
                reason=normalized_reason,
                actor=getpass.getuser(),
            )
        )
        return summary
