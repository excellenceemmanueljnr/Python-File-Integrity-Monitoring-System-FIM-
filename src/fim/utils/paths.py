"""Centralized path validation and containment."""

from __future__ import annotations

import os
from pathlib import Path


class FIMPathValidationError(ValueError):
    """Raised when a path is malformed or leaves its trust boundary."""


def _valid_text(path: Path) -> None:
    text = os.fspath(path)
    if "\x00" in text:
        raise FIMPathValidationError("Path contains a null byte")
    if any(ord(character) < 32 for character in text):
        raise FIMPathValidationError("Path contains invalid control characters")


def resolve_and_validate(
    path: Path,
    allowed_roots: list[Path],
    *,
    preserve_symlink: bool = False,
) -> Path:
    """Resolve traversal/symlinks and require containment in an allowed root.

    ``preserve_symlink`` validates the resolved target but returns the link's
    lexical path so callers can safely use ``lstat`` on the link itself.
    """

    _valid_text(path)
    if not allowed_roots:
        raise FIMPathValidationError("At least one allowed root is required")
    roots = [root.expanduser().resolve(strict=True) for root in allowed_roots]
    lexical = Path(os.path.abspath(path.expanduser()))
    try:
        resolved = lexical.resolve(strict=False)
    except RuntimeError as exc:
        raise FIMPathValidationError(f"Path cannot be safely resolved: {path}") from exc
    if not any(resolved.is_relative_to(root) for root in roots):
        raise FIMPathValidationError(f"Path escapes allowed roots: {path}")
    if not resolved.exists():
        raise FIMPathValidationError(f"Path cannot be safely resolved: {path}")
    return lexical if preserve_symlink and lexical.is_symlink() else resolved
