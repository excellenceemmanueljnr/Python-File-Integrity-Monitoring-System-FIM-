"""Streaming cryptographic file hashing.

SHA-256 is the default because it provides strong collision resistance with
wide interoperability and lower cost than SHA-512 on many systems. SHA-512 is
offered for policies that require a larger digest or favor 64-bit performance.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO, Protocol

MAX_FILE_SIZE_BYTES = 500 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 65_536


class FIMHashingError(Exception):
    """Raised when a filesystem entry cannot be safely hashed."""


class _Digest(Protocol):
    def update(self, data: bytes) -> None: ...

    def hexdigest(self) -> str: ...


def _hash_file(
    path: str | os.PathLike[str],
    factory: Callable[[], _Digest],
    *,
    chunk_size: int,
    max_file_size_bytes: int,
) -> str:
    candidate = Path(path)
    if chunk_size <= 0:
        raise FIMHashingError("chunk_size must be greater than zero")
    if max_file_size_bytes < 0:
        raise FIMHashingError("max_file_size_bytes cannot be negative")

    try:
        if candidate.is_symlink():
            if not candidate.exists():
                raise FIMHashingError(f"Cannot hash broken symlink: {candidate}")
            raise FIMHashingError(f"Refusing to follow symlink while hashing: {candidate}")

        stat_result = candidate.stat()
        if not candidate.is_file():
            raise FIMHashingError(f"Path is not a regular file: {candidate}")
        if stat_result.st_size > max_file_size_bytes:
            raise FIMHashingError(
                f"File exceeds maximum size of {max_file_size_bytes} bytes: {candidate}"
            )

        digest = factory()
        with candidate.open("rb") as stream:
            _update_digest(stream, digest, chunk_size, max_file_size_bytes, candidate)
        return digest.hexdigest()
    except FIMHashingError:
        raise
    except (OSError, ValueError) as exc:
        raise FIMHashingError(f"Failed to hash {candidate}: {exc}") from exc


def _update_digest(
    stream: BinaryIO,
    digest: _Digest,
    chunk_size: int,
    max_file_size_bytes: int,
    path: Path,
) -> None:
    bytes_read = 0
    while chunk := stream.read(chunk_size):
        bytes_read += len(chunk)
        if bytes_read > max_file_size_bytes:
            raise FIMHashingError(f"File grew beyond maximum size while hashing: {path}")
        digest.update(chunk)


def compute_sha256(
    path: str | os.PathLike[str],
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    *,
    max_file_size_bytes: int = MAX_FILE_SIZE_BYTES,
) -> str:
    """Return a SHA-256 digest while reading at most ``chunk_size`` bytes at once."""

    return _hash_file(
        path,
        hashlib.sha256,
        chunk_size=chunk_size,
        max_file_size_bytes=max_file_size_bytes,
    )


def compute_sha512(
    path: str | os.PathLike[str],
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    *,
    max_file_size_bytes: int = MAX_FILE_SIZE_BYTES,
) -> str:
    """Return a SHA-512 digest while reading at most ``chunk_size`` bytes at once."""

    return _hash_file(
        path,
        hashlib.sha512,
        chunk_size=chunk_size,
        max_file_size_bytes=max_file_size_bytes,
    )
