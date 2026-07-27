from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from fim.integrity.hasher import FIMHashingError, compute_sha256, compute_sha512


def test_known_hashes(tmp_path: Path) -> None:
    target = tmp_path / "known.txt"
    target.write_bytes(b"hello world")

    assert compute_sha256(target) == hashlib.sha256(b"hello world").hexdigest()
    assert compute_sha512(target) == hashlib.sha512(b"hello world").hexdigest()


def test_large_file_is_hashed_in_chunks(tmp_path: Path) -> None:
    target = tmp_path / "large.bin"
    content = (b"chunk boundary test" * 8192) + b"tail"
    target.write_bytes(content)

    assert compute_sha256(target, chunk_size=127) == hashlib.sha256(content).hexdigest()


def test_oversized_file_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "too-large.bin"
    target.write_bytes(b"12345")

    with pytest.raises(FIMHashingError, match="exceeds maximum size"):
        compute_sha256(target, max_file_size_bytes=4)


def test_symlinks_are_rejected(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_text("data")
    link = tmp_path / "link"
    link.symlink_to(target)

    with pytest.raises(FIMHashingError, match="Refusing to follow symlink"):
        compute_sha256(link)


def test_broken_symlink_is_rejected(tmp_path: Path) -> None:
    link = tmp_path / "broken"
    link.symlink_to(tmp_path / "missing")

    with pytest.raises(FIMHashingError, match="broken symlink"):
        compute_sha256(link)

