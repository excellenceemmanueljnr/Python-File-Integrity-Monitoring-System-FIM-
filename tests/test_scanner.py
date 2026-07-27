from __future__ import annotations

import os
from pathlib import Path

import pytest

from fim.integrity.scanner import FIMPathError, collect_metadata


def test_collect_file_metadata(tmp_path: Path) -> None:
    target = tmp_path / "example.txt"
    target.write_text("payload")
    target.chmod(0o640)

    metadata = collect_metadata(target, allowed_root=tmp_path)

    assert metadata.path == str(target.absolute())
    assert metadata.filename == "example.txt"
    assert metadata.extension == ".txt"
    assert metadata.size == 7
    assert metadata.permissions == "0o640"
    assert metadata.owner_uid == os.getuid()
    assert metadata.group_gid == os.getgid()
    assert metadata.file_type == "file"
    assert not metadata.is_symlink
    assert metadata.symlink_target is None
    assert isinstance(metadata.to_dict()["modified_at"], str)


def test_collect_symlink_metadata_without_following(tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    target.write_text("target contents")
    link = tmp_path / "alias"
    link.symlink_to("target.txt")

    metadata = collect_metadata(link, allowed_root=tmp_path)

    assert metadata.is_symlink
    assert metadata.file_type == "symlink"
    assert metadata.symlink_target == "target.txt"
    assert metadata.size == len("target.txt")


def test_path_traversal_is_rejected(tmp_path: Path) -> None:
    traversal = tmp_path / ".." / ".." / "etc" / "passwd"

    with pytest.raises(FIMPathError, match="escapes allowed root"):
        collect_metadata(traversal, allowed_root=tmp_path)


def test_symlink_escaping_root_is_rejected(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside.txt"
    outside.write_text("outside")
    link = tmp_path / "escape"
    link.symlink_to(outside)

    with pytest.raises(FIMPathError, match="Symlink target escapes"):
        collect_metadata(link, allowed_root=tmp_path)
