from __future__ import annotations

from pathlib import Path

import pytest

from fim.utils.paths import FIMPathValidationError, resolve_and_validate


def test_validator_rejects_traversal(tmp_path: Path) -> None:
    with pytest.raises(FIMPathValidationError, match="escapes"):
        resolve_and_validate(tmp_path / ".." / ".." / "etc" / "passwd", [tmp_path])


def test_validator_rejects_escaping_symlink(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("outside")
    link = root / "link"
    link.symlink_to(outside)
    with pytest.raises(FIMPathValidationError, match="escapes"):
        resolve_and_validate(link, [root])


def test_validator_rejects_null_and_controls(tmp_path: Path) -> None:
    with pytest.raises(FIMPathValidationError, match="null byte"):
        resolve_and_validate(Path("bad\x00name"), [tmp_path])
    with pytest.raises(FIMPathValidationError, match="control"):
        resolve_and_validate(Path("bad\nname"), [tmp_path])


def test_no_unsafe_yaml_loader_in_source() -> None:
    source = Path("src")
    offenders = [
        path
        for path in source.rglob("*.py")
        if "yaml." + "load(" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []


def test_no_obvious_hardcoded_secret_assignments() -> None:
    needles = ("password" + "=", "secret" + "=", "api_" + "key=", "token" + "=")
    offenders = [
        path
        for path in Path("src").rglob("*.py")
        if any(needle in path.read_text(encoding="utf-8").lower() for needle in needles)
    ]
    assert offenders == []
