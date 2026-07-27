from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

from sqlmodel import Session, select
from typer.testing import CliRunner

from fim.cli import app
from fim.config import FimConfig
from fim.integrity.baseline import create_baseline
from fim.integrity.comparator import compare_to_baseline
from fim.models.baseline import BaselineFile
from fim.models.event import ChangeType, Event
from fim.storage.database import init_db


def _setup(tmp_path: Path) -> tuple[Path, FimConfig]:
    root = tmp_path / "tree"
    root.mkdir()
    config = FimConfig(database_path=tmp_path / "fim.db")
    return root, config


def _compare(root: Path, config: FimConfig) -> list[Event]:
    engine = init_db(config.database_path)
    with Session(engine) as session:
        result = compare_to_baseline(root, config, session)
        session.commit()
        return result.events


def test_new(tmp_path: Path) -> None:
    root, config = _setup(tmp_path)
    create_baseline(root, config)
    (root / "new.txt").write_text("new")
    assert [event.change_type for event in _compare(root, config)] == [ChangeType.NEW.value]


def test_missing(tmp_path: Path) -> None:
    root, config = _setup(tmp_path)
    target = root / "gone.txt"
    target.write_text("gone")
    create_baseline(root, config)
    target.unlink()
    assert [event.change_type for event in _compare(root, config)] == [ChangeType.MISSING.value]


def test_modified(tmp_path: Path) -> None:
    root, config = _setup(tmp_path)
    target = root / "changed.txt"
    target.write_text("old")
    create_baseline(root, config)
    target.write_text("new content")
    assert [event.change_type for event in _compare(root, config)] == [ChangeType.MODIFIED.value]


def test_permissions_changed(tmp_path: Path) -> None:
    root, config = _setup(tmp_path)
    target = root / "mode.txt"
    target.write_text("same")
    target.chmod(0o600)
    create_baseline(root, config)
    target.chmod(0o644)
    assert ChangeType.PERMISSIONS_CHANGED.value in {
        event.change_type for event in _compare(root, config)
    }


def test_ownership_changed(tmp_path: Path) -> None:
    root, config = _setup(tmp_path)
    target = root / "owner.txt"
    target.write_text("same")
    create_baseline(root, config)
    engine = init_db(config.database_path)
    with Session(engine) as session:
        row = session.exec(select(BaselineFile)).one()
        row.owner = "impossible-owner"
        session.add(row)
        session.commit()
    assert ChangeType.OWNERSHIP_CHANGED.value in {
        event.change_type for event in _compare(root, config)
    }


def test_timestamp_changed(tmp_path: Path) -> None:
    root, config = _setup(tmp_path)
    target = root / "time.txt"
    target.write_text("same")
    create_baseline(root, config)
    details = target.stat()
    os.utime(target, (details.st_atime, details.st_mtime + 10))
    assert [event.change_type for event in _compare(root, config)] == [
        ChangeType.TIMESTAMP_CHANGED.value
    ]


def test_symlink_changed(tmp_path: Path) -> None:
    root, config = _setup(tmp_path)
    first = root / "first"
    second = root / "second"
    first.write_text("one")
    second.write_text("two")
    link = root / "link"
    link.symlink_to("first")
    create_baseline(root, config)
    link.unlink()
    link.symlink_to("second")
    assert ChangeType.SYMLINK_CHANGED.value in {
        event.change_type for event in _compare(root, config)
    }


def test_fast_path_does_not_hash_unchanged_file(tmp_path: Path) -> None:
    root, config = _setup(tmp_path)
    (root / "stable").write_text("stable")
    create_baseline(root, config)

    with patch("fim.integrity.comparator.compute_sha256") as hasher:
        events = _compare(root, config)

    assert events == []
    hasher.assert_not_called()


def test_demonstration_scenario_and_cli_exit_code(tmp_path: Path) -> None:
    root, config = _setup(tmp_path)
    modified = root / "modified"
    missing = root / "missing"
    permission = root / "permission"
    for target in (modified, missing, permission):
        target.write_text(target.name)
    permission.chmod(0o600)
    create_baseline(root, config)
    modified.write_text("different")
    missing.unlink()
    (root / "new").write_text("new")
    permission.chmod(0o777)

    changes = {event.change_type for event in _compare(root, config)}

    assert changes == {
        ChangeType.MODIFIED.value,
        ChangeType.MISSING.value,
        ChangeType.NEW.value,
        ChangeType.PERMISSIONS_CHANGED.value,
    }
    config_file = tmp_path / "config.yml"
    config_file.write_text(f"hash_algorithms: [sha256]\ndatabase_path: {config.database_path}\n")
    result = CliRunner().invoke(app, ["scan", str(root), "--config", str(config_file)])
    assert result.exit_code == 1
    assert "changes detected" in result.output
