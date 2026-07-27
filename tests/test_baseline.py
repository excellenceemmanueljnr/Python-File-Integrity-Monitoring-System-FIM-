from __future__ import annotations

import hashlib
import stat
from pathlib import Path

import pytest
from sqlmodel import Session, create_engine, select
from typer.testing import CliRunner

from fim.cli import app
from fim.config import FimConfig
from fim.integrity.baseline import FIMBaselineError, create_baseline, update_baseline
from fim.models.baseline import BaselineFile
from fim.models.event import AuditLog
from fim.storage.database import init_db


def _config(tmp_path: Path, **overrides: object) -> FimConfig:
    values: dict[str, object] = {"database_path": tmp_path / "fim.db"}
    values.update(overrides)
    return FimConfig.model_validate(values)


def test_create_baseline_persists_files_and_hashes(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "a.txt").write_text("alpha")
    nested = root / "nested"
    nested.mkdir()
    (nested / "b.bin").write_bytes(b"beta")
    config = _config(tmp_path, hash_algorithms=["sha256", "sha512"])

    summary = create_baseline(root, config)

    engine = create_engine(f"sqlite:///{config.database_path}")
    with Session(engine) as session:
        rows = session.exec(select(BaselineFile).order_by(BaselineFile.path)).all()
    assert summary.total_files == 2
    assert summary.total_size == 9
    assert len(rows) == 2
    assert rows[0].sha256 == hashlib.sha256(b"alpha").hexdigest()
    assert rows[0].sha512 == hashlib.sha512(b"alpha").hexdigest()


def test_update_requires_reason(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    root.mkdir()

    with pytest.raises(FIMBaselineError, match="non-empty reason"):
        update_baseline(root, "   ", _config(tmp_path))


def test_update_is_audit_logged(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "a").write_text("content")
    config = _config(tmp_path)

    update_baseline(root, "approved release", config)

    engine = create_engine(f"sqlite:///{config.database_path}")
    with Session(engine) as session:
        audit = session.exec(select(AuditLog)).one()
    assert audit.action == "baseline.update"
    assert audit.reason == "approved release"
    assert audit.actor


def test_exclude_patterns_skip_matching_files(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "keep.txt").write_text("keep")
    (root / "ignore.tmp").write_text("ignore")

    summary = create_baseline(root, _config(tmp_path, exclude_patterns=["*.tmp"]))

    assert summary.total_files == 1
    assert summary.skipped_files == 1


def test_oversized_file_is_skipped(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "data").write_bytes(b"x")

    summary = create_baseline(root, _config(tmp_path, max_file_size_mb=0))

    assert summary.total_files == 0
    assert summary.skipped_files == 1


def test_cli_baseline_create_and_database_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "file.txt").write_text("content")
    database = tmp_path / "cli.db"
    config_file = tmp_path / "config.yml"
    config_file.write_text(f"hash_algorithms: [sha256]\ndatabase_path: {database}\n")
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(
        app, ["baseline", "create", str(root), "--config", str(config_file)]
    )

    assert result.exit_code == 0, result.output
    assert "Baseline created" in result.output
    assert database.exists()
    assert stat.S_IMODE(database.stat().st_mode) == 0o600


def test_init_db_permissions(tmp_path: Path) -> None:
    database = tmp_path / "secure.db"

    init_db(database)

    assert stat.S_IMODE(database.stat().st_mode) == 0o600
