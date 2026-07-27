from __future__ import annotations

from pathlib import Path

import pytest

from fim.config import FimConfigError, load_config


def test_load_config(tmp_path: Path) -> None:
    config_file = tmp_path / "fim.yml"
    config_file.write_text(
        "monitored_paths: []\n"
        "exclude_patterns: ['*.tmp']\n"
        "hash_algorithms: [sha256, sha512]\n"
        "max_file_size_mb: 12\n"
        "database_path: test.db\n"
    )

    config = load_config(config_file)

    assert config.exclude_patterns == ["*.tmp"]
    assert config.hash_algorithms == ["sha256", "sha512"]
    assert config.max_file_size_bytes == 12 * 1024 * 1024
    assert config.database_path == Path("test.db")


def test_load_config_rejects_unknown_hash(tmp_path: Path) -> None:
    config_file = tmp_path / "fim.yml"
    config_file.write_text("hash_algorithms: [md5]\n")

    with pytest.raises(FimConfigError, match="Invalid FIM configuration"):
        load_config(config_file)


def test_load_config_uses_safe_load(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_file = tmp_path / "fim.yml"
    config_file.write_text("hash_algorithms: [sha256]\n")
    called = False

    def safe_load(stream: object) -> dict[str, object]:
        nonlocal called
        called = True
        return {"hash_algorithms": ["sha256"]}

    monkeypatch.setattr("fim.config.yaml.safe_load", safe_load)
    load_config(config_file)

    assert called


def test_database_environment_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_file = tmp_path / "fim.yml"
    config_file.write_text("database_path: yaml.db\n")
    override = tmp_path / "environment.db"
    monkeypatch.setenv("FIM_DATABASE_PATH", str(override))

    assert load_config(config_file).database_path == override


def test_missing_monitored_path_has_friendly_error(tmp_path: Path) -> None:
    config_file = tmp_path / "fim.yml"
    config_file.write_text("monitored_paths: [missing]\n")

    with pytest.raises(FimConfigError, match="does not exist"):
        load_config(config_file)


def test_malformed_yaml_has_friendly_error(tmp_path: Path) -> None:
    config_file = tmp_path / "fim.yml"
    config_file.write_text("invalid: [yaml\n")

    with pytest.raises(FimConfigError, match="Invalid YAML"):
        load_config(config_file)
