"""Validated configuration loading for FIM."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator


class FimConfigError(ValueError):
    """Raised when a FIM configuration file cannot be loaded safely."""


def _default_hash_algorithms() -> list[Literal["sha256", "sha512"]]:
    return ["sha256"]


class FimConfig(BaseModel):
    """Runtime configuration for baseline capture."""

    model_config = ConfigDict(extra="forbid")

    monitored_paths: list[Path] = Field(default_factory=list)
    exclude_patterns: list[str] = Field(default_factory=list)
    hash_algorithms: list[Literal["sha256", "sha512"]] = Field(
        default_factory=_default_hash_algorithms
    )
    max_file_size_mb: int = Field(default=500, ge=0)
    database_path: Path = Path("fim.db")

    @field_validator("hash_algorithms")
    @classmethod
    def require_sha256(
        cls, value: list[Literal["sha256", "sha512"]]
    ) -> list[Literal["sha256", "sha512"]]:
        if "sha256" not in value:
            raise ValueError("hash_algorithms must include sha256")
        return list(dict.fromkeys(value))

    @property
    def max_file_size_bytes(self) -> int:
        return self.max_file_size_mb * 1024 * 1024


def load_config(path: Path) -> FimConfig:
    """Load YAML using only PyYAML's safe loader and validate its shape."""

    try:
        with path.open(encoding="utf-8") as stream:
            raw = yaml.safe_load(stream)
    except OSError as exc:
        raise FimConfigError(f"Cannot read configuration {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise FimConfigError(f"Invalid YAML in configuration {path}: {exc}") from exc

    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise FimConfigError("Configuration root must be a YAML mapping")
    try:
        config = FimConfig.model_validate(raw)
    except ValidationError as exc:
        raise FimConfigError(f"Invalid FIM configuration: {exc}") from exc
    override = os.getenv("FIM_DATABASE_PATH")
    if override:
        config.database_path = Path(override)
    resolved_monitored: list[Path] = []
    for monitored_path in config.monitored_paths:
        candidate = (
            monitored_path if monitored_path.is_absolute() else path.parent / monitored_path
        ).resolve()
        if not candidate.exists():
            raise FimConfigError(f"Configured monitored path does not exist: {candidate}")
        resolved_monitored.append(candidate)
    config.monitored_paths = resolved_monitored
    return config
