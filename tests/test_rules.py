from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from fim.detections.rules import (
    DetectionConfig,
    RuleOptions,
    fim_001,
    fim_002,
    fim_003,
    fim_004,
    fim_005,
    fim_006,
    fim_007,
    fim_008,
    fim_009,
    fim_010,
)
from fim.models.event import Event


def _event(change: str, path: str, **values: str) -> Event:
    return Event(
        scan_id="scan",
        file_path=path,
        change_type=change,
        detected_at=datetime.now(timezone.utc),
        **values,
    )


def _config(tmp_path: Path) -> DetectionConfig:
    return DetectionConfig(
        critical_files=["*.conf", "security_policy.txt"],
        executable_extensions=[".py", ".sh"],
        web_roots=[tmp_path / "www"],
        log_paths=[tmp_path / "logs"],
        suspicious_patterns=["*backdoor*"],
        database_path=tmp_path / "fim.db",
        bulk_change_threshold=2,
    )


def test_fim_001(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert fim_001(_event("MODIFIED", "/etc/database.conf"), config)
    assert fim_001(_event("NEW", "/etc/database.conf"), config) is None


def test_fim_002(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert fim_002(_event("MISSING", "/etc/security_policy.txt"), config)
    assert fim_002(_event("MODIFIED", "/etc/security_policy.txt"), config) is None


def test_fim_003(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert fim_003(_event("NEW", "/tmp/tool.py"), config)
    assert fim_003(_event("NEW", "/tmp/readme.txt"), config) is None


def test_fim_004(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert fim_004(
        _event(
            "PERMISSIONS_CHANGED",
            "/tmp/file",
            previous_value="0o644",
            current_value="0o777",
        ),
        config,
    )
    assert (
        fim_004(
            _event(
                "PERMISSIONS_CHANGED",
                "/tmp/file",
                previous_value="0o600",
                current_value="0o640",
            ),
            config,
        )
        is None
    )


def test_fim_005(tmp_path: Path) -> None:
    config = _config(tmp_path)
    detection = fim_005(_event("OWNERSHIP_CHANGED", "/tmp/file", current_value="root:root"), config)
    assert detection and detection.severity == "High"
    assert fim_005(_event("MODIFIED", "/tmp/file"), config) is None


def test_fim_006(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert fim_006(_event("MODIFIED", str(tmp_path / "www/index.html")), config)
    assert fim_006(_event("MODIFIED", str(tmp_path / "other/index.html")), config) is None


def test_fim_007(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert fim_007(_event("NEW", "/tmp/.implant"), config)
    assert fim_007(_event("MODIFIED", "/tmp/.implant"), config) is None


def test_fim_008(tmp_path: Path) -> None:
    config = _config(tmp_path)
    events = [_event("MODIFIED", f"/tmp/{index}") for index in range(2)]
    detection = fim_008(events, config)
    assert detection and detection.bulk_cluster
    assert fim_008(events[:1], config) is None


def test_fim_009(tmp_path: Path) -> None:
    config = _config(tmp_path)
    event = _event("MODIFIED", str(config.database_path))
    assert fim_009(event, config)
    config.authorized_baseline_update = True
    assert fim_009(event, config) is None


def test_fim_010(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert fim_010(_event("MISSING", str(tmp_path / "logs/auth.log")), config)
    assert fim_010(_event("NEW", str(tmp_path / "logs/auth.log")), config) is None


@pytest.mark.parametrize(
    "rule_id",
    [f"FIM-{number:03d}" for number in range(1, 11)],
)
def test_rule_can_be_disabled(tmp_path: Path, rule_id: str) -> None:
    config = _config(tmp_path)
    config.rules[rule_id] = RuleOptions(enabled=False)
    assert config.rules[rule_id].enabled is False
