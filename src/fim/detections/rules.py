"""Pure FIM-001 through FIM-010 detection rules."""

from __future__ import annotations

import fnmatch
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from fim.models.alert import Detection
from fim.models.event import ChangeType, Event


class RuleOptions(BaseModel):
    enabled: bool = True
    severity: str | None = None


class DetectionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules: dict[str, RuleOptions] = Field(default_factory=dict)
    critical_files: list[str] = Field(default_factory=list)
    executable_extensions: list[str] = Field(default_factory=list)
    web_roots: list[Path] = Field(default_factory=list)
    log_paths: list[Path] = Field(default_factory=list)
    suspicious_patterns: list[str] = Field(default_factory=list)
    expected_dev_directories: list[str] = Field(default_factory=list)
    bulk_change_threshold: int = Field(default=20, ge=1)
    bulk_change_window_seconds: int = Field(default=60, ge=1)
    database_path: Path = Path("fim.db")
    authorized_baseline_update: bool = False


def load_detection_config(path: Path) -> DetectionConfig:
    with path.open(encoding="utf-8") as stream:
        raw = yaml.safe_load(stream) or {}
    return DetectionConfig.model_validate(raw)


def _enabled(config: DetectionConfig, rule_id: str) -> bool:
    return config.rules.get(rule_id, RuleOptions()).enabled


def _severity(config: DetectionConfig, rule_id: str, default: str) -> str:
    return config.rules.get(rule_id, RuleOptions()).severity or default


def _matches(path: str, patterns: list[str]) -> bool:
    candidate = Path(path)
    return any(
        fnmatch.fnmatch(candidate.name, pattern) or candidate.match(pattern) for pattern in patterns
    )


def _under(path: str, roots: list[Path]) -> bool:
    candidate = Path(path).absolute()
    return any(candidate.is_relative_to(root.expanduser().absolute()) for root in roots)


def _detection(
    event: Event,
    config: DetectionConfig,
    rule_id: str,
    name: str,
    severity: str,
    action: str,
    **evidence: object,
) -> Detection:
    return Detection(
        rule_id=rule_id,
        name=name,
        severity=_severity(config, rule_id, severity),
        file_path=event.file_path,
        change_type=event.change_type,
        previous_hash=event.previous_hash,
        current_hash=event.current_hash,
        evidence={"scan_id": event.scan_id, **evidence},
        recommended_action=action,
        in_web_root=_under(event.file_path, config.web_roots),
    )


def fim_001(event: Event, config: DetectionConfig) -> Detection | None:
    if (
        _enabled(config, "FIM-001")
        and event.change_type == ChangeType.MODIFIED.value
        and _matches(event.file_path, config.critical_files)
    ):
        return _detection(
            event,
            config,
            "FIM-001",
            "Critical File Modification",
            "High",
            "Validate the change and restore from a trusted source if unauthorized.",
        )
    return None


def fim_002(event: Event, config: DetectionConfig) -> Detection | None:
    if (
        _enabled(config, "FIM-002")
        and event.change_type == ChangeType.MISSING.value
        and _matches(event.file_path, config.critical_files)
    ):
        return _detection(
            event,
            config,
            "FIM-002",
            "Critical File Deleted",
            "Critical",
            "Recover the file and investigate the deletion.",
        )
    return None


def fim_003(event: Event, config: DetectionConfig) -> Detection | None:
    extension = Path(event.file_path).suffix.lower()
    if (
        _enabled(config, "FIM-003")
        and event.change_type == ChangeType.NEW.value
        and extension in {item.lower() for item in config.executable_extensions}
    ):
        return _detection(
            event,
            config,
            "FIM-003",
            "New Executable Created",
            "High",
            "Quarantine and validate the executable.",
        )
    return None


def _parse_mode(value: str | None) -> int:
    if not value:
        return 0
    try:
        return int(value, 8)
    except ValueError:
        return 0


def fim_004(event: Event, config: DetectionConfig) -> Detection | None:
    old_mode = _parse_mode(event.previous_value)
    new_mode = _parse_mode(event.current_value)
    escalated = bool(new_mode & 0o002) or (bool(new_mode & 0o4000) and not bool(old_mode & 0o4000))
    if (
        _enabled(config, "FIM-004")
        and event.change_type == ChangeType.PERMISSIONS_CHANGED.value
        and escalated
    ):
        return _detection(
            event,
            config,
            "FIM-004",
            "Permission Escalation",
            "High",
            "Remove unsafe permissions and identify the actor.",
            old_mode=event.previous_value,
            new_mode=event.current_value,
        )
    return None


def fim_005(event: Event, config: DetectionConfig) -> Detection | None:
    if _enabled(config, "FIM-005") and event.change_type == ChangeType.OWNERSHIP_CHANGED.value:
        root_owner = (event.current_value or "").split(":", 1)[0] in {"root", "0"}
        return _detection(
            event,
            config,
            "FIM-005",
            "Ownership Change",
            "High" if root_owner else "Medium",
            "Validate ownership and inspect privilege changes.",
        )
    return None


def fim_006(event: Event, config: DetectionConfig) -> Detection | None:
    if _enabled(config, "FIM-006") and _under(event.file_path, config.web_roots):
        return _detection(
            event,
            config,
            "FIM-006",
            "Web Root Modification",
            "High",
            "Inspect the web asset for unauthorized content.",
        )
    return None


def fim_007(event: Event, config: DetectionConfig) -> Detection | None:
    name = Path(event.file_path).name
    suspicious = name.startswith(".") or _matches(event.file_path, config.suspicious_patterns)
    if _enabled(config, "FIM-007") and event.change_type == ChangeType.NEW.value and suspicious:
        return _detection(
            event,
            config,
            "FIM-007",
            "Suspicious Hidden File",
            "Medium",
            "Inspect and remove the file if unauthorized.",
        )
    return None


def fim_008(events: list[Event], config: DetectionConfig) -> Detection | None:
    if not _enabled(config, "FIM-008") or len(events) < config.bulk_change_threshold:
        return None
    ordered = sorted(events, key=lambda item: item.detected_at)
    window = (ordered[-1].detected_at - ordered[0].detected_at).total_seconds()
    if window > config.bulk_change_window_seconds:
        return None
    detection = _detection(
        ordered[0],
        config,
        "FIM-008",
        "Bulk File Modification",
        "High",
        "Contain the host and investigate mass changes.",
        event_count=len(events),
    )
    detection.bulk_cluster = True
    detection.file_path = f"{len(events)} files in scan {ordered[0].scan_id}"
    return detection


def fim_009(event: Event, config: DetectionConfig) -> Detection | None:
    same_database = Path(event.file_path).absolute() == config.database_path.expanduser().absolute()
    if _enabled(config, "FIM-009") and same_database and not config.authorized_baseline_update:
        return _detection(
            event,
            config,
            "FIM-009",
            "Baseline Database Modification",
            "Critical",
            "Stop FIM and validate the database from a trusted copy.",
        )
    return None


def fim_010(event: Event, config: DetectionConfig) -> Detection | None:
    relevant = event.change_type in {ChangeType.MISSING.value, ChangeType.MODIFIED.value}
    truncated = False
    if event.previous_value and event.current_value:
        with suppress(ValueError):
            truncated = int(event.current_value) < int(event.previous_value)
    if (
        _enabled(config, "FIM-010")
        and _under(event.file_path, config.log_paths)
        and (relevant or truncated)
    ):
        return _detection(
            event,
            config,
            "FIM-010",
            "Log File Tampering",
            "High",
            "Preserve logs and investigate possible anti-forensics.",
            truncated=truncated,
        )
    return None


EVENT_RULES: tuple[Callable[[Event, DetectionConfig], Detection | None], ...] = (
    fim_001,
    fim_002,
    fim_003,
    fim_004,
    fim_005,
    fim_006,
    fim_007,
    fim_009,
    fim_010,
)


def evaluate_events(events: list[Event], config: DetectionConfig) -> list[Detection]:
    detections = [
        detection
        for event in events
        for rule in EVENT_RULES
        if (detection := rule(event, config)) is not None
    ]
    bulk = fim_008(events, config)
    if bulk is not None:
        detections.append(bulk)
    return detections
