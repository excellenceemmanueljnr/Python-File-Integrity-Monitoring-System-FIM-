"""Watchdog handlers that reuse the batch comparison/detection pipeline."""

from __future__ import annotations

import fnmatch
import os
import time
from pathlib import Path

from rich.console import Console
from sqlmodel import Session
from watchdog.events import FileSystemEvent, FileSystemEventHandler, FileSystemMovedEvent

from fim.config import FimConfig
from fim.detections.pipeline import create_alerts
from fim.detections.rules import DetectionConfig
from fim.integrity.comparator import compare_to_baseline
from fim.models.alert import Alert


class FIMEventHandler(FileSystemEventHandler):
    """Debounce raw events and feed them into existing FIM pipelines."""

    def __init__(
        self,
        root: Path,
        config: FimConfig,
        detection_config: DetectionConfig,
        session: Session,
        *,
        debounce_seconds: float = 1.0,
        console: Console | None = None,
    ) -> None:
        super().__init__()
        self.root = root.resolve()
        self.config = config
        self.detection_config = detection_config
        self.session = session
        self.debounce_seconds = debounce_seconds
        self.console = console or Console()
        self._last_seen: dict[str, float] = {}
        self.alerts: list[Alert] = []

    def _excluded(self, path: Path) -> bool:
        try:
            relative = path.relative_to(self.root).as_posix()
        except ValueError:
            return True
        return any(
            path.match(pattern)
            or fnmatch.fnmatch(relative, pattern)
            or fnmatch.fnmatch(path.name, pattern)
            for pattern in self.config.exclude_patterns
        )

    def _process(self, path_text: bytes | str) -> None:
        path = Path(os.fsdecode(path_text))
        if self._excluded(path):
            return
        now = time.monotonic()
        key = str(path.absolute())
        if now - self._last_seen.get(key, float("-inf")) < self.debounce_seconds:
            return
        self._last_seen[key] = now
        result = compare_to_baseline(self.root, self.config, self.session)
        relevant = [event for event in result.events if event.file_path == key]
        alerts = create_alerts(relevant, self.detection_config, self.session)
        self.session.commit()
        self.alerts.extend(alerts)
        for alert in alerts:
            self.console.print(f"[{alert.severity.upper()}] {alert.rule_id}: {alert.file_path}")

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._process(event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._process(event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._process(event.src_path)

    def on_moved(self, event: FileSystemMovedEvent) -> None:
        if not event.is_directory:
            self._process(event.src_path)
            self._process(event.dest_path)
