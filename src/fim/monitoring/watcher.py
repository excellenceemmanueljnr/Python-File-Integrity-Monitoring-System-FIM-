"""Watchdog observer lifecycle."""

from __future__ import annotations

import time
from pathlib import Path

from rich.console import Console
from sqlmodel import Session
from watchdog.observers import Observer

from fim.config import FimConfig
from fim.detections.rules import DetectionConfig
from fim.monitoring.handlers import FIMEventHandler
from fim.utils.paths import resolve_and_validate


def start_monitoring(
    paths: list[Path],
    config: FimConfig,
    detection_config: DetectionConfig,
    session: Session,
    *,
    console: Console | None = None,
) -> None:
    """Monitor all paths recursively until Ctrl+C and then stop cleanly."""

    output = console or Console()
    observer = Observer()
    for path in paths:
        candidate = path.expanduser().absolute()
        root = resolve_and_validate(candidate, [candidate])
        handler = FIMEventHandler(root, config, detection_config, session, console=output)
        observer.schedule(handler, str(root), recursive=True)
    observer.start()
    output.print(f"Monitoring {len(paths)} path(s). Press Ctrl+C to stop.")
    try:
        while observer.is_alive():
            time.sleep(0.25)
    except KeyboardInterrupt:
        output.print("Stopping real-time monitoring…")
    finally:
        observer.stop()
        observer.join()
        output.print("Monitoring stopped cleanly.")
