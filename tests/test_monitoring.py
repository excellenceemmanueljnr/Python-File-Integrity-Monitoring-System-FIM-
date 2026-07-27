from __future__ import annotations

import time
from pathlib import Path

from sqlmodel import Session, select
from watchdog.events import FileCreatedEvent, FileModifiedEvent
from watchdog.observers import Observer

from fim.config import FimConfig
from fim.detections.rules import DetectionConfig
from fim.integrity.baseline import create_baseline
from fim.models.alert import Alert
from fim.monitoring.handlers import FIMEventHandler
from fim.storage.database import init_db


def _setup(tmp_path: Path) -> tuple[Path, FimConfig, DetectionConfig]:
    root = tmp_path / "tree"
    root.mkdir()
    config = FimConfig(database_path=tmp_path / "fim.db")
    rules = DetectionConfig(
        critical_files=["*.conf"], executable_extensions=[".py"], database_path=config.database_path
    )
    create_baseline(root, config)
    return root, config, rules


def test_handler_creates_alert_and_debounces(tmp_path: Path) -> None:
    root, config, rules = _setup(tmp_path)
    target = root / "implant.py"
    target.write_text("changed")
    engine = init_db(config.database_path)
    with Session(engine) as session:
        handler = FIMEventHandler(root, config, rules, session, debounce_seconds=10)
        event = FileCreatedEvent(str(target))
        handler.on_created(event)
        handler.on_modified(FileModifiedEvent(str(target)))
        alerts = session.exec(select(Alert)).all()
    assert len(alerts) == 1
    assert alerts[0].rule_id == "FIM-003"


def test_real_observer_detects_change(tmp_path: Path) -> None:
    root, config, rules = _setup(tmp_path)
    engine = init_db(config.database_path)
    observer = Observer()
    with Session(engine) as session:
        handler = FIMEventHandler(root, config, rules, session, debounce_seconds=0.1)
        observer.schedule(handler, str(root), recursive=True)
        observer.start()
        try:
            target = root / "implant.py"
            target.write_text("print('x')")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with Session(engine) as read_session:
                    if read_session.exec(select(Alert)).first() is not None:
                        break
                time.sleep(0.05)
            with Session(engine) as read_session:
                assert read_session.exec(select(Alert)).first() is not None
        finally:
            observer.stop()
            observer.join()
