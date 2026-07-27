from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlmodel import Session, select
from typer.testing import CliRunner

from fim.cli import app
from fim.detections.pipeline import create_alerts
from fim.detections.rules import DetectionConfig
from fim.models.alert import Alert
from fim.models.event import AuditLog, Event
from fim.storage.database import init_db, list_alerts


def _event(path: str = "/etc/database.conf") -> Event:
    return Event(scan_id="scan", file_path=path, change_type="MODIFIED")


def _rules() -> DetectionConfig:
    return DetectionConfig(critical_files=["*.conf"])


def test_alert_deduplication(tmp_path: Path) -> None:
    engine = init_db(tmp_path / "fim.db")
    with Session(engine) as session:
        create_alerts([_event()], _rules(), session)
        session.commit()
        first = session.exec(select(Alert)).one()
        original_updated = first.updated_at
        create_alerts([_event()], _rules(), session)
        session.commit()
        alerts = session.exec(select(Alert)).all()
        session.refresh(alerts[0])

    assert len(alerts) == 1
    assert alerts[0].updated_at >= original_updated
    assert len(json.loads(alerts[0].evidence)["occurrences"]) == 2


def test_alert_filters(tmp_path: Path) -> None:
    engine = init_db(tmp_path / "fim.db")
    with Session(engine) as session:
        session.add_all(
            [
                Alert(
                    rule_id="FIM-001",
                    severity="High",
                    risk_score=70,
                    file_path="/a",
                    change_type="MODIFIED",
                    evidence="{}",
                    recommended_action="inspect",
                ),
                Alert(
                    rule_id="FIM-002",
                    severity="Critical",
                    risk_score=90,
                    file_path="/b",
                    change_type="MISSING",
                    evidence="{}",
                    recommended_action="restore",
                    status="Resolved",
                    created_at=datetime.now(timezone.utc) - timedelta(days=5),
                ),
            ]
        )
        session.commit()
        assert len(list_alerts(session, status="New")) == 1
        assert len(list_alerts(session, severity="Critical")) == 1
        assert len(list_alerts(session, since=datetime.now(timezone.utc) - timedelta(days=1))) == 1


def test_lifecycle_cli_and_audit(tmp_path: Path) -> None:
    database = tmp_path / "fim.db"
    config = tmp_path / "config.yml"
    config.write_text(f"database_path: {database}\n")
    engine = init_db(database)
    with Session(engine) as session:
        alert = Alert(
            rule_id="FIM-001",
            severity="High",
            risk_score=70,
            file_path="/a",
            change_type="MODIFIED",
            evidence="{}",
            recommended_action="inspect",
        )
        session.add(alert)
        session.commit()
        session.refresh(alert)
        alert_id = alert.id
    runner = CliRunner()
    assert runner.invoke(app, ["alerts", "list", "--config", str(config)]).exit_code == 0
    assert (
        runner.invoke(app, ["alerts", "show", str(alert_id), "--config", str(config)]).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app, ["alerts", "investigate", str(alert_id), "--config", str(config)]
        ).exit_code
        == 0
    )
    result = runner.invoke(
        app,
        ["alerts", "resolve", str(alert_id), "--note", "verified", "--config", str(config)],
    )
    assert result.exit_code == 0, result.output
    with Session(engine) as session:
        assert session.get(Alert, alert_id).status == "Resolved"  # type: ignore[union-attr]
        assert len(session.exec(select(AuditLog)).all()) == 2
