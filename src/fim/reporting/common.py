"""Shared report data extraction."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime

from sqlmodel import Session, col, select

from fim.models.alert import Alert
from fim.models.event import Event


def report_data(session: Session, since: datetime | None = None) -> dict[str, object]:
    alert_statement = select(Alert)
    event_statement = select(Event)
    if since is not None:
        alert_statement = alert_statement.where(Alert.created_at >= since)
        event_statement = event_statement.where(Event.detected_at >= since)
    alerts = session.exec(alert_statement.order_by(col(Alert.created_at))).all()
    events = session.exec(event_statement.order_by(col(Event.detected_at))).all()
    severities = Counter(alert.severity for alert in alerts)
    scans: dict[str, dict[str, object]] = {}
    for event in events:
        scan = scans.setdefault(
            event.scan_id,
            {"scan_id": event.scan_id, "detected_at": event.detected_at.isoformat(), "paths": []},
        )
        paths = scan["paths"]
        if isinstance(paths, list) and event.file_path not in paths:
            paths.append(event.file_path)
    return {
        "generated_at": datetime.now().astimezone().isoformat(),
        "summary": {"total_alerts": len(alerts), "by_severity": dict(severities)},
        "alerts": [
            {
                **alert.model_dump(mode="json"),
                "evidence": json.loads(alert.evidence),
            }
            for alert in alerts
        ],
        "events": [event.model_dump(mode="json") for event in events],
        "scans": list(scans.values()),
    }
