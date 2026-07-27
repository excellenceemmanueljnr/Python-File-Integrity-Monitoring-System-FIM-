"""Run rules, score detections, and persist alerts."""

from __future__ import annotations

import json

from sqlmodel import Session

from fim.detections.risk import calculate_risk_score
from fim.detections.rules import DetectionConfig, evaluate_events
from fim.models.alert import Alert
from fim.models.event import Event


def create_alerts(events: list[Event], config: DetectionConfig, session: Session) -> list[Alert]:
    alerts: list[Alert] = []
    for detection in evaluate_events(events, config):
        alert = Alert(
            rule_id=detection.rule_id,
            severity=detection.severity,
            risk_score=calculate_risk_score(detection),
            file_path=detection.file_path,
            change_type=detection.change_type,
            previous_hash=detection.previous_hash,
            current_hash=detection.current_hash,
            evidence=json.dumps(detection.evidence, default=str, sort_keys=True),
            recommended_action=detection.recommended_action,
        )
        session.add(alert)
        alerts.append(alert)
    session.flush()
    return alerts
