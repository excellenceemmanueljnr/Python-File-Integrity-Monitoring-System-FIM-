"""Run rules, score detections, and persist alerts."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlmodel import Session, col, select

from fim.detections.risk import calculate_risk_score
from fim.detections.rules import DetectionConfig, evaluate_events
from fim.models.alert import Alert
from fim.models.event import Event


def create_alerts(events: list[Event], config: DetectionConfig, session: Session) -> list[Alert]:
    alerts: list[Alert] = []
    for detection in evaluate_events(events, config):
        existing = session.exec(
            select(Alert).where(
                Alert.rule_id == detection.rule_id,
                Alert.file_path == detection.file_path,
                col(Alert.status).in_(["New", "Investigating"]),
            )
        ).first()
        evidence_entry = detection.evidence
        if existing is not None:
            stored = json.loads(existing.evidence)
            occurrences = stored.setdefault("occurrences", [])
            occurrences.append(evidence_entry)
            existing.evidence = json.dumps(stored, default=str, sort_keys=True)
            existing.updated_at = datetime.now(timezone.utc)
            existing.current_hash = detection.current_hash
            session.add(existing)
            alerts.append(existing)
            continue
        alert = Alert(
            rule_id=detection.rule_id,
            severity=detection.severity,
            risk_score=calculate_risk_score(detection),
            file_path=detection.file_path,
            change_type=detection.change_type,
            previous_hash=detection.previous_hash,
            current_hash=detection.current_hash,
            evidence=json.dumps(
                {**detection.evidence, "occurrences": [evidence_entry]},
                default=str,
                sort_keys=True,
            ),
            recommended_action=detection.recommended_action,
        )
        session.add(alert)
        alerts.append(alert)
    session.flush()
    return alerts
