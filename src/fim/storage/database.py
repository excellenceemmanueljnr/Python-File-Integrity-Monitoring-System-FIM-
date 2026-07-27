"""SQLite setup and scoped SQLModel sessions."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.engine import Engine
from sqlmodel import Session, SQLModel, col, create_engine, select

from fim.models.alert import Alert as Alert

# Import table modules before create_all so their metadata is registered.
from fim.models.baseline import BaselineFile as BaselineFile
from fim.models.event import AuditLog as AuditLog
from fim.models.event import Event as Event


def create_db_engine(database_path: Path) -> Engine:
    """Create an engine for an explicit SQLite path."""

    resolved = database_path.expanduser().absolute()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return create_engine(f"sqlite:///{resolved}", connect_args={"check_same_thread": False})


def init_db(database_path: Path) -> Engine:
    """Create all tables and restrict the database file to its owner."""

    engine = create_db_engine(database_path)
    SQLModel.metadata.create_all(engine)
    os.chmod(database_path.expanduser().absolute(), 0o600)
    return engine


@contextmanager
def session_scope(database_path: Path) -> Iterator[Session]:
    """Yield a transaction-scoped session, rolling back on failure."""

    engine = init_db(database_path)
    with Session(engine) as session:
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise


def list_alerts(
    session: Session,
    *,
    status: str | None = None,
    severity: str | None = None,
    since: datetime | None = None,
) -> list[Alert]:
    """Return alerts matching optional exact status/severity and date filters."""

    statement = select(Alert)
    if status is not None:
        statement = statement.where(Alert.status == status)
    if severity is not None:
        statement = statement.where(Alert.severity == severity)
    if since is not None:
        statement = statement.where(Alert.created_at >= since)
    return list(session.exec(statement.order_by(col(Alert.created_at).desc())).all())


def get_alert(session: Session, alert_id: int) -> Alert | None:
    return session.get(Alert, alert_id)


def update_alert_status(
    session: Session,
    alert_id: int,
    new_status: str,
    note: str | None = None,
) -> Alert:
    """Transition an alert and append an analyst note to its evidence."""

    allowed = {"New", "Investigating", "Resolved", "False Positive"}
    if new_status not in allowed:
        raise ValueError(f"Invalid alert status: {new_status}")
    alert = get_alert(session, alert_id)
    if alert is None:
        raise LookupError(f"Alert {alert_id} was not found")
    evidence = json.loads(alert.evidence)
    notes = evidence.setdefault("analyst_notes", [])
    if note:
        notes.append({"note": note.strip(), "timestamp": datetime.now(timezone.utc).isoformat()})
    alert.evidence = json.dumps(evidence, sort_keys=True)
    alert.status = new_status
    alert.updated_at = datetime.now(timezone.utc)
    session.add(alert)
    return alert
