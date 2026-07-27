"""CSV report generation with spreadsheet formula-injection protection."""

from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path

from sqlmodel import Session

from fim.reporting.common import report_data

DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: str) -> str:
    """Neutralize values that spreadsheet applications may execute as formulas."""

    return f"'{value}" if value.startswith(DANGEROUS_CSV_PREFIXES) else value


def generate_csv_report(
    session: Session,
    since: datetime | None = None,
    *,
    output_dir: Path = Path("reports"),
) -> Path:
    data = report_data(session, since)
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S-%f")
    path = output_dir / f"{timestamp}-report.csv"
    columns = (
        "id",
        "rule_id",
        "severity",
        "risk_score",
        "file_path",
        "change_type",
        "status",
        "evidence",
        "created_at",
    )
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        alerts = data["alerts"]
        if isinstance(alerts, list):
            for alert in alerts:
                if not isinstance(alert, dict):
                    continue
                row = {
                    column: sanitize_csv_cell(
                        json.dumps(alert.get(column), sort_keys=True)
                        if column == "evidence"
                        else str(alert.get(column, ""))
                    )
                    for column in columns
                }
                writer.writerow(row)
    return path
