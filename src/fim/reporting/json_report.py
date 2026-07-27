"""JSON security report generation."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from sqlmodel import Session

from fim.reporting.common import report_data


def generate_json_report(
    session: Session,
    since: datetime | None = None,
    *,
    output_dir: Path = Path("reports"),
) -> dict[str, object]:
    """Write and return a JSON-serializable report."""

    data = report_data(session, since)
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S-%f")
    path = output_dir / f"{timestamp}-report.json"
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    data["report_path"] = str(path)
    return data
