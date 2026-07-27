from __future__ import annotations

from pathlib import Path

from sqlalchemy.engine import Engine
from sqlmodel import Session
from typer.testing import CliRunner

from fim.cli import app
from fim.models.alert import Alert
from fim.models.event import Event
from fim.reporting.csv_report import generate_csv_report, sanitize_csv_cell
from fim.reporting.html_report import generate_html_report
from fim.reporting.json_report import generate_json_report
from fim.storage.database import init_db


def _database(tmp_path: Path) -> tuple[Engine, Path]:
    database = tmp_path / "fim.db"
    engine = init_db(database)
    with Session(engine) as session:
        session.add(
            Event(
                scan_id="scan-1",
                file_path="/tmp/file",
                change_type="MODIFIED",
            )
        )
        session.add(
            Alert(
                rule_id="FIM-001",
                severity="High",
                risk_score=70,
                file_path="<script>alert(1)</script>",
                change_type="MODIFIED",
                evidence='{"detail": "<script>evidence</script>"}',
                recommended_action="Inspect",
            )
        )
        session.commit()
    return engine, database


def test_json_report_shape(tmp_path: Path) -> None:
    engine, _ = _database(tmp_path)
    with Session(engine) as session:
        report = generate_json_report(session, output_dir=tmp_path / "reports")
    assert report["summary"]["total_alerts"] == 1  # type: ignore[index]
    assert len(report["alerts"]) == 1  # type: ignore[arg-type]
    assert Path(str(report["report_path"])).exists()


def test_csv_formula_injection_sanitizer_and_output(tmp_path: Path) -> None:
    for prefix in ("=", "+", "-", "@", "\t", "\r"):
        assert sanitize_csv_cell(prefix + "payload").startswith("'")
    engine, _ = _database(tmp_path)
    with Session(engine) as session:
        path = generate_csv_report(session, output_dir=tmp_path / "reports")
    assert path.stat().st_size > 0


def test_html_autoescapes_untrusted_strings(tmp_path: Path) -> None:
    engine, _ = _database(tmp_path)
    with Session(engine) as session:
        path = generate_html_report(session, output_dir=tmp_path / "reports")
    content = path.read_text()
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content


def test_cli_report_all(tmp_path: Path) -> None:
    _, database = _database(tmp_path)
    config = tmp_path / "config.yml"
    config.write_text(f"database_path: {database}\n")
    output = tmp_path / "reports"
    result = CliRunner().invoke(
        app,
        [
            "report",
            "--format",
            "all",
            "--output-dir",
            str(output),
            "--config",
            str(config),
        ],
    )
    assert result.exit_code == 0, result.output
    assert len(list(output.glob("*-report.*"))) == 3
    assert all(path.stat().st_size > 0 for path in output.iterdir())
