from __future__ import annotations

from pathlib import Path

from sqlmodel import Session, select
from typer.testing import CliRunner

from fim.cli import app
from fim.models.alert import Alert
from fim.storage.database import init_db


def test_full_baseline_scan_report_scenario(tmp_path: Path) -> None:
    root = tmp_path / "sample"
    root.mkdir()
    (root / "database.conf").write_text("host=localhost")
    (root / "security_policy.txt").write_text("deny all")
    (root / "config.json").write_text("{}")
    database = tmp_path / "fim.db"
    config = tmp_path / "config.yml"
    config.write_text(f"database_path: {database}\n")
    runner = CliRunner()

    baseline = runner.invoke(app, ["--config", str(config), "baseline", "create", str(root)])
    assert baseline.exit_code == 0, baseline.output
    (root / "database.conf").write_text("host=attacker")
    (root / "security_policy.txt").unlink()
    (root / ".hidden_backdoor.py").write_text("print('x')")
    (root / "config.json").chmod(0o777)

    scan = runner.invoke(app, ["--config", str(config), "scan", str(root)])
    assert scan.exit_code == 1
    assert "4 changes detected" in scan.output
    assert "Traceback" not in scan.output
    assert "Alerts:" in scan.output
    reports = tmp_path / "reports"
    report = runner.invoke(
        app,
        [
            "--config",
            str(config),
            "report",
            "--format",
            "all",
            "--output-dir",
            str(reports),
        ],
    )
    assert report.exit_code == 0, report.output
    assert len(list(reports.iterdir())) == 3
    engine = init_db(database)
    with Session(engine) as session:
        rule_ids = {alert.rule_id for alert in session.exec(select(Alert)).all()}
    assert {"FIM-001", "FIM-002", "FIM-003", "FIM-004"}.issubset(rule_ids)


def test_all_cli_help_surfaces() -> None:
    runner = CliRunner()
    commands = [
        ["--help"],
        ["baseline", "--help"],
        ["baseline", "create", "--help"],
        ["baseline", "update", "--help"],
        ["scan", "--help"],
        ["monitor", "--help"],
        ["report", "--help"],
        ["alerts", "list", "--help"],
        ["alerts", "show", "--help"],
        ["alerts", "resolve", "--help"],
        ["alerts", "false-positive", "--help"],
        ["alerts", "investigate", "--help"],
    ]
    for command in commands:
        result = runner.invoke(app, command)
        assert result.exit_code == 0, (command, result.output)
