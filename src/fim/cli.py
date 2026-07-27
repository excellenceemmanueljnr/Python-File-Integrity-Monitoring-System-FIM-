"""Command-line interface for FIM."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from sqlalchemy.engine import Engine
from sqlmodel import Session

from fim.config import FimConfig, FimConfigError, load_config
from fim.detections.pipeline import create_alerts
from fim.detections.rules import load_detection_config
from fim.integrity.baseline import FIMBaselineError, create_baseline, update_baseline
from fim.integrity.comparator import compare_to_baseline
from fim.models.baseline import BaselineSummary
from fim.models.event import AuditLog
from fim.monitoring.watcher import start_monitoring
from fim.reporting.csv_report import generate_csv_report
from fim.reporting.html_report import generate_html_report
from fim.reporting.json_report import generate_json_report
from fim.storage.database import (
    get_alert,
    init_db,
    list_alerts,
    update_alert_status,
)

app = typer.Typer(help="Security-focused file integrity monitoring.")
baseline_app = typer.Typer(help="Create and update trusted filesystem snapshots.")
app.add_typer(baseline_app, name="baseline")
alerts_app = typer.Typer(help="Inspect and manage detection alerts.")
app.add_typer(alerts_app, name="alerts")
console = Console()
DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config" / "default.yml"
DEFAULT_RULES = Path(__file__).resolve().parents[2] / "config" / "detection-rules.yml"
GLOBAL_CONFIG_PATH = DEFAULT_CONFIG


@app.callback()
def main(
    config_path: Annotated[Path, typer.Option("--config")] = DEFAULT_CONFIG,
    verbose: Annotated[bool, typer.Option("--verbose")] = False,
    quiet: Annotated[bool, typer.Option("--quiet")] = False,
) -> None:
    """Configure global FIM command options."""

    global GLOBAL_CONFIG_PATH
    GLOBAL_CONFIG_PATH = config_path
    if verbose and quiet:
        console.print("[red]--verbose and --quiet are mutually exclusive[/red]")
        raise typer.Exit(code=2)


def _summary_table(summary: BaselineSummary) -> Table:
    table = Table(show_header=False)
    table.add_row("Files scanned", str(summary.total_files))
    table.add_row("Files skipped", str(summary.skipped_files))
    table.add_row("Total size", f"{summary.total_size / (1024 * 1024):.2f} MB")
    table.add_row("Duration", f"{summary.duration:.2f}s")
    table.add_row("Database", str(summary.database_path))
    return table


def _config(path: Path | None = None) -> FimConfig:
    selected = path or GLOBAL_CONFIG_PATH
    try:
        return load_config(selected)
    except FimConfigError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=2) from exc


@baseline_app.command("create")
def baseline_create(
    path: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    config_path: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Create a trusted baseline for PATH."""

    try:
        summary = create_baseline(path, _config(config_path))
    except FIMBaselineError as exc:
        console.print(f"[red]Baseline error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print("[green]Baseline created[/green]")
    console.print(_summary_table(summary))


@baseline_app.command("update")
def baseline_update(
    path: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    reason: Annotated[str, typer.Option("--reason", help="Required audit justification.")],
    config_path: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Replace a trusted baseline with an audited reason."""

    try:
        summary = update_baseline(path, reason, _config(config_path))
    except FIMBaselineError as exc:
        console.print(f"[red]Baseline error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print("[green]Baseline updated[/green]")
    console.print(_summary_table(summary))


@app.command("scan")
def scan(
    path: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    config_path: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Compare PATH with its trusted baseline."""

    config = _config(config_path)
    engine = init_db(config.database_path)
    with Session(engine) as session:
        result = compare_to_baseline(path, config, session)
        rules = load_detection_config(DEFAULT_RULES)
        rules.database_path = config.database_path
        alerts = create_alerts(result.events, rules, session)
        severity_counts: dict[str, int] = {}
        for alert in alerts:
            severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
        session.commit()
    console.print(f"Scan complete — {len(result.events)} changes detected")
    table = Table("Change type", "Count")
    for change_type, count in sorted(result.counts.items()):
        table.add_row(change_type, str(count))
    console.print(table)
    console.print(f"Scan ID: {result.scan_id[:8]}")
    if severity_counts:
        console.print(
            "Alerts: "
            + ", ".join(f"{key}={value}" for key, value in sorted(severity_counts.items()))
        )
    if result.events:
        raise typer.Exit(code=1)


def _alerts_session(config_path: Path | None) -> tuple[Engine, FimConfig]:
    config = _config(config_path)
    return init_db(config.database_path), config


@alerts_app.command("list")
def alerts_list(
    status: Annotated[str | None, typer.Option("--status")] = None,
    severity: Annotated[str | None, typer.Option("--severity")] = None,
    since: Annotated[datetime | None, typer.Option("--since")] = None,
    config_path: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """List alerts with optional filters."""

    engine, _ = _alerts_session(config_path)
    with Session(engine) as session:
        alerts = list_alerts(session, status=status, severity=severity, since=since)
        table = Table("ID", "Rule", "Severity", "File", "Status")
        for alert in alerts:
            table.add_row(
                str(alert.id), alert.rule_id, alert.severity, alert.file_path, alert.status
            )
        console.print(table)


@alerts_app.command("show")
def alerts_show(
    alert_id: int,
    config_path: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Show full details for an alert."""

    engine, _ = _alerts_session(config_path)
    with Session(engine) as session:
        alert = get_alert(session, alert_id)
        if alert is None:
            console.print(f"[red]Alert {alert_id} not found[/red]")
            raise typer.Exit(code=2)
        for key, value in alert.model_dump().items():
            console.print(f"{key}: {value}")


def _transition(alert_id: int, status: str, note: str | None, config_path: Path | None) -> None:
    engine, _ = _alerts_session(config_path)
    with Session(engine) as session:
        try:
            alert = update_alert_status(session, alert_id, status, note)
        except LookupError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=2) from exc
        session.add(
            AuditLog(
                action="alert.status_changed",
                reason=note.strip() if note and note.strip() else f"Status changed to {status}",
                actor="cli",
            )
        )
        session.commit()
        console.print(f"Alert {alert.id} status: {status}")


@alerts_app.command("resolve")
def alerts_resolve(
    alert_id: int,
    note: Annotated[str, typer.Option("--note")],
    config_path: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Resolve an alert with an analyst note."""

    _transition(alert_id, "Resolved", note, config_path)


@alerts_app.command("false-positive")
def alerts_false_positive(
    alert_id: int,
    note: Annotated[str, typer.Option("--note")],
    config_path: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Mark an alert as a false positive with a note."""

    _transition(alert_id, "False Positive", note, config_path)


@alerts_app.command("investigate")
def alerts_investigate(
    alert_id: int,
    config_path: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Move an alert into investigation."""

    _transition(alert_id, "Investigating", None, config_path)


@app.command("report")
def report(
    format_name: Annotated[str, typer.Option("--format", help="json, csv, html, or all")] = "all",
    since: Annotated[datetime | None, typer.Option("--since")] = None,
    output_dir: Annotated[Path, typer.Option("--output-dir")] = Path("reports"),
    config_path: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Generate security reports from stored alerts and events."""

    selected = format_name.lower()
    if selected not in {"json", "csv", "html", "all"}:
        console.print("[red]Format must be json, csv, html, or all[/red]")
        raise typer.Exit(code=2)
    engine, _ = _alerts_session(config_path)
    paths: list[Path] = []
    with Session(engine) as session:
        if selected in {"json", "all"}:
            data = generate_json_report(session, since, output_dir=output_dir)
            paths.append(Path(str(data["report_path"])))
        if selected in {"csv", "all"}:
            paths.append(generate_csv_report(session, since, output_dir=output_dir))
        if selected in {"html", "all"}:
            paths.append(generate_html_report(session, since, output_dir=output_dir))
    for path in paths:
        console.print(f"Report written: {path}")


@app.command("monitor")
def monitor(
    config_path: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Monitor all configured paths in real time."""

    config = _config(config_path)
    if not config.monitored_paths:
        console.print("[red]No monitored_paths are configured[/red]")
        raise typer.Exit(code=2)
    rules = load_detection_config(DEFAULT_RULES)
    rules.database_path = config.database_path
    engine = init_db(config.database_path)
    with Session(engine) as session:
        start_monitoring(config.monitored_paths, config, rules, session, console=console)


if __name__ == "__main__":
    app()
