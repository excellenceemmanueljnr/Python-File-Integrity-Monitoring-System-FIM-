"""Autoescaped, dependency-free HTML report generation."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlmodel import Session

from fim.reporting.common import report_data

DEFAULT_TEMPLATE_DIR = Path(__file__).resolve().parents[3] / "templates"


def generate_html_report(
    session: Session,
    since: datetime | None = None,
    *,
    output_dir: Path = Path("reports"),
    template_dir: Path = DEFAULT_TEMPLATE_DIR,
) -> Path:
    data = report_data(session, since)
    environment = Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=select_autoescape(enabled_extensions=("html", "j2"), default=True),
    )
    template = environment.get_template("report.html.j2")
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S-%f")
    path = output_dir / f"{timestamp}-report.html"
    path.write_text(template.render(report=data), encoding="utf-8")
    return path
