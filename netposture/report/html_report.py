"""Single self-contained HTML report (no external CSS/JS), rendered with Jinja2."""

from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from netposture import __version__
from netposture.checks.diff import DiffResult
from netposture.models import Severity
from netposture.scanner import ScanResult
from netposture.scoring import count_by_severity, risk_score

TEMPLATES = Path(__file__).parent / "templates"


def _env() -> Environment:
    # autoescape: config text like "<hidden>" or "^C" is shown as text, never as HTML.
    return Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]))


def render_html(result: ScanResult, diff: DiffResult | None = None) -> str:
    template = _env().get_template("report.html.j2")
    return template.render(
        result=result,
        diff=diff,
        score=risk_score(result.findings),
        counts=count_by_severity(result.findings),
        before_score=risk_score(diff.current.findings) if diff else None,
        Severity=Severity,
        version=__version__,
        generated=datetime.now().strftime("%Y-%m-%d %H:%M"),
    )
