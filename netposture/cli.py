"""Command-line entry point.

    netposture scan lab/baseline                       # policy.yaml is found automatically
    netposture scan lab/bugs/B09 --html report.html    # a seeded bug (baseline + its change)
    netposture diff --current lab/baseline --proposed lab/proposed
    netposture ui                                      # web interface (needs: pip install -e ".[ui]")

Exit codes: 0 = OK, 1 = findings at/above --fail-on (CI should block), 2 = error.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import typer
from pydantic import ValidationError
from rich.console import Console

from netposture.bugs import build_bug_snapshot, is_bug_folder
from netposture.checks.diff import DiffResult, diff_snapshots
from netposture.explain import explain_findings
from netposture.models import Severity
from netposture.policy import Policy, find_policy, load_policy
from netposture.report.console import print_diff, print_scan
from netposture.report.html_report import render_html
from netposture.report.json_report import diff_to_dict, scan_to_dict, to_json
from netposture.report.markdown_report import diff_markdown, scan_markdown
from netposture.scanner import ScanResult, scan_snapshot
from netposture.scoring import should_fail
from netposture.snapshot import SnapshotError, connect

app = typer.Typer(help="NetPosture: pre-deployment security checks for Cisco configs.", add_completion=False)
console = Console()

DEFAULT_BASELINE = Path("lab/baseline")
FAIL_LEVELS = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
               "low": Severity.LOW, "none": None}

HostOption = typer.Option(os.environ.get("BATFISH_HOST", "localhost"), help="Batfish host (env: BATFISH_HOST).")
PolicyOption = typer.Option(None, help="Security intent file. Default: policy.yaml next to or above the snapshot.")
FailOption = typer.Option("high", help="Exit 1 if a finding is at or above: critical/high/medium/low/none.")
JsonOption = typer.Option(None, "--json", help="Write a JSON report to this file.")
HtmlOption = typer.Option(None, "--html", help="Write a self-contained HTML report to this file.")
MarkdownOption = typer.Option(None, "--markdown", help="Write a Markdown summary (for CI) to this file.")


@app.callback()
def main() -> None:
    """NetPosture: pre-deployment security checks for Cisco configs."""


@app.command()
def scan(
    snapshot_dir: Path = typer.Argument(..., help="Folder with a 'configs' sub-folder, or a lab/bugs/<id> folder."),
    policy: Path | None = PolicyOption,
    host: str = HostOption,
    fail_on: str = FailOption,
    details: bool = typer.Option(False, help="Show why/evidence/fix for every finding, not just HIGH+."),
    explain: bool = typer.Option(False, help="Add LLM explanations to HIGH+ findings (redacted; needs an API key)."),
    json_out: Path | None = JsonOption,
    html_out: Path | None = HtmlOption,
    markdown_out: Path | None = MarkdownOption,
) -> None:
    """Scan one snapshot and report findings."""
    threshold = _fail_level(fail_on)
    try:
        result = _run_scan(snapshot_dir, policy, host)
    except (SnapshotError, ValidationError, FileNotFoundError) as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(code=2)
    if explain:
        error = explain_findings(result.findings, Severity.HIGH)
        if error:
            console.print(f"[yellow]--explain skipped:[/] {error}")
    print_scan(console, result, details=details)
    _write(json_out, lambda: to_json(scan_to_dict(result)))
    _write(html_out, lambda: render_html(result))
    _write(markdown_out, lambda: scan_markdown(result))
    raise typer.Exit(code=1 if should_fail(result.findings, threshold) else 0)


@app.command()
def diff(
    current: Path = typer.Option(..., help="Snapshot running today (e.g. lab/baseline)."),
    proposed: Path = typer.Option(..., help="Snapshot you want to deploy (or a lab/bugs/<id> folder)."),
    policy: Path | None = PolicyOption,
    host: str = HostOption,
    fail_on: str = typer.Option("high", help="Exit 1 if a NEW finding is at or above this severity."),
    json_out: Path | None = JsonOption,
    html_out: Path | None = HtmlOption,
    markdown_out: Path | None = MarkdownOption,
) -> None:
    """Compare current vs proposed configs: new risks, fixed risks, changed traffic flows."""
    threshold = _fail_level(fail_on)
    try:
        result = _run_diff(current, proposed, policy, host)
    except (SnapshotError, ValidationError, FileNotFoundError) as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(code=2)
    print_diff(console, result)
    _write(json_out, lambda: to_json(diff_to_dict(result)))
    _write(html_out, lambda: render_html(result.proposed, result))
    _write(markdown_out, lambda: diff_markdown(result))
    raise typer.Exit(code=1 if should_fail(result.new, threshold) else 0)


@app.command()
def ui(port: int = typer.Option(8501, help="Port for the web page.")) -> None:
    """Open the web interface: upload a config change and see its effect on a network map."""
    try:
        import streamlit  # noqa: F401  (only checking that it is installed)
    except ImportError:
        console.print('[bold red]Error:[/] the web interface needs Streamlit: pip install -e ".[ui]"')
        raise typer.Exit(code=2)
    app_file = Path(__file__).with_name("app.py")
    console.print(f"Starting the web interface on http://localhost:{port}  (Ctrl+C to stop)")
    command = [sys.executable, "-m", "streamlit", "run", str(app_file), "--server.port", str(port)]
    raise typer.Exit(code=subprocess.call(command))


def _resolve_policy(snapshot_dir: Path, policy_path: Path | None) -> tuple[Policy | None, Path | None]:
    path = policy_path or find_policy(snapshot_dir) or find_policy(snapshot_dir.parent)
    return (load_policy(path) if path else None), path


def _run_scan(snapshot_dir: Path, policy_path: Path | None, host: str) -> ScanResult:
    """Resolve the policy, expand bug folders, then scan."""
    policy, policy_path = _resolve_policy(snapshot_dir, policy_path)
    bf = connect(host)
    with tempfile.TemporaryDirectory() as tmp:
        snapshot, name = _expand(snapshot_dir, Path(tmp))
        return scan_snapshot(bf, snapshot, policy, policy_path, name)


def _run_diff(current: Path, proposed: Path, policy_path: Path | None, host: str) -> DiffResult:
    policy, policy_path = _resolve_policy(current, policy_path)
    bf = connect(host)
    with tempfile.TemporaryDirectory() as tmp:
        proposed_snapshot, _ = _expand(proposed, Path(tmp))
        return diff_snapshots(bf, current, proposed_snapshot, policy, policy_path)


def _expand(snapshot_dir: Path, tmp: Path) -> tuple[Path, str | None]:
    """A lab/bugs/<id> folder only holds changed files: build baseline + change in tmp."""
    if is_bug_folder(snapshot_dir):
        built = build_bug_snapshot(snapshot_dir, DEFAULT_BASELINE, tmp / snapshot_dir.name)
        return built, f"bug-{snapshot_dir.name}"
    return snapshot_dir, None


def _write(path: Path | None, render) -> None:
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render(), encoding="utf-8")
        console.print(f"Wrote {path}")


def _fail_level(value: str) -> Severity | None:
    try:
        return FAIL_LEVELS[value.lower()]
    except KeyError:
        raise typer.BadParameter(f"--fail-on must be one of {', '.join(FAIL_LEVELS)}")


if __name__ == "__main__":
    app()
