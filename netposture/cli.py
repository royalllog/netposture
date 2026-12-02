"""Command-line entry point: ``netposture scan <snapshot-folder>``."""

import os
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from netposture.snapshot import (
    FileParseStatus,
    InitIssue,
    SnapshotError,
    connect,
    get_init_issues,
    get_parse_status,
    load_snapshot,
)

app = typer.Typer(help="NetPosture: pre-deployment security checks for Cisco configs.")
console = Console()


@app.callback()
def main() -> None:
    """NetPosture: pre-deployment security checks for Cisco configs."""
    # An empty callback makes Typer treat `scan` as a sub-command
    # (`netposture scan ...`) even while it is the only command.


@app.command()
def scan(
    snapshot_dir: Path = typer.Argument(..., help="Folder containing a 'configs' sub-folder."),
    host: str = typer.Option(
        os.environ.get("BATFISH_HOST", "localhost"), help="Batfish host (env: BATFISH_HOST)."
    ),
) -> None:
    """Load a snapshot into Batfish and report any parse problems (HLT-01)."""
    try:
        bf = connect(host)
        with console.status(f"Loading {snapshot_dir} into Batfish..."):
            name = load_snapshot(bf, snapshot_dir)
            statuses = get_parse_status(bf)
            issues = get_init_issues(bf)
    except SnapshotError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(code=2)

    console.print(f"Loaded snapshot [bold]{name}[/] ({len(statuses)} files)\n")
    console.print(_parse_status_table(statuses))
    if issues:
        console.print(_issues_table(issues))
    _print_summary(statuses, issues)


def _parse_status_table(statuses: list[FileParseStatus]) -> Table:
    """Build a table with one row per config file."""
    table = Table(title="File parse status")
    table.add_column("File")
    table.add_column("Device(s)")
    table.add_column("Status")
    for s in statuses:
        colour = "green" if s.ok else "yellow" if "PARTIAL" in s.status else "red"
        table.add_row(s.file, ", ".join(s.devices), f"[{colour}]{s.status}[/]")
    return table


def _issues_table(issues: list[InitIssue]) -> Table:
    """Build a table with one row per unparsed line / conversion problem."""
    table = Table(title="Parse and conversion issues (HLT-01)")
    table.add_column("File")
    table.add_column("Line", justify="right")
    table.add_column("Config text")
    table.add_column("Type")
    table.add_column("Details")
    for i in issues:
        table.add_row(i.file or "-", i.line or "-", i.text or "-", i.issue_type, i.details)
    return table


def _print_summary(statuses: list[FileParseStatus], issues: list[InitIssue]) -> None:
    """Print a one-line verdict."""
    not_ok = [s for s in statuses if not s.ok]
    if not not_ok and not issues:
        console.print("[bold green]All files parsed cleanly.[/]")
    else:
        console.print(
            f"[bold yellow]{len(not_ok)} of {len(statuses)} files not fully parsed, "
            f"{len(issues)} issue(s).[/] Check whether any ignored line matters for security."
        )


if __name__ == "__main__":
    app()
