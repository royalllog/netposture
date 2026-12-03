"""Coloured terminal output with rich."""

from typing import TYPE_CHECKING

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from netposture.models import Finding, Severity
from netposture.scanner import ScanResult
from netposture.scoring import risk_score, summary_line

if TYPE_CHECKING:  # only for the type hint; avoids a circular import at runtime
    from netposture.checks.diff import DiffResult

COLOURS = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def print_scan(console: Console, result: ScanResult, details: bool = False) -> None:
    """Summary panel, findings table, then the why/fix for every HIGH and CRITICAL."""
    score = risk_score(result.findings)
    console.print(Panel.fit(
        f"Snapshot [bold]{result.snapshot_name}[/]  ·  {len(result.devices)} devices  ·  "
        f"{result.duration_s}s\nPolicy: {result.policy_path or 'none (segmentation/exposure checks skipped)'}\n"
        f"Risk score: [bold]{score}/100[/]  ·  {summary_line(result.findings)}",
        title="NetPosture scan",
    ))
    if not result.findings:
        console.print("[bold green]No findings.[/]")
        return
    console.print(findings_table(result.findings))
    min_detail = Severity.INFO if details else Severity.HIGH
    for finding in result.findings:
        if finding.severity >= min_detail:
            print_finding(console, finding)


def findings_table(findings: list[Finding], title: str = "Findings") -> Table:
    table = Table(title=title, show_lines=False)
    table.add_column("Severity")
    table.add_column("Check")
    table.add_column("Device")
    table.add_column("Where", overflow="fold")
    table.add_column("Finding", overflow="fold")
    for f in findings:
        table.add_row(
            f"[{COLOURS[f.severity]}]{f.severity.name}[/]", f.check_id, escape(f.device or "-"),
            escape(f.location or "-"), escape(f.title),
        )
    return table


def print_diff(console: Console, diff: "DiffResult") -> None:
    """New / resolved findings and reachability changes between two snapshots."""
    before, after = risk_score(diff.current.findings), risk_score(diff.proposed.findings)
    console.print(Panel.fit(
        f"Risk score [bold]{before} -> {after}[/]  ·  [bold]{len(diff.new)}[/] new finding(s)  ·  "
        f"{len(diff.resolved)} resolved  ·  {len(diff.flow_changes)} flow change(s)",
        title="NetPosture pre-change diff",
    ))
    if diff.new:
        console.print(findings_table(diff.new, "NEW findings introduced by this change"))
        for finding in diff.new:
            if finding.severity >= Severity.HIGH:
                print_finding(console, finding)
    else:
        console.print("[bold green]No new findings.[/]")
    if diff.resolved:
        console.print(findings_table(diff.resolved, "Findings RESOLVED by this change"))
    if diff.flow_changes:
        table = Table(title="Reachability changes (Batfish differentialReachability)")
        table.add_column("Flow", overflow="fold")
        table.add_column("Before")
        table.add_column("After")
        for change in diff.flow_changes:
            table.add_row(escape(change.flow), change.before, change.after)
        console.print(table)


def print_finding(console: Console, finding: Finding) -> None:
    # escape(): config text and Batfish traces contain [brackets], which rich would
    # otherwise treat as colour markup and silently delete.
    body = (
        f"[bold]Why it matters:[/] {escape(finding.explanation)}\n\n"
        + (f"[bold]AI explanation:[/] {escape(finding.ai_explanation)}\n\n" if finding.ai_explanation else "")
        + f"[bold]Evidence:[/]\n{escape(finding.evidence)}\n\n"
        f"[bold]Fix:[/]\n{escape(finding.fix)}"
    )
    console.print(Panel(
        body,
        title=f"[{COLOURS[finding.severity]}]{finding.severity.name}[/] {finding.check_id} · {escape(finding.title)}",
        subtitle=escape(f"{finding.device or 'network'} · {finding.location or ''}"),
        expand=True,
    ))
