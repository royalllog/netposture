"""Coloured terminal output with rich."""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from netposture.models import Finding, Severity
from netposture.scanner import ScanResult
from netposture.scoring import risk_score, summary_line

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
            f"[{COLOURS[f.severity]}]{f.severity.name}[/]", f.check_id, f.device or "-",
            f.location or "-", f.title,
        )
    return table


def print_finding(console: Console, finding: Finding) -> None:
    body = (
        f"[bold]Why it matters:[/] {finding.explanation}\n\n"
        f"[bold]Evidence:[/]\n{finding.evidence}\n\n"
        f"[bold]Fix:[/]\n{finding.fix}"
    )
    console.print(Panel(
        body,
        title=f"[{COLOURS[finding.severity]}]{finding.severity.name}[/] {finding.check_id} · {finding.title}",
        subtitle=f"{finding.device or 'network'} · {finding.location or ''}",
        expand=True,
    ))
