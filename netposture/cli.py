"""Command-line entry point.

    netposture scan lab/baseline                 # scan a snapshot (policy.yaml found automatically)
    netposture scan lab/bugs/B03                 # scan a seeded bug (baseline + the bug's change)
    netposture diff --current lab/baseline --proposed lab/proposed
"""

import os
import tempfile
from pathlib import Path

import typer
from pydantic import ValidationError
from rich.console import Console

from netposture.bugs import build_bug_snapshot, is_bug_folder
from netposture.models import Severity
from netposture.policy import Policy, find_policy, load_policy
from netposture.report.console import print_scan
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
FailOption = typer.Option("high", help="Exit with code 1 if any finding is at or above: critical/high/medium/low/none.")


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
) -> None:
    """Scan one snapshot and report findings."""
    try:
        result = _run_scan(snapshot_dir, policy, host)
    except (SnapshotError, ValidationError, FileNotFoundError) as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(code=2)
    print_scan(console, result, details=details)
    raise typer.Exit(code=1 if should_fail(result.findings, _fail_level(fail_on)) else 0)


def _run_scan(snapshot_dir: Path, policy_path: Path | None, host: str, name: str | None = None) -> ScanResult:
    """Resolve the policy, handle bug folders, then scan."""
    policy_path = policy_path or find_policy(snapshot_dir) or find_policy(snapshot_dir.parent)
    policy: Policy | None = load_policy(policy_path) if policy_path else None
    bf = connect(host)
    if is_bug_folder(snapshot_dir):
        with tempfile.TemporaryDirectory() as tmp:
            built = build_bug_snapshot(snapshot_dir, DEFAULT_BASELINE, Path(tmp) / snapshot_dir.name)
            return scan_snapshot(bf, built, policy, policy_path, name or f"bug-{snapshot_dir.name}")
    return scan_snapshot(bf, snapshot_dir, policy, policy_path, name)


def _fail_level(value: str) -> Severity | None:
    try:
        return FAIL_LEVELS[value.lower()]
    except KeyError:
        raise typer.BadParameter(f"--fail-on must be one of {', '.join(FAIL_LEVELS)}")


if __name__ == "__main__":
    app()
