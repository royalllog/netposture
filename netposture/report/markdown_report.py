"""Markdown output, used for the GitHub Actions job summary."""

from netposture.checks.diff import DiffResult
from netposture.models import Finding, Severity
from netposture.scanner import ScanResult
from netposture.scoring import risk_score, summary_line

ICONS = {Severity.CRITICAL: "🟥", Severity.HIGH: "🟧", Severity.MEDIUM: "🟨", Severity.LOW: "🟦", Severity.INFO: "⬜"}


def _table(findings: list[Finding]) -> str:
    if not findings:
        return "_None._\n"
    rows = ["| Severity | Check | Device | Where | Finding |", "|---|---|---|---|---|"]
    for f in findings:
        where = (f.location or "-").replace("|", "\\|").replace("\n", " ")
        rows.append(f"| {ICONS[f.severity]} {f.severity.name} | {f.check_id} | {f.device or '-'} | {where} | {f.title} |")
    return "\n".join(rows) + "\n"


def _details(findings: list[Finding]) -> str:
    parts = []
    for f in findings:
        if f.severity >= Severity.HIGH:
            parts.append(
                f"<details><summary><b>{f.severity.name} {f.check_id}</b>: {f.title}</summary>\n\n"
                f"**Why it matters:** {f.explanation}\n\n**Evidence**\n```\n{f.evidence}\n```\n"
                f"**Fix**\n```\n{f.fix}\n```\n</details>\n"
            )
    return "\n".join(parts)


def scan_markdown(result: ScanResult) -> str:
    return (
        f"## NetPosture scan: `{result.snapshot_name}`\n\n"
        f"**Risk score: {risk_score(result.findings)}/100** · {summary_line(result.findings)} · "
        f"{len(result.devices)} devices · {result.duration_s}s\n\n"
        + _table(result.findings) + "\n" + _details(result.findings)
    )


def diff_markdown(diff: DiffResult) -> str:
    before, after = risk_score(diff.current.findings), risk_score(diff.proposed.findings)
    lines = [
        "## NetPosture pre-change diff\n",
        f"**Risk score: {before} → {after}** · {len(diff.new)} new finding(s), "
        f"{len(diff.resolved)} resolved, {len(diff.flow_changes)} flow change(s)\n",
        "### New findings introduced by this change\n", _table(diff.new), _details(diff.new),
        "### Findings resolved by this change\n", _table(diff.resolved),
        "### Reachability changes\n",
    ]
    if diff.flow_changes:
        lines.append("| Flow | Before | After |\n|---|---|---|")
        lines += [f"| `{c.flow}` | {c.before} | {c.after} |" for c in diff.flow_changes]
    else:
        lines.append("_No packet is treated differently._")
    return "\n".join(lines) + "\n"
