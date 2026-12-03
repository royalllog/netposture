"""Machine-readable JSON output (used by CI and the benchmark)."""

import json
from dataclasses import asdict

from netposture import __version__
from netposture.checks.diff import DiffResult
from netposture.scanner import ScanResult
from netposture.scoring import count_by_severity, risk_score


def scan_to_dict(result: ScanResult) -> dict:
    return {
        "tool": "netposture",
        "version": __version__,
        "snapshot": result.snapshot_name,
        "snapshot_dir": str(result.snapshot_dir),
        "policy": str(result.policy_path) if result.policy_path else None,
        "devices": result.devices,
        "duration_s": result.duration_s,
        "risk_score": risk_score(result.findings),
        "counts": {sev.name: n for sev, n in count_by_severity(result.findings).items()},
        "findings": [f.to_dict() for f in result.findings],
    }


def diff_to_dict(diff: DiffResult) -> dict:
    return {
        "tool": "netposture",
        "version": __version__,
        "current": scan_to_dict(diff.current),
        "proposed": scan_to_dict(diff.proposed),
        "new_findings": [f.to_dict() for f in diff.new],
        "resolved_findings": [f.to_dict() for f in diff.resolved],
        "flow_changes": [asdict(c) for c in diff.flow_changes],
    }


def to_json(data: dict) -> str:
    return json.dumps(data, indent=2)
