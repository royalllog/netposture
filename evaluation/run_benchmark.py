"""Seeded-misconfiguration benchmark: how many of the lab bugs does NetPosture catch?

    python evaluation/run_benchmark.py

1. Scan the clean baseline. Any HIGH/CRITICAL finding there is a FALSE POSITIVE.
2. For each lab/bugs/<id>: build baseline + the bug's change, scan it, and keep only the
   findings that are NEW compared with the baseline. The bug counts as DETECTED if one of
   its expected checks is among the new findings.
3. Write evaluation/results.md (and results.json) with the measured numbers.

Only these measured numbers belong on a resume.
"""

import json
import os
import platform
import sys
import tempfile
from datetime import date
from pathlib import Path

import pybatfish

from netposture import __version__
from netposture.bugs import build_bug_snapshot, load_bug
from netposture.checks.hardening import HARDENING_RULES
from netposture.models import Severity
from netposture.policy import load_policy
from netposture.scanner import scan_snapshot
from netposture.scoring import risk_score, summary_line
from netposture.snapshot import connect

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / "lab"
OUT_MD = ROOT / "evaluation" / "results.md"
OUT_JSON = ROOT / "evaluation" / "results.json"


def main() -> int:
    policy = load_policy(LAB / "policy.yaml")
    bf = connect(os.environ.get("BATFISH_HOST", "localhost"))

    print("Scanning baseline ...")
    baseline = scan_snapshot(bf, LAB / "baseline", policy, LAB / "policy.yaml", name="bench-baseline")
    baseline_keys = {f.key() for f in baseline.findings}
    false_positives = [f for f in baseline.findings if f.severity >= Severity.HIGH]

    rows = []
    for folder in sorted((LAB / "bugs").iterdir()):
        if not (folder / "expected.yaml").is_file():
            continue
        spec = load_bug(folder)
        with tempfile.TemporaryDirectory() as tmp:
            snapshot = build_bug_snapshot(folder, LAB / "baseline", Path(tmp) / spec.bug_id)
            result = scan_snapshot(bf, snapshot, policy, LAB / "policy.yaml", name=f"bench-{spec.bug_id}")
        new = [f for f in result.findings if f.key() not in baseline_keys]
        fired = sorted({f.check_id for f in new})
        matched = sorted(set(fired) & set(spec.expected_checks))
        rows.append({
            "id": spec.bug_id,
            "title": spec.title,
            "expected": spec.expected_checks,
            "matched": matched,
            "all_new_checks": fired,
            "detected": bool(matched),
            "top_severity": max((f.severity for f in new), default=Severity.INFO).name,
            "risk_score": risk_score(result.findings),
            "scan_seconds": result.duration_s,
        })
        print(f"  {spec.bug_id}: {'DETECTED' if matched else 'MISSED'}  new={fired}  ({result.duration_s}s)")

    summary = {
        "date": date.today().isoformat(),
        "netposture_version": __version__,
        "pybatfish_version": pybatfish.__version__,
        "python": platform.python_version(),
        "devices": len(baseline.devices),
        "hardening_rules": len(HARDENING_RULES),
        "bugs": len(rows),
        "detected": sum(r["detected"] for r in rows),
        "fully_matched": sum(set(r["expected"]) <= set(r["all_new_checks"]) for r in rows),
        "baseline_false_positives_high_critical": len(false_positives),
        "baseline_summary": summary_line(baseline.findings),
        "baseline_scan_seconds": baseline.duration_s,
        "avg_scan_seconds": round(sum(r["scan_seconds"] for r in rows) / max(len(rows), 1), 1),
        "results": rows,
    }
    OUT_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    OUT_MD.write_text(render_markdown(summary, false_positives), encoding="utf-8")
    print(f"\nDetected {summary['detected']}/{summary['bugs']} bugs, "
          f"{summary['baseline_false_positives_high_critical']} HIGH/CRITICAL false positives. "
          f"Wrote {OUT_MD.relative_to(ROOT)}")
    return 0 if summary["detected"] == summary["bugs"] and not false_positives else 1


def render_markdown(s: dict, false_positives) -> str:
    lines = [
        "# Benchmark results",
        "",
        f"Measured on {s['date']} with NetPosture {s['netposture_version']}, pybatfish {s['pybatfish_version']}, "
        f"Python {s['python']}, Batfish `batfish/allinone` in Docker. Re-run: `python evaluation/run_benchmark.py`.",
        "",
        "## Summary",
        "",
        "| Metric | Result |",
        "|---|---|",
        f"| Seeded misconfigurations detected | **{s['detected']} / {s['bugs']}** ({100 * s['detected'] // s['bugs']}%) |",
        f"| Bugs where *every* expected check fired | {s['fully_matched']} / {s['bugs']} |",
        f"| HIGH/CRITICAL false positives on the clean baseline | **{s['baseline_false_positives_high_critical']}** |",
        f"| Baseline findings | {s['baseline_summary']} |",
        f"| Lab size | {s['devices']} devices (5 routers, 1 L3 switch, 3 access switches) |",
        f"| Hardening rules | {s['hardening_rules']} |",
        f"| Scan time (baseline / average per bug) | {s['baseline_scan_seconds']}s / {s['avg_scan_seconds']}s |",
        "",
        "A bug counts as **detected** when at least one of its expected checks produces a finding that is "
        "*new* compared with the clean baseline (so a check that always fires cannot inflate the score).",
        "",
        "## Per bug",
        "",
        "| Bug | Seeded misconfiguration | Expected | New findings (check IDs) | Result | Top severity | Time |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in s["results"]:
        lines.append(
            f"| {r['id']} | {r['title']} | {', '.join(r['expected'])} | {', '.join(r['all_new_checks']) or '-'} | "
            f"{'✅ detected' if r['detected'] else '❌ missed'} | {r['top_severity']} | {r['scan_seconds']}s |"
        )
    lines += [
        "",
        "## Notes on partial matches",
        "",
    ]
    partial = [r for r in s["results"] if r["detected"] and not set(r["expected"]) <= set(r["all_new_checks"])]
    if not partial:
        lines.append("Every expected check fired for every bug.")
    for r in partial:
        missing = sorted(set(r["expected"]) - set(r["all_new_checks"]))
        lines.append(f"- **{r['id']}**: detected via {', '.join(r['matched'])}; {', '.join(missing)} did not fire. "
                     + NOTES.get((r["id"], tuple(missing)), ""))
    if false_positives:
        lines += ["", "## False positives on the baseline", ""]
        lines += [f"- {f.severity.name} {f.check_id} {f.device}: {f.title}" for f in false_positives]
    return "\n".join(lines) + "\n"


NOTES = {
    ("B11", ("EXP-02",)): (
        "By design: the guest ACL now lets guests reach the admin subnet (SEG-01 fires), but every "
        "device's VTY `access-class MGMT-ONLY` still rejects non-admin sources, so SSH is not actually "
        "exposed. EXP-02 checks both layers and correctly stays quiet."
    ),
}


if __name__ == "__main__":
    sys.exit(main())
