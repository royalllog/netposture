"""End-to-end tests against a real Batfish service (skipped if Batfish is not running).

Start Batfish first:  docker compose up -d

The tests use a frozen copy of the clean lab (tests/fixtures/lab_baseline), not
lab/baseline itself: a pull request that changes the live configs should be judged by
the scan step in CI, not make the tool's own tests fail.
"""

import os
import tempfile
from pathlib import Path

import pytest

from netposture.bugs import build_bug_snapshot
from netposture.checks.diff import diff_snapshots
from netposture.models import Severity
from netposture.policy import load_policy
from netposture.scanner import scan_snapshot
from netposture.snapshot import SnapshotError, connect

LAB = Path(__file__).parent.parent / "lab"
BASELINE = Path(__file__).parent / "fixtures" / "lab_baseline"
POLICY_PATH = LAB / "policy.yaml"


@pytest.fixture(scope="module")
def bf():
    try:
        return connect(os.environ.get("BATFISH_HOST", "localhost"))
    except SnapshotError:
        pytest.skip("Batfish is not running (docker compose up -d)")


@pytest.fixture(scope="module")
def policy():
    return load_policy(POLICY_PATH)


def scan_bug(bf, policy, bug_id: str):
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = build_bug_snapshot(LAB / "bugs" / bug_id, BASELINE, Path(tmp) / bug_id)
        return scan_snapshot(bf, snapshot, policy, name=f"test-{bug_id}")


def test_baseline_has_no_high_or_critical(bf, policy) -> None:
    result = scan_snapshot(bf, BASELINE, policy, name="test-baseline")
    serious = [f for f in result.findings if f.severity >= Severity.HIGH]
    assert serious == [], [f.title for f in serious]
    assert len(result.devices) == 9


@pytest.mark.parametrize("bug_id, check_id", [
    ("B01", "ACL-01"),   # shadowed deny on the edge
    ("B03", "RTE-01"),   # OSPF area mismatch
    ("B06", "RTE-04"),   # null route blackholes servers
    ("B09", "EXP-03"),   # static NAT publishes the finance DB
    ("B10", "ACL-03"),   # ACL applied in the wrong direction
])
def test_seeded_bug_is_detected(bf, policy, bug_id: str, check_id: str) -> None:
    result = scan_bug(bf, policy, bug_id)
    assert check_id in {f.check_id for f in result.findings}


def test_diff_reports_new_exposure(bf, policy) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        proposed = build_bug_snapshot(LAB / "bugs" / "B09", BASELINE, Path(tmp) / "B09")
        result = diff_snapshots(bf, BASELINE, proposed, policy, POLICY_PATH)
    assert {"EXP-01", "EXP-03"} <= {f.check_id for f in result.new}
    assert not result.resolved
    assert any(c.after != c.before for c in result.flow_changes)
