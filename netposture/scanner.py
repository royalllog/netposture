"""Run a full scan of one snapshot: load -> gather facts -> run checks -> sorted findings."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from pybatfish.client.session import Session

from netposture.checks import run_checks
from netposture.configs import load_device_configs
from netposture.context import CheckContext
from netposture.facts import NetworkFacts, gather_facts
from netposture.models import Finding
from netposture.policy import Policy
from netposture.snapshot import load_snapshot

# Called with a short message as each stage of a scan starts (used by the web interface).
StepCallback = Callable[[str], None]


@dataclass
class ScanResult:
    snapshot_name: str
    snapshot_dir: Path
    devices: list[str]
    findings: list[Finding]
    duration_s: float
    policy_path: Path | None = None
    meta: dict = field(default_factory=dict)
    facts: NetworkFacts | None = None   # kept so the web interface can draw the map


def scan_snapshot(
    bf: Session,
    snapshot_dir: Path,
    policy: Policy | None = None,
    policy_path: Path | None = None,
    name: str | None = None,
    on_step: StepCallback | None = None,
) -> ScanResult:
    """Load `snapshot_dir` into Batfish and run every check against it."""
    step = on_step or (lambda _message: None)
    started = time.perf_counter()
    step("building the virtual network in Batfish")
    snapshot_name = load_snapshot(bf, snapshot_dir, name)
    step("reading the config text")
    configs = load_device_configs(snapshot_dir)
    step("learning interfaces, routes and zones")
    facts = gather_facts(bf, configs, policy)
    step("running the checks")
    ctx = CheckContext(bf, snapshot_dir, snapshot_name, configs, facts, policy)
    findings = sorted(run_checks(ctx), key=lambda f: (-f.severity, f.check_id, f.device or ""))
    return ScanResult(
        snapshot_name=snapshot_name,
        snapshot_dir=snapshot_dir,
        devices=sorted(configs),
        findings=findings,
        duration_s=round(time.perf_counter() - started, 1),
        policy_path=policy_path,
        facts=facts,
    )
