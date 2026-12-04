"""Pre-change validation: compare a current snapshot with a proposed one.

This is the "stop the mistake before it goes live" feature. It reports:
  * NEW findings the change would introduce,
  * RESOLVED findings the change would fix,
  * flows whose reachability changes (Batfish differentialReachability).
"""

from dataclasses import dataclass, field
from pathlib import Path

from pybatfish.client.session import Session

from netposture.models import Finding
from netposture.policy import Policy
from netposture.scanner import ScanResult, StepCallback, scan_snapshot

CURRENT, PROPOSED = "current", "proposed"


@dataclass
class FlowChange:
    """A packet that is treated differently after the change."""

    flow: str
    before: str     # disposition in the current network, e.g. DENIED_IN / NO_ROUTE
    after: str      # disposition in the proposed network, e.g. DELIVERED_TO_SUBNET
    trace: str      # how it travels in the proposed network
    src_node: str = ""   # where the packet enters the network
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: str = ""
    protocol: str = ""


@dataclass
class DiffResult:
    current: ScanResult
    proposed: ScanResult
    new: list[Finding]
    resolved: list[Finding]
    flow_changes: list[FlowChange] = field(default_factory=list)


def compare_findings(current: list[Finding], proposed: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """(new, resolved): findings only in proposed, and findings only in current."""
    current_keys = {f.key() for f in current}
    proposed_keys = {f.key() for f in proposed}
    new = [f for f in proposed if f.key() not in current_keys]
    resolved = [f for f in current if f.key() not in proposed_keys]
    return new, resolved


def reachability_changes(bf: Session, max_flows: int = 25) -> list[FlowChange]:
    """Batfish question: differentialReachability.

    Batfish searches every possible packet and returns examples that succeed in one
    snapshot but not in the other: new paths opened, or working paths broken.
    """
    frame = bf.q.differentialReachability(maxTraces=1).answer(
        snapshot=PROPOSED, reference_snapshot=CURRENT
    ).frame()
    changes = []
    for _, row in frame.head(max_flows).iterrows():
        after_traces, before_traces = row["Snapshot_Traces"], row["Reference_Traces"]
        flow = row["Flow"]
        changes.append(FlowChange(
            flow=str(flow),
            before=str(before_traces[0].disposition) if len(before_traces) else "?",
            after=str(after_traces[0].disposition) if len(after_traces) else "?",
            trace=str(after_traces[0]) if len(after_traces) else "",
            src_node=str(flow.ingressNode or ""),
            src_ip=str(flow.srcIp),
            dst_ip=str(flow.dstIp),
            dst_port=str(flow.dstPort or ""),
            protocol=str(flow.ipProtocol or ""),
        ))
    return changes


def diff_snapshots(
    bf: Session,
    current_dir: Path,
    proposed_dir: Path,
    policy: Policy | None,
    policy_path: Path | None,
    on_step: StepCallback | None = None,
) -> DiffResult:
    """Scan both snapshots, then compare findings and reachability.

    `on_step` (optional) is called with a short message as each stage starts, so a
    user interface can show progress.
    """
    step = on_step or (lambda _message: None)
    current = scan_snapshot(bf, current_dir, policy, policy_path, name=CURRENT,
                            on_step=lambda m: step(f"Network today: {m}"))
    proposed = scan_snapshot(bf, proposed_dir, policy, policy_path, name=PROPOSED,
                             on_step=lambda m: step(f"Proposed network: {m}"))
    step("Comparing findings and searching for traffic that changed")
    new, resolved = compare_findings(current.findings, proposed.findings)
    return DiffResult(current, proposed, new, resolved, reachability_changes(bf))
