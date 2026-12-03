"""Registry of every check NetPosture runs.

A check is a plain function `check(ctx: CheckContext) -> list[Finding]`. To add a check,
write the function in the right module and add it to ALL_CHECKS below.
"""

from collections.abc import Callable

from netposture.checks import acl, exposure, hardening, health, routing, segmentation
from netposture.context import CheckContext
from netposture.models import Finding, Severity

CheckFunction = Callable[[CheckContext], list[Finding]]

ALL_CHECKS: list[CheckFunction] = [
    # Snapshot health
    health.check_parse_status,          # HLT-01
    health.check_undefined_references,  # HLT-02
    health.check_duplicate_ips,         # HLT-03
    health.check_unused_structures,     # HLT-04
    # Routing
    routing.check_ospf_sessions,        # RTE-01
    routing.check_ospf_on_links,        # RTE-02
    routing.check_loops,                # RTE-03
    routing.check_blackholes,           # RTE-04
    # Firewall / ACL
    acl.check_unreachable_lines,        # ACL-01
    acl.check_overly_permissive,        # ACL-02
    acl.check_wrong_direction,          # ACL-03
    acl.check_edge_deny_logging,        # ACL-04
    # Segmentation (needs policy.yaml)
    segmentation.check_must_not_reach,  # SEG-01
    segmentation.check_must_reach,      # SEG-02
    # Internet / guest exposure (needs policy.yaml)
    exposure.check_internal_exposure,   # EXP-01
    exposure.check_management_exposure, # EXP-02
    exposure.check_static_nat_exposure, # EXP-03
    # Device hardening (config text only)
    hardening.check_hardening,          # HRD-01..15
]


def run_checks(ctx: CheckContext, checks: list[CheckFunction] | None = None) -> list[Finding]:
    """Run every check and collect the findings.

    One broken check must not hide the results of the others, so an exception becomes
    a finding of its own (ERR) instead of crashing the scan.
    """
    findings: list[Finding] = []
    for check in checks or ALL_CHECKS:
        try:
            findings.extend(check(ctx))
        except Exception as exc:  # noqa: BLE001 - deliberately broad, see docstring
            findings.append(Finding(
                "ERR", f"Check {check.__name__} failed to run", Severity.LOW, None, None,
                f"{type(exc).__name__}: {exc}",
                "This check could not complete, so its problems (if any) are not reported.",
                "Run with a supported config / policy, or report the error.",
            ))
    return findings
