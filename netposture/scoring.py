"""Turn findings into a 0-100 risk score and a pass/fail decision.

Risk score = sum of severity weights, capped at 100:
    CRITICAL 25, HIGH 10, MEDIUM 4, LOW 1, INFO 0
So one CRITICAL plus three HIGH already gives 55; four CRITICALs hit the cap.
"""

from collections import Counter

from netposture.models import Finding, Severity

WEIGHTS = {Severity.CRITICAL: 25, Severity.HIGH: 10, Severity.MEDIUM: 4, Severity.LOW: 1, Severity.INFO: 0}
MAX_SCORE = 100


def risk_score(findings: list[Finding]) -> int:
    return min(MAX_SCORE, sum(WEIGHTS[f.severity] for f in findings))


def count_by_severity(findings: list[Finding]) -> dict[Severity, int]:
    """Counts for every severity, highest first (zeros included)."""
    counts = Counter(f.severity for f in findings)
    return {sev: counts.get(sev, 0) for sev in sorted(Severity, reverse=True)}


def summary_line(findings: list[Finding]) -> str:
    """e.g. '1 CRITICAL, 2 HIGH, 0 MEDIUM, 3 LOW, 5 INFO'."""
    return ", ".join(f"{n} {sev.name}" for sev, n in count_by_severity(findings).items())


def should_fail(findings: list[Finding], threshold: Severity | None) -> bool:
    """True if any finding is at or above the threshold (None = never fail)."""
    return threshold is not None and any(f.severity >= threshold for f in findings)
