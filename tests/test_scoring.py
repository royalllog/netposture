"""Unit tests for severity ordering, risk score and the CI pass/fail rule."""

from netposture.models import Finding, Severity
from netposture.scoring import risk_score, should_fail, summary_line


def make(severity: Severity) -> Finding:
    return Finding("T-01", "test", severity, None, None, "", "", "")


def test_severity_ordering() -> None:
    assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO


def test_risk_score_weights_and_cap() -> None:
    assert risk_score([]) == 0
    assert risk_score([make(Severity.CRITICAL), make(Severity.HIGH), make(Severity.MEDIUM), make(Severity.LOW)]) == 40
    assert risk_score([make(Severity.INFO)] * 50) == 0
    assert risk_score([make(Severity.CRITICAL)] * 5) == 100


def test_should_fail_threshold() -> None:
    findings = [make(Severity.MEDIUM)]
    assert not should_fail(findings, Severity.HIGH)
    assert should_fail(findings, Severity.MEDIUM)
    assert not should_fail(findings, None)


def test_summary_line() -> None:
    assert summary_line([make(Severity.HIGH)]) == "0 CRITICAL, 1 HIGH, 0 MEDIUM, 0 LOW, 0 INFO"
