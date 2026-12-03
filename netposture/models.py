"""Core data types shared by every check and report."""

from dataclasses import asdict, dataclass
from enum import IntEnum


class Severity(IntEnum):
    """How bad a finding is. IntEnum so severities can be compared and sorted (HIGH > LOW)."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Finding:
    """One problem found in the network configs."""

    check_id: str          # e.g. "ACL-01"
    title: str             # one-line summary
    severity: Severity
    device: str | None     # hostname, or None for network-wide findings
    location: str | None   # interface, ACL name + line, zone pair, ...
    evidence: str          # config lines or a Batfish trace that proves it
    explanation: str       # why it matters, in plain English
    fix: str               # what to change
    ai_explanation: str | None = None  # optional LLM text (only with --explain)

    def key(self) -> tuple[str, str, str, str]:
        """Identity used to match the same finding across two scans (for `diff`)."""
        return (self.check_id, self.device or "", self.location or "", self.title)

    def to_dict(self) -> dict:
        """Plain dict for JSON output (severity as its name, e.g. "HIGH")."""
        data = asdict(self)
        data["severity"] = self.severity.name
        return data
