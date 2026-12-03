"""Load and validate the security intent file (policy.yaml) with pydantic.

pydantic turns the YAML into typed Python objects and rejects mistakes early
(an unknown zone name, a bad subnet, a port that isn't a number) with a clear message,
instead of letting a typo silently disable a check.
"""

from ipaddress import IPv4Network
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ALL_DEVICES = "all_devices"  # special must_reach target: every device's management address


class Zone(BaseModel):
    """A named group of subnets, e.g. guest = the three guest VLANs."""

    subnets: list[IPv4Network]
    external: bool = False             # lives outside our network (the internet)
    start_location: str | None = None  # Batfish location where its traffic starts (external zones)

    @model_validator(mode="after")
    def external_needs_start(self) -> "Zone":
        if self.external and not self.start_location:
            raise ValueError("an external zone needs a start_location (e.g. the ISP router)")
        return self


class MustNotReach(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    from_zone: str = Field(alias="from")
    to: list[str]

    @field_validator("to", mode="before")
    @classmethod
    def one_or_many(cls, value):
        return [value] if isinstance(value, str) else value


class MustReach(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    from_zone: str = Field(alias="from")
    to: str
    ports: list[int]


class Management(BaseModel):
    allowed_from: str
    protocols: list[str] = ["ssh"]
    untrusted: list[str] = []


class Policy(BaseModel):
    zones: dict[str, Zone]
    public_zones: list[str] = []
    must_not_reach: list[MustNotReach] = []
    must_reach: list[MustReach] = []
    management: Management | None = None

    @field_validator("zones", mode="before")
    @classmethod
    def list_shorthand(cls, value: dict) -> dict:
        """Allow `admin: ["10.10.10.0/24"]` as shorthand for `admin: {subnets: [...]}`."""
        return {name: {"subnets": z} if isinstance(z, list) else z for name, z in value.items()}

    @model_validator(mode="after")
    def zones_exist(self) -> "Policy":
        """Every zone name used in a rule must be defined under `zones`."""
        used = set(self.public_zones)
        for rule in self.must_not_reach:
            used |= {rule.from_zone, *rule.to}
        for rule in self.must_reach:
            used |= {rule.from_zone, rule.to}
        if self.management:
            used |= {self.management.allowed_from, *self.management.untrusted}
        unknown = used - set(self.zones) - {ALL_DEVICES}
        if unknown:
            raise ValueError(f"unknown zone(s) in policy: {', '.join(sorted(unknown))}")
        return self


def load_policy(path: Path) -> Policy:
    """Read and validate a policy file. Raises pydantic.ValidationError on mistakes."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return Policy.model_validate(data)


def find_policy(snapshot_dir: Path) -> Path | None:
    """Look for policy.yaml next to the configs folder, then one level up (lab/policy.yaml)."""
    for candidate in (snapshot_dir / "policy.yaml", snapshot_dir.parent / "policy.yaml"):
        if candidate.is_file():
            return candidate
    return None
