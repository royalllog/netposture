"""Read the raw config files with ciscoconfparse2 (no Batfish needed).

Used by the hardening checks and by any check that needs config text Batfish does not
expose (ACL line text, VTY settings, SNMP communities, static NAT lines).
"""

import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from pathlib import Path

from ciscoconfparse2 import CiscoConfParse

from netposture.acl_parse import AclEntry, parse_acl_line


@dataclass
class DeviceConfig:
    """One device's parsed config."""

    name: str                 # lower-case hostname, matching Batfish's node names
    path: Path
    parse: CiscoConfParse
    acls: dict[str, list[AclEntry]] = field(default_factory=dict)
    standard_acls: set[str] = field(default_factory=set)

    @property
    def is_switch(self) -> bool:
        """A device with switchport configuration is treated as a switch."""
        return bool(self.parse.find_objects(r"^\s+switchport"))

    def lines(self, regex: str) -> list[str]:
        """Top-level or child lines matching regex, as plain text."""
        return [obj.text for obj in self.parse.find_objects(regex)]

    def children(self, parent_regex: str) -> dict[str, list[str]]:
        """Map each parent line matching regex to its child lines (stripped)."""
        return {
            obj.text: [child.text.strip() for child in obj.children]
            for obj in self.parse.find_objects(parent_regex)
        }


@dataclass
class StaticNat:
    """`ip nat inside source static <inside> <outside>`: inside host published as outside IP."""

    device: str
    inside_ip: IPv4Address
    outside_ip: IPv4Address
    line: str


def parse_config_text(text: str | list[str], name: str = "device", path: Path | None = None) -> DeviceConfig:
    """Parse config text (a string or list of lines) into a DeviceConfig."""
    lines = text.splitlines() if isinstance(text, str) else text
    parse = CiscoConfParse(lines, syntax="ios")
    device = DeviceConfig(name=name, path=path or Path(name), parse=parse)
    _collect_acls(device)
    return device


def load_device_configs(snapshot_dir: Path) -> dict[str, DeviceConfig]:
    """Parse every file in <snapshot>/configs, keyed by lower-case hostname."""
    devices: dict[str, DeviceConfig] = {}
    for path in sorted((snapshot_dir / "configs").iterdir()):
        if not path.is_file() or path.name.startswith("."):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        match = re.search(r"^hostname (\S+)", text, re.MULTILINE)
        name = (match.group(1) if match else path.stem).lower()
        devices[name] = parse_config_text(text, name=name, path=path)
    return devices


def _collect_acls(device: DeviceConfig) -> None:
    """Fill device.acls from named ACL blocks and numbered `access-list N` lines."""
    for parent, children in device.children(r"^ip access-list (standard|extended) \S+").items():
        _, _, kind, acl_name = parent.split()[:4]
        standard = kind == "standard"
        if standard:
            device.standard_acls.add(acl_name)
        entries = [parse_acl_line(child, standard) for child in children]
        device.acls[acl_name] = [e for e in entries if e]
    for line in device.lines(r"^access-list \d+ "):
        _, number, rest = line.split(maxsplit=2)
        standard = int(number) < 100 or 1300 <= int(number) <= 1999
        if standard:
            device.standard_acls.add(number)
        entry = parse_acl_line(rest, standard)
        if entry:
            device.acls.setdefault(number, []).append(entry)


STATIC_NAT_RE = re.compile(
    r"^ip nat inside source static (?:(?:tcp|udp) )?(\d+\.\d+\.\d+\.\d+)(?: \d+)? (\d+\.\d+\.\d+\.\d+)"
)


def static_nats(devices: dict[str, DeviceConfig]) -> list[StaticNat]:
    """Every static NAT mapping in the snapshot."""
    result = []
    for device in devices.values():
        for line in device.lines(r"^ip nat inside source static "):
            match = STATIC_NAT_RE.match(line)
            if match:
                result.append(
                    StaticNat(device.name, IPv4Address(match.group(1)), IPv4Address(match.group(2)), line)
                )
    return result


def interfaces_with(device: DeviceConfig, child_regex: str) -> list[str]:
    """Names of interfaces that have a child line matching child_regex (e.g. 'ip nat outside')."""
    names = []
    for parent, children in device.children(r"^interface ").items():
        if any(re.search(child_regex, child) for child in children):
            names.append(parent.split(maxsplit=1)[1])
    return names
