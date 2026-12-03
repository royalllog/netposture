"""Unit tests for every hardening rule, on small config snippets (no Batfish needed).

Pattern: a fully hardened snippet produces no finding for a rule; changing one or two
lines produces exactly that rule's finding.
"""

from pathlib import Path

import pytest

from netposture.checks.hardening import harden_device
from netposture.configs import load_device_configs, parse_config_text

LAB = Path(__file__).parent.parent / "lab"

HARDENED_ROUTER = """\
hostname R1
service password-encryption
enable secret 5 $1$abcd$abcdefghijklmnopqrstu/
aaa new-model
ip ssh version 2
username admin privilege 15 secret 5 $1$abcd$abcdefghijklmnopqrstu/
interface GigabitEthernet0/1
 ip address 203.0.113.2 255.255.255.248
 ip nat outside
 no cdp enable
no ip http server
ip access-list standard MGMT-ONLY
 permit 10.10.10.0 0.0.0.255
logging host 10.10.50.30
banner motd ^CAuthorised access only^C
line con 0
 exec-timeout 5 0
line vty 0 4
 access-class MGMT-ONLY in
 exec-timeout 10 0
 transport input ssh
ntp server 10.10.50.30
"""

HARDENED_SWITCH_PORTS = """\
interface FastEthernet0/1
 description PC
 switchport mode access
interface FastEthernet0/2
 switchport mode access
 shutdown
interface GigabitEthernet0/1
 switchport trunk native vlan 999
 switchport mode trunk
 switchport nonegotiate
"""


def ids(text: str) -> set[str]:
    return {f.check_id for f in harden_device(parse_config_text(text, "r1"))}


def test_hardened_router_is_clean() -> None:
    assert ids(HARDENED_ROUTER) == set()


def test_hardened_switch_is_clean() -> None:
    assert ids(HARDENED_ROUTER + HARDENED_SWITCH_PORTS) == set()


@pytest.mark.parametrize("old, new, expected", [
    (" transport input ssh", " transport input telnet ssh", "HRD-01"),
    (" transport input ssh", " transport input all", "HRD-01"),
    ("enable secret 5 $1$abcd$abcdefghijklmnopqrstu/", "enable password cisco", "HRD-02"),
    ("service password-encryption\n", "", "HRD-03"),
    ("username admin privilege 15 secret 5", "username admin privilege 15 password 7", "HRD-03"),
    ("no ip http server", "snmp-server community public RO", "HRD-04"),
    ("no ip http server", "snmp-server community S3cr3tC0mm RW", "HRD-04"),
    (" access-class MGMT-ONLY in\n", "", "HRD-05"),
    ("ip ssh version 2\n", "", "HRD-06"),
    (" exec-timeout 5 0", " exec-timeout 0 0", "HRD-07"),
    ("no ip http server", "ip http server", "HRD-08"),
    ("logging host 10.10.50.30\n", "", "HRD-09"),
    ("ntp server 10.10.50.30\n", "", "HRD-10"),
    ("banner motd ^CAuthorised access only^C\n", "", "HRD-11"),
    (" no cdp enable\n", "", "HRD-12"),
    ("aaa new-model\n", "", "HRD-15"),
])
def test_each_router_rule_fires(old: str, new: str, expected: str) -> None:
    assert old in HARDENED_ROUTER
    assert expected in ids(HARDENED_ROUTER.replace(old, new))


@pytest.mark.parametrize("old, new, expected", [
    (" description PC\n", "", "HRD-13"),                                     # unused port left up
    (" switchport trunk native vlan 999\n", "", "HRD-14"),                   # native VLAN 1
    (" switchport nonegotiate\n", "", "HRD-14"),                             # DTP on
    (" switchport mode access\n shutdown", " switchport mode dynamic auto\n shutdown", "HRD-14"),
])
def test_each_switch_rule_fires(old: str, new: str, expected: str) -> None:
    text = HARDENED_ROUTER + HARDENED_SWITCH_PORTS
    assert old in text
    assert expected in ids(text.replace(old, new, 1))


def test_hrd04_hides_the_community_string_in_evidence() -> None:
    finding = next(f for f in harden_device(parse_config_text(
        HARDENED_ROUTER.replace("no ip http server", "snmp-server community public RO"), "r1"))
        if f.check_id == "HRD-04")
    assert "<public>" in finding.evidence


def test_lab_baseline_has_no_hardening_findings() -> None:
    # Frozen copy of the clean lab, so a config change under review can't break the tool's tests.
    for device in load_device_configs(Path(__file__).parent / "fixtures" / "lab_baseline").values():
        assert harden_device(device) == [], device.name


@pytest.mark.parametrize("bug, expected", [
    ("B12", {"HRD-01"}), ("B13", {"HRD-02", "HRD-03"}), ("B14", {"HRD-04"}), ("B15", {"HRD-08", "HRD-09"}),
])
def test_hardening_bugs_are_detected(bug: str, expected: set[str]) -> None:
    found = set()
    for path in (LAB / "bugs" / bug / "configs").iterdir():
        found |= ids(path.read_text())
    assert expected <= found
