"""Device hardening: CIS Cisco IOS Benchmark-style checks on the config text (HRD-01..15).

These checks read each config with ciscoconfparse2 and need no Batfish. Each rule is a
small function `rule(device) -> list[Finding]` so it can be unit-tested on a few lines of
config. Inspired by the CIS benchmark; not a full or certified implementation.
"""

import re
from collections.abc import Callable

from netposture.configs import DeviceConfig, interfaces_with
from netposture.context import CheckContext
from netposture.models import Finding, Severity

Rule = Callable[[DeviceConfig], list[Finding]]


def _finding(check_id, title, severity, device, location, evidence, explanation, fix) -> Finding:
    return Finding(check_id, title, severity, device.name, location, evidence, explanation, fix)


def _vty_blocks(device: DeviceConfig) -> dict[str, list[str]]:
    return device.children(r"^line vty")


def hrd01_telnet(device: DeviceConfig) -> list[Finding]:
    """Telnet allowed on VTY lines (or no `transport input`, where older IOS allows Telnet)."""
    findings = []
    for line, children in _vty_blocks(device).items():
        transport = next((c for c in children if c.startswith("transport input")), None)
        if transport is None or re.search(r"\b(telnet|all)\b", transport):
            findings.append(_finding(
                "HRD-01", "Telnet allowed on VTY lines", Severity.HIGH, device, line,
                f"{line}\n {transport or '(no transport input line)'}",
                "Telnet sends usernames, passwords and every command in clear text. Anyone on the "
                "path can capture them.",
                f"{line}\n transport input ssh",
            ))
    return findings


def hrd02_enable_password(device: DeviceConfig) -> list[Finding]:
    """`enable password` instead of `enable secret`."""
    lines = device.lines(r"^enable password")
    if not lines:
        return []
    return [_finding(
        "HRD-02", "'enable password' used instead of 'enable secret'", Severity.HIGH, device,
        "global", lines[0].split()[0] + " password <hidden>",
        "'enable password' is stored in clear text or reversible type 7. 'enable secret' is "
        "stored as a one-way hash.",
        "no enable password\nenable secret <strong-password>",
    )]


def hrd03_password_encryption(device: DeviceConfig) -> list[Finding]:
    """Reversible (type 7 / plain-text) passwords or `service password-encryption` missing."""
    findings = []
    if not device.lines(r"^service password-encryption"):
        findings.append(_finding(
            "HRD-03", "'service password-encryption' is off", Severity.MEDIUM, device, "global",
            "no 'service password-encryption' line",
            "Line and user passwords are shown in plain text in the config and in every backup.",
            "service password-encryption",
        ))
    weak = device.lines(r"password 7 ") + device.lines(r"^username \S+ .*password ")
    if weak:
        findings.append(_finding(
            "HRD-03", "Reversible (type 7 / plain) passwords in config", Severity.MEDIUM, device, "global",
            "\n".join(re.sub(r"password (\d )?\S+", "password <hidden>", w) for w in weak),
            "Type 7 'encryption' can be reversed by free online tools in seconds.",
            "Use 'secret' instead of 'password' (e.g. 'username admin secret <pw>').",
        ))
    return findings


def hrd04_snmp_community(device: DeviceConfig) -> list[Finding]:
    """Default SNMP community (public/private) or read-write SNMP."""
    findings = []
    for line in device.lines(r"^snmp-server community "):
        tokens = line.split()
        community = tokens[2]
        if community.lower() in ("public", "private") or "RW" in (t.upper() for t in tokens[3:]):
            findings.append(_finding(
                "HRD-04", "Default or read-write SNMP community", Severity.CRITICAL, device, "snmp",
                f"snmp-server community {'<' + community + '>'} {' '.join(tokens[3:])}",
                "'public'/'private' are the first strings every scanner tries. SNMP can reveal the "
                "whole device state; with RW it can change the config.",
                f"no snmp-server community {community}\n"
                "Use SNMPv3 with authentication, or a long random community restricted by an ACL.",
            ))
    return findings


def hrd05_vty_access_class(device: DeviceConfig) -> list[Finding]:
    """VTY lines without an access-class."""
    return [
        _finding(
            "HRD-05", "No access-class on VTY lines", Severity.HIGH, device, line, line,
            "Without an access-class, any address that can reach the device can try to log in.",
            f"{line}\n access-class MGMT-ONLY in   (a standard ACL permitting only the admin subnet)",
        )
        for line, children in _vty_blocks(device).items()
        if not any(c.startswith("access-class ") for c in children)
    ]


def hrd06_ssh_version(device: DeviceConfig) -> list[Finding]:
    """SSH version 2 not enforced."""
    if device.lines(r"^ip ssh version 2"):
        return []
    return [_finding(
        "HRD-06", "SSH version 2 not enforced", Severity.MEDIUM, device, "global",
        "no 'ip ssh version 2' line", "SSH version 1 has known cryptographic weaknesses.",
        "ip ssh version 2",
    )]


def hrd07_exec_timeout(device: DeviceConfig) -> list[Finding]:
    """`exec-timeout 0 0` (never time out) or no exec-timeout on console/VTY."""
    findings = []
    for line, children in {**device.children(r"^line con"), **_vty_blocks(device)}.items():
        timeout = next((c for c in children if c.startswith("exec-timeout")), None)
        if timeout is None or re.fullmatch(r"exec-timeout 0( 0)?", timeout):
            findings.append(_finding(
                "HRD-07", "Idle sessions never time out", Severity.LOW, device, line,
                f"{line}\n {timeout or '(no exec-timeout)'}",
                "An unattended logged-in session can be used by whoever finds it.",
                f"{line}\n exec-timeout 10 0",
            ))
    return findings


def hrd08_http_server(device: DeviceConfig) -> list[Finding]:
    """`ip http server` enabled."""
    if not device.lines(r"^ip http server"):
        return []
    return [_finding(
        "HRD-08", "HTTP management server enabled", Severity.MEDIUM, device, "global", "ip http server",
        "The web UI is an extra, unencrypted way into the device and has had serious "
        "vulnerabilities (e.g. CVE-2023-20198).",
        "no ip http server\nno ip http secure-server",
    )]


def hrd09_remote_logging(device: DeviceConfig) -> list[Finding]:
    """No remote syslog destination."""
    if device.lines(r"^logging (host )?\d"):
        return []
    return [_finding(
        "HRD-09", "No remote logging (syslog) configured", Severity.MEDIUM, device, "global",
        "no 'logging host' line",
        "Logs kept only on the device are lost on reboot and can be wiped by an attacker.",
        "logging host <syslog-server-ip>",
    )]


def hrd10_ntp(device: DeviceConfig) -> list[Finding]:
    """No NTP server."""
    if device.lines(r"^ntp server"):
        return []
    return [_finding(
        "HRD-10", "No NTP server configured", Severity.LOW, device, "global", "no 'ntp server' line",
        "Without synchronised clocks, log timestamps from different devices cannot be correlated.",
        "ntp server <ntp-server-ip>",
    )]


def hrd11_banner(device: DeviceConfig) -> list[Finding]:
    """No login banner."""
    if device.lines(r"^banner (motd|login)"):
        return []
    return [_finding(
        "HRD-11", "No login banner", Severity.LOW, device, "global", "no 'banner motd/login'",
        "A warning banner is often needed legally to prosecute unauthorised access.",
        "banner motd ^CAuthorised access only. Activity is logged.^C",
    )]


def hrd12_cdp_on_edge(device: DeviceConfig) -> list[Finding]:
    """CDP enabled on an internet-facing (`ip nat outside`) interface."""
    if device.lines(r"^no cdp run"):
        return []
    findings = []
    blocks = device.children(r"^interface ")
    for name in interfaces_with(device, r"^ip nat outside"):
        children = blocks.get(f"interface {name}", [])
        if "no cdp enable" not in children:
            findings.append(_finding(
                "HRD-12", "CDP enabled on internet-facing interface", Severity.MEDIUM, device, name,
                f"interface {name}\n ip nat outside\n (no 'no cdp enable')",
                "CDP announces the device model, IOS version and addresses to whoever is on the link.",
                f"interface {name}\n no cdp enable",
            ))
    return findings


def hrd13_unused_ports(device: DeviceConfig) -> list[Finding]:
    """Switch access ports with no description that are not shut down (treated as unused)."""
    if not device.is_switch:
        return []
    open_ports = []
    for line, children in device.children(r"^interface (Fast|Gigabit)Ethernet").items():
        if "no switchport" in children or "switchport mode trunk" in children:
            continue
        if "shutdown" not in children and not any(c.startswith("description") for c in children):
            open_ports.append(line.split()[1])
    if not open_ports:
        return []
    return [_finding(
        "HRD-13", f"{len(open_ports)} unused switch port(s) not shut down", Severity.LOW, device,
        ", ".join(open_ports[:6]) + (" ..." if len(open_ports) > 6 else ""), "\n".join(open_ports),
        "Live but unused ports let anyone plug in a device. (A port without a description is "
        "treated as unused.)",
        "interface range <ports>\n shutdown",
    )]


def hrd14_trunks(device: DeviceConfig) -> list[Finding]:
    """Trunks on native VLAN 1, or DTP (auto trunk negotiation) left on."""
    if not device.is_switch:
        return []
    findings = []
    for line, children in device.children(r"^interface ").items():
        if any(c.startswith("switchport mode dynamic") for c in children):
            findings.append(_finding(
                "HRD-14", "Port uses DTP dynamic trunking", Severity.MEDIUM, device, line.split()[1],
                line + "\n switchport mode dynamic ...",
                "An attacker's device can negotiate a trunk and reach every VLAN (VLAN hopping).",
                f"{line}\n switchport mode access\n switchport nonegotiate",
            ))
        if "switchport mode trunk" not in children:
            continue
        native = next((c for c in children if c.startswith("switchport trunk native vlan")), None)
        problems = []
        if native is None or native.split()[-1] == "1":
            problems.append("native VLAN is 1")
        if "switchport nonegotiate" not in children:
            problems.append("DTP still on")
        if problems:
            findings.append(_finding(
                "HRD-14", f"Trunk hardening: {', '.join(problems)}", Severity.MEDIUM, device, line.split()[1],
                "\n".join([line] + [" " + c for c in children if c.startswith("switchport")]),
                "Native VLAN 1 and DTP make VLAN-hopping attacks possible.",
                f"{line}\n switchport trunk native vlan 999\n switchport nonegotiate",
            ))
    return findings


def hrd15_aaa(device: DeviceConfig) -> list[Finding]:
    """No `aaa new-model`."""
    if device.lines(r"^aaa new-model"):
        return []
    return [_finding(
        "HRD-15", "AAA not enabled", Severity.LOW, device, "global", "no 'aaa new-model'",
        "Without AAA, logins use per-line passwords; there is no per-user accounting or central control.",
        "aaa new-model\naaa authentication login default local",
    )]


HARDENING_RULES: list[Rule] = [
    hrd01_telnet, hrd02_enable_password, hrd03_password_encryption, hrd04_snmp_community,
    hrd05_vty_access_class, hrd06_ssh_version, hrd07_exec_timeout, hrd08_http_server,
    hrd09_remote_logging, hrd10_ntp, hrd11_banner, hrd12_cdp_on_edge, hrd13_unused_ports,
    hrd14_trunks, hrd15_aaa,
]


def harden_device(device: DeviceConfig) -> list[Finding]:
    """Run every hardening rule on one device."""
    findings = []
    for rule in HARDENING_RULES:
        findings.extend(rule(device))
    return findings


def check_hardening(ctx: CheckContext) -> list[Finding]:
    """HRD-01..15 on every device in the snapshot (no Batfish needed)."""
    findings = []
    for device in ctx.configs.values():
        findings.extend(harden_device(device))
    return findings
