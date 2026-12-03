"""Firewall / ACL audit (ACL-01..04)."""

from netposture.acl_parse import ANY, AclEntry, is_internal
from netposture.configs import interfaces_with
from netposture.context import CheckContext
from netposture.models import Finding, Severity


def check_unreachable_lines(ctx: CheckContext) -> list[Finding]:
    """ACL-01: ACL lines that can never match (shadowed).

    Batfish question: filterLineReachability. For each line it asks "is there any packet
    that reaches this line without being matched by an earlier line?". If not, the line is
    dead. A dead *deny* below a broader *permit* is dangerous: the block you think you
    added does nothing.
    """
    frame = ctx.bf.q.filterLineReachability().answer().frame()
    findings = []
    for _, row in frame.iterrows():
        source = row["Sources"][0] if row["Sources"] else "?"
        device, _, acl_name = source.partition(": ")
        dangerous = row["Unreachable_Line_Action"] == "DENY" and bool(row["Different_Action"])
        blockers = "; ".join(row["Blocking_Lines"] or []) or row["Reason"]
        findings.append(Finding(
            "ACL-01", "ACL line can never match" + (" (a deny that never blocks)" if dangerous else ""),
            Severity.HIGH if dangerous else Severity.MEDIUM, device, f"{acl_name}: {row['Unreachable_Line']}",
            f"Unreachable: {row['Unreachable_Line']}\nBlocked by: {blockers}",
            "ACLs are read top to bottom and the first match wins. An earlier, broader line "
            "already matches every packet this line would match"
            + (", so traffic you meant to deny is permitted." if dangerous else ", so this line is dead config."),
            "Move the line above the broader line that shadows it, or delete it if it is not needed.",
        ))
    return findings


def classify_permissive(entry: AclEntry) -> Severity | None:
    """How overly permissive is one extended ACL line? None = fine.

    - permit ip any any                      -> HIGH   (filters nothing)
    - permit tcp/udp any any (no port)       -> MEDIUM (every port of a protocol)
    - permit ip any <internal network>       -> MEDIUM (anyone, any protocol, into an internal subnet)
    """
    if entry.action != "permit" or entry.src != ANY:
        return None
    if entry.dst == ANY and entry.protocol == "ip":
        return Severity.HIGH
    if entry.dst == ANY and entry.protocol in ("tcp", "udp") and entry.dst_ports is None:
        return Severity.MEDIUM
    if entry.protocol == "ip" and is_internal(entry.dst):
        return Severity.MEDIUM
    return None


def check_overly_permissive(ctx: CheckContext) -> list[Finding]:
    """ACL-02: permit lines that are far too broad (our own logic on the config text)."""
    findings = []
    for device in ctx.configs.values():
        for acl_name, entries in device.acls.items():
            if acl_name in device.standard_acls:
                continue
            for entry in entries:
                severity = classify_permissive(entry)
                if severity:
                    findings.append(Finding(
                        "ACL-02", "Overly permissive ACL line", severity, device.name,
                        f"{acl_name}: {entry.raw}", entry.raw,
                        "This line allows traffic from any source"
                        + (" to anywhere, with every protocol, so the ACL stops filtering."
                           if severity == Severity.HIGH else " to a broad destination or every port."),
                        "Replace 'any' with the specific source subnet, destination and ports that are needed.",
                    ))
    return findings


def check_wrong_direction(ctx: CheckContext) -> list[Finding]:
    """ACL-03: an ACL written for inbound traffic applied outbound on a LAN gateway.

    Heuristic using Batfish's interface bindings (interfaceProperties) plus the ACL text:
    if an ACL applied *out* on a LAN interface permits traffic *from that LAN's own subnet*,
    it was almost certainly meant to be applied *in*. Outbound, it filters traffic going
    to the LAN instead of traffic coming from it.
    """
    findings = []
    for iface in ctx.facts.host_lan_interfaces():
        device = ctx.configs.get(iface.node)
        if not iface.out_filter or not device:
            continue
        entries = device.acls.get(iface.out_filter, [])
        own = [e for e in entries if e.action == "permit" and e.src != ANY and e.src.subnet_of(iface.network)]
        if own:
            findings.append(Finding(
                "ACL-03", f"ACL {iface.out_filter} looks like it is applied in the wrong direction",
                Severity.HIGH, iface.node, f"{iface.name} (out)",
                f"interface {iface.name}\n ip access-group {iface.out_filter} out\n"
                f"but the ACL matches traffic FROM this LAN: {own[0].raw}",
                "Outbound on a gateway, an ACL filters packets going *into* the LAN. This ACL "
                "matches the LAN's own source subnet, so it was written for inbound use. As "
                "applied, the LAN's outgoing traffic is not filtered at all.",
                f"interface {iface.name}\n no ip access-group {iface.out_filter} out\n ip access-group {iface.out_filter} in",
            ))
    return findings


def check_edge_deny_logging(ctx: CheckContext) -> list[Finding]:
    """ACL-04: deny lines on internet-facing ACLs without `log` (LOW).

    Internet-facing = interfaces with `ip nat outside`. Without logging, blocked attacks
    leave no trace.
    """
    findings = []
    for device in ctx.configs.values():
        outside = set(interfaces_with(device, r"^ip nat outside"))
        for iface in ctx.facts.interfaces:
            if iface.node != device.name or iface.name not in outside or not iface.in_filter:
                continue
            silent = [e.raw for e in device.acls.get(iface.in_filter, []) if e.action == "deny" and not e.log]
            if silent:
                findings.append(Finding(
                    "ACL-04", "Deny lines on the internet edge are not logged", Severity.LOW,
                    device.name, f"{iface.in_filter} on {iface.name}", "\n".join(silent),
                    "Dropped internet traffic is your early warning of scans and attacks. "
                    "Without `log` there is no record of it.",
                    "Add `log` to the deny lines (and send logs to a syslog server).",
                ))
    return findings
