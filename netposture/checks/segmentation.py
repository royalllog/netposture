"""Segmentation: does the network enforce the intent in policy.yaml? (SEG-01, SEG-02)

Both checks use Batfish's `reachability` question, which searches *every possible packet*
symbolically. "No result" therefore means no packet at all gets through, which is much
stronger than pinging a few addresses.
"""

from netposture.batfish_util import FAILURE, SUCCESS, describe_trace, last_hop, search_flows
from netposture.context import CheckContext
from netposture.models import Finding, Severity
from netposture.policy import ALL_DEVICES, Policy, Zone


def check_must_not_reach(ctx: CheckContext) -> list[Finding]:
    """SEG-01: a `must_not_reach` rule is violated.

    For each (from-zone, to-zone) pair, and each place the from-zone's traffic enters the
    network, we ask: is there ANY new connection to the to-zone's subnets that is delivered?
    For traffic from the internet we also target the to-zone's public (static NAT) addresses.
    """
    if not ctx.policy:
        return []
    findings = []
    for rule in ctx.policy.must_not_reach:
        source = ctx.policy.zones[rule.from_zone]
        sources = ctx.facts.zone_sources(source)
        if not sources:
            findings.append(_no_gateway(rule.from_zone))
            continue
        for target_name in rule.to:
            target = ctx.policy.zones[target_name]
            dst_ips = _target_ips(ctx, source, target)
            for start, src_ips in sources:
                rows = search_flows(ctx.bf, start, src_ips, dst_ips, SUCCESS)
                if not rows:
                    continue
                findings.append(Finding(
                    "SEG-01", f"{rule.from_zone} can reach {target_name} (policy says must not)",
                    Severity.CRITICAL if source.external else Severity.HIGH,
                    last_hop(rows[0])[0], f"{rule.from_zone} -> {target_name}", describe_trace(rows[0]),
                    f"The security policy says '{rule.from_zone}' must never reach '{target_name}', but "
                    "Batfish found a packet that is delivered. The trace shows every ACL it passed.",
                    "Follow the trace and add or fix the ACL at the first hop "
                    f"(usually inbound on the {rule.from_zone} gateway).",
                ))
                break  # one example per zone pair is enough
    return findings


def check_must_reach(ctx: CheckContext) -> list[Finding]:
    """SEG-02: a `must_reach` rule is broken.

    Here we search for FAILURES: is there any new TCP connection from the from-zone to the
    to-zone on the required ports that is dropped (ACL deny, no route, null route...)?
    If so, a service people depend on would break when the change is deployed.
    """
    if not ctx.policy:
        return []
    findings = []
    for rule in ctx.policy.must_reach:
        source = ctx.policy.zones[rule.from_zone]
        sources = ctx.facts.zone_sources(source)
        if not sources:
            findings.append(_no_gateway(rule.from_zone))
            continue
        dst_ips = _must_reach_targets(ctx, source, rule.to)
        ports = ",".join(str(p) for p in rule.ports)
        if not dst_ips:
            findings.append(Finding(
                "SEG-02", f"{rule.from_zone} -> {rule.to} has no address to reach", Severity.HIGH,
                None, f"{rule.from_zone} -> {rule.to}", "No public/static-NAT address maps into the target zone.",
                "The policy requires this access but nothing in the configs makes it possible.",
                "Add the missing static NAT / routing for the target zone.",
            ))
            continue
        for start, src_ips in sources:
            rows = search_flows(ctx.bf, start, src_ips, dst_ips, FAILURE, "TCP", ports)
            if not rows:
                continue
            node, disposition = last_hop(rows[0])
            findings.append(Finding(
                "SEG-02", f"{rule.from_zone} cannot reach {rule.to} on port(s) {ports} ({disposition})",
                Severity.HIGH, node, f"{rule.from_zone} via {_short(start)} -> {rule.to}", describe_trace(rows[0]),
                f"The policy says '{rule.from_zone}' must reach '{rule.to}' on {ports}, but Batfish found "
                f"connections that are dropped at {node} ({disposition}). Users would lose this service.",
                "Follow the trace to the drop point and fix the ACL or route there.",
            ))
    return findings


def _must_reach_targets(ctx: CheckContext, source: Zone, to: str) -> str:
    """Destination IPs for a must_reach rule."""
    if to == ALL_DEVICES:
        targets = [ctx.facts.management_ip(n) for n in ctx.facts.internal_devices()]
        return ",".join(str(ip) for ip in targets if ip)
    target = ctx.policy.zones[to]
    # From outside, a host can only be reached on its public (NAT) address.
    return _ips(ctx.facts.public_ips_for(target) if source.external else target.subnets)


def _target_ips(ctx: CheckContext, source: Zone, target: Zone) -> str:
    """Destination addresses for a target zone: its subnets, plus its public NAT IPs if the source is external."""
    addresses = list(target.subnets)
    if source.external:
        addresses += ctx.facts.public_ips_for(target)
    return _ips(addresses)


def _short(location: str) -> str:
    """'@enter(br1[GigabitEthernet0/0.30])' -> 'br1[GigabitEthernet0/0.30]'."""
    return location.removeprefix("@enter(").removesuffix(")")


def _ips(addresses) -> str:
    """Batfish IP-space syntax: a comma-separated list."""
    return ",".join(str(a) for a in addresses)


def _no_gateway(zone: str) -> Finding:
    return Finding(
        "SEG-00", f"Zone '{zone}' has no gateway in the snapshot", Severity.MEDIUM, None, zone,
        "No routed interface's subnet falls inside this zone's subnets.",
        "Policy rules for this zone cannot be checked, so they are silently unverified.",
        "Fix the zone's subnets in policy.yaml to match the configs.",
    )


def zone_of(policy: Policy, address) -> str | None:
    """Name of the zone containing an address (first match), or None."""
    for name, zone in policy.zones.items():
        if not zone.external and any(address in subnet for subnet in zone.subnets):
            return name
    return None
