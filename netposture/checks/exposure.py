"""Internet exposure: what could an outside (or guest) attacker reach? (EXP-01..03)"""

from dataclasses import dataclass

from netposture.acl_parse import first_match_permits
from netposture.batfish_util import SUCCESS, describe_trace, last_hop, search_flows
from netposture.checks.segmentation import zone_of
from netposture.configs import DeviceConfig
from netposture.context import CheckContext
from netposture.models import Finding, Severity


def check_internal_exposure(ctx: CheckContext) -> list[Finding]:
    """EXP-01: an internal (non-public) zone accepts new connections from an external zone.

    Unlike SEG-01 this does not depend on the rules someone remembered to write: every
    zone that is not listed in `public_zones` must be unreachable from outside.
    """
    if not ctx.policy:
        return []
    findings = []
    zones = ctx.policy.zones
    for ext_name, ext in zones.items():
        if not ext.external:
            continue
        for name, zone in zones.items():
            if zone.external or name in ctx.policy.public_zones:
                continue
            targets = list(zone.subnets) + ctx.facts.public_ips_for(zone)
            rows = search_flows(ctx.bf, ext.start_location, _ips(ext.subnets), _ips(targets), SUCCESS)
            if rows:
                findings.append(Finding(
                    "EXP-01", f"Internal zone '{name}' is reachable from {ext_name}", Severity.CRITICAL,
                    last_hop(rows[0])[0], f"{ext_name} -> {name}", describe_trace(rows[0]),
                    f"An attacker on the {ext_name} can open connections to hosts in '{name}', which is "
                    "not meant to be public. This is how ransomware and data theft usually start.",
                    "Remove the NAT/ACL rule that publishes the host, or move the service to the DMZ.",
                ))
    return findings


@dataclass
class Service:
    """A management service a device runs."""

    name: str
    protocol: str      # TCP / UDP
    port: int
    acl: str | None    # access-class / SNMP ACL that restricts who may use it


def device_services(device: DeviceConfig) -> list[Service]:
    """Management services enabled in a device's config: SSH/Telnet (VTY), HTTP(S), SNMP."""
    services: list[Service] = []
    for children in device.children(r"^line vty").values():
        acl = next((c.split()[1] for c in children if c.startswith("access-class ")), None)
        transport = next((c.split()[2:] for c in children if c.startswith("transport input")), None)
        allowed = set(transport) if transport is not None else {"telnet", "ssh"}  # old IOS default
        if allowed & {"ssh", "all"}:
            services.append(Service("SSH", "TCP", 22, acl))
        if allowed & {"telnet", "all"}:
            services.append(Service("Telnet", "TCP", 23, acl))
    if device.lines(r"^ip http server"):
        services.append(Service("HTTP", "TCP", 80, None))
    if device.lines(r"^ip http secure-server"):
        services.append(Service("HTTPS", "TCP", 443, None))
    for line in device.lines(r"^snmp-server community "):
        tokens = line.split()[3:]  # after "snmp-server community <string>"
        extra = [t for t in tokens if t.upper() not in ("RO", "RW") and t != "view"]
        services.append(Service("SNMP", "UDP", 161, extra[-1] if extra else None))
    unique = {(s.name, s.acl): s for s in services}  # vty 0 4 and 5 15 usually match
    return list(unique.values())


def check_management_exposure(ctx: CheckContext) -> list[Finding]:
    """EXP-02: a device management service is reachable from an untrusted zone.

    Two layers decide this, so we check both:
      1. the device's own restriction (VTY access-class / SNMP ACL), read from the config;
      2. the network path, by asking Batfish for a delivered new connection.
    Only if both let the traffic through is it a finding.
    """
    if not ctx.policy or not ctx.policy.management:
        return []
    findings = []
    for zone_name in ctx.policy.management.untrusted:
        zone = ctx.policy.zones[zone_name]
        for node in ctx.facts.internal_devices():
            device = ctx.configs.get(node)
            ips = ctx.facts.device_ips(node)
            if not device or not ips:
                continue
            for service in device_services(device):
                if _blocked_by_device_acl(device, service, zone.subnets):
                    continue
                rows = []
                for start, src_ips in ctx.facts.zone_sources(zone):
                    rows = search_flows(ctx.bf, start, src_ips, _ips(ips), SUCCESS,
                                        service.protocol, str(service.port))
                    if rows:
                        break
                if rows:
                    findings.append(Finding(
                        "EXP-02", f"{service.name} on {node} reachable from {zone_name}", Severity.HIGH,
                        node, f"{service.name} ({service.protocol}/{service.port})", describe_trace(rows[0]),
                        f"Anyone in '{zone_name}' can reach the device's {service.name} service. "
                        "Management access should only come from the admin network.",
                        f"Restrict it with an access-class / ACL permitting only the admin subnet, "
                        f"and block {zone_name} from device addresses.",
                    ))
    return findings


def _blocked_by_device_acl(device: DeviceConfig, service: Service, subnets) -> bool:
    """True if the service's own ACL (access-class / SNMP ACL) denies every subnet of the zone."""
    if not service.acl:
        return False
    entries = device.acls.get(service.acl)
    if entries is None:
        return False  # names a missing ACL -> no restriction
    return not any(first_match_permits(entries, subnet) for subnet in subnets)


def check_static_nat_exposure(ctx: CheckContext) -> list[Finding]:
    """EXP-03: static NAT publishes a host that is not in a public zone (e.g. not the DMZ).

    Static NAT gives an inside host a permanent public address, so anything the edge ACL
    lets through reaches it directly. That should only ever be done for DMZ servers.
    """
    if not ctx.policy:
        return []
    findings = []
    for nat in ctx.facts.nats:
        zone = zone_of(ctx.policy, nat.inside_ip)
        if zone in ctx.policy.public_zones:
            continue
        findings.append(Finding(
            "EXP-03", f"Static NAT publishes {nat.inside_ip} ({zone or 'unknown zone'}) as {nat.outside_ip}",
            Severity.HIGH, nat.device, nat.line, nat.line,
            f"{nat.inside_ip} is in zone '{zone}', which is not a public zone, yet it has a permanent "
            "public address. Internal servers should never be directly addressable from the internet.",
            f"no {nat.line}\nPublish the service through the DMZ or a VPN instead.",
        ))
    return findings


def _ips(addresses) -> str:
    return ",".join(str(a) for a in addresses)
