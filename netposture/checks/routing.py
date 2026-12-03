"""Routing checks: will the routing protocols converge, and can traffic get through? (RTE-01..04)"""

from ipaddress import IPv4Address

from netposture.batfish_util import describe_trace, last_hop, search_flows
from netposture.context import CheckContext
from netposture.models import Finding, Severity

# Plain-English reasons for Batfish's OSPF session statuses.
OSPF_REASONS = {
    "AREA_MISMATCH": "the two ends are configured in different OSPF areas",
    "HELLO_INTERVAL_MISMATCH": "the hello timers differ (both ends must use the same value)",
    "DEAD_INTERVAL_MISMATCH": "the dead timers differ (both ends must use the same value)",
    "PASSIVE_MISMATCH": "one end is passive, so it never sends hellos",
    "NETWORK_TYPE_MISMATCH": "the OSPF network types differ",
    "MTU_MISMATCH": "the interface MTUs differ",
    "AREA_TYPE_MISMATCH": "the area types (normal/stub/NSSA) differ",
}


def check_ospf_sessions(ctx: CheckContext) -> list[Finding]:
    """RTE-01: OSPF neighbours that will never form an adjacency.

    Batfish question: ospfSessionCompatibility. For every pair of interfaces that share
    a subnet and both run OSPF, Batfish compares the settings that must match (area,
    timers, passive, network type...) and says whether the session will come up.
    """
    frame = ctx.bf.q.ospfSessionCompatibility().answer().frame()
    findings, seen = [], set()
    for _, row in frame[frame["Session_Status"] != "ESTABLISHED"].iterrows():
        local, remote = str(row["Interface"]), str(row["Remote_Interface"])
        pair = tuple(sorted((local, remote)))
        if pair in seen:  # Batfish reports each broken session from both sides
            continue
        seen.add(pair)
        status = row["Session_Status"]
        findings.append(Finding(
            "RTE-01", f"OSPF session will not come up ({status})", Severity.HIGH,
            row["Interface"].hostname, f"{local} <-> {remote}",
            f"{local} area {row['Area']}  <->  {remote} area {row['Remote_Area']}: {status}",
            f"These neighbours never exchange routes because {OSPF_REASONS.get(status, status.lower())}. "
            "Everything behind this link loses its routes.",
            "Make the OSPF settings on both ends match (area, hello/dead timers, not passive).",
        ))
    return findings


def check_ospf_on_links(ctx: CheckContext) -> list[Finding]:
    """RTE-02: router-to-router links where one side does not run OSPF or is passive.

    Batfish questions: layer3Edges (which interfaces are cabled/subnetted together) and
    ospfInterfaceConfiguration (OSPF settings per interface). If both devices run OSPF
    but this link is passive or missing from OSPF, no adjacency forms across it.
    """
    ospf = ctx.bf.q.ospfInterfaceConfiguration().answer().frame()
    ospf_nodes = {row["Interface"].hostname for _, row in ospf.iterrows()}
    settings = {str(r["Interface"]): (bool(r["OSPF_Enabled"]), bool(r["OSPF_Passive"])) for _, r in ospf.iterrows()}
    edges = ctx.bf.q.layer3Edges().answer().frame()
    findings, reported = [], set()
    for _, edge in edges.iterrows():
        local, remote = edge["Interface"], edge["Remote_Interface"]
        if local.hostname not in ospf_nodes or remote.hostname not in ospf_nodes:
            continue  # a link to a device that doesn't run OSPF at all (e.g. a layer-2 switch)
        enabled, passive = settings.get(str(local), (False, False))
        healthy = enabled and not passive
        if healthy or str(local) in reported:
            continue
        reported.add(str(local))
        problem = "passive" if enabled else "not in OSPF"
        findings.append(Finding(
            "RTE-02", f"Transit link is {problem}", Severity.HIGH, local.hostname, str(local),
            f"{local} -> {remote}: both devices run OSPF but this interface is {problem}.",
            "This is a link between two routers, so it must carry OSPF hellos. Passive or "
            "missing interfaces never form a neighbour, so routes are not exchanged.",
            f"Remove `passive-interface {local.interface}` or add the link's subnet to OSPF.",
        ))
    return findings


def check_loops(ctx: CheckContext) -> list[Finding]:
    """RTE-03: forwarding loops.

    Batfish question: detectLoops. Searches all packets for any that would bounce
    between routers forever (usually two static routes pointing at each other).
    """
    frame = ctx.bf.q.detectLoops().answer().frame()
    if frame.empty:
        return []
    row = frame.iloc[0]
    return [Finding(
        "RTE-03", f"Forwarding loop ({len(frame)} example flow(s))", Severity.HIGH, None, None,
        describe_trace(row),
        "Packets caught in a loop never arrive and waste bandwidth until their TTL expires.",
        "Look at the routes along the trace; usually a static route points back the way traffic came.",
    )]


def check_blackholes(ctx: CheckContext) -> list[Finding]:
    """RTE-04: traffic between internal LANs that is dropped for lack of a route.

    Batfish question: reachability with actions NO_ROUTE / NULL_ROUTED. Starting from every
    LAN gateway, Batfish searches for any packet to any other LAN that is thrown away
    because a router has no route (or a route to Null0). ACL drops are not counted here.
    """
    gateways = ctx.facts.host_lan_interfaces()
    if not gateways:
        return []
    subnets = ",".join(sorted({str(g.network) for g in gateways}))
    starts = ",".join(g.location for g in gateways)
    rows = search_flows(ctx.bf, starts, subnets, subnets, "NO_ROUTE,NULL_ROUTED")
    findings, seen = [], set()
    for row in rows:
        node, disposition = last_hop(row)
        dst_ip = IPv4Address(row["Flow"].dstIp)
        dst = next((str(g.network) for g in gateways if dst_ip in g.network), str(dst_ip))
        if (node, disposition, dst) in seen:
            continue
        seen.add((node, disposition, dst))
        findings.append(Finding(
            "RTE-04", f"Traffic to {dst} blackholed ({disposition})", Severity.HIGH, node,
            f"drop at {node}", describe_trace(row),
            f"Hosts on one internal LAN cannot reach {dst}: {node} has "
            + ("a route to Null0 (discard)" if disposition == "NULL_ROUTED" else "no route")
            + " for it. Often a wrong static route overriding OSPF.",
            f"Check `show ip route {dst}` on {node}; remove or correct the static route.",
        ))
    return findings
