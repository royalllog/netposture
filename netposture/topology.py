"""Network map for the web interface.

Batfish already knows which interfaces are connected (the layer3Edges question), so
the map is drawn from the configs, not by hand. Each device is coloured by its worst
problem, and each zone (finance, guest, ...) is drawn under the router it hangs off.
A zone that lives at several sites (staff at HQ, BR1 and BR2) gets one oval per site,
e.g. "staff (BR1)". Every traffic change found by the diff becomes an arrow:
red = newly opened, orange = broken.

The output is Graphviz DOT text, which Streamlit draws with st.graphviz_chart.
"""

from collections import deque
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, ip_address

from pybatfish.client.session import Session

from netposture.acl_parse import is_internal
from netposture.checks.diff import FlowChange
from netposture.facts import NetworkFacts
from netposture.models import Finding, Severity
from netposture.policy import Policy

# Dispositions Batfish uses when a packet gets where it was going.
SUCCESS = {"ACCEPTED", "DELIVERED_TO_SUBNET", "EXITS_NETWORK"}
MAX_ARROWS = 10   # more than this and the map becomes unreadable (the table lists them all)

# Fill / border colours for each severity (light colours so the text stays readable).
SEVERITY_COLOURS = {
    Severity.CRITICAL: ("#F7C1C1", "#A32D2D"),
    Severity.HIGH: ("#F5C4B3", "#993C1D"),
    Severity.MEDIUM: ("#FAC775", "#854F0B"),
    Severity.LOW: ("#B5D4F4", "#185FA5"),
}
OK_COLOURS = ("#C0DD97", "#3B6D11")
ARROW_COLOURS = {"opened": "#E24B4A", "broken": "#D85A30", "changed": "#888780"}


@dataclass(frozen=True)
class Link:
    """A cable between two devices (names in lower case, a < b)."""

    a: str
    b: str


@dataclass
class Site:
    """One zone at one place: e.g. the staff LAN behind BR1, or the internet behind the ISP."""

    zone: str
    node: str                      # device it hangs off
    networks: list[IPv4Network]    # its subnets at this site
    label: str = ""
    external: bool = False


@dataclass
class Arrow:
    """One or more traffic changes between the same two places (site ids or device names)."""

    source: str
    target: str
    kind: str             # "opened", "broken" or "changed"
    ports: set[str] = field(default_factory=set)

    @property
    def label(self) -> str:
        word = {"opened": "NEW", "broken": "BROKEN", "changed": "CHANGED"}[self.kind]
        ports = ", ".join(sorted(self.ports)) if self.ports else ""
        return f"{word} {ports}".strip()


def get_links(bf: Session, snapshot: str) -> list[Link]:
    """Batfish question: layer3Edges.

    Lists every pair of interfaces that can talk at layer 3 (same subnet, both up).
    We keep one link per pair of devices.
    """
    frame = bf.q.layer3Edges().answer(snapshot=snapshot).frame()
    pairs = set()
    for _, row in frame.iterrows():
        a, b = row["Interface"].hostname, row["Remote_Interface"].hostname
        if a != b:
            pairs.add(tuple(sorted((a, b))))
    return [Link(a, b) for a, b in sorted(pairs)]


def device_severity(findings: list[Finding]) -> dict[str, Severity]:
    """Worst severity per device (INFO findings don't colour a device)."""
    worst: dict[str, Severity] = {}
    for finding in findings:
        if finding.device and finding.severity > Severity.INFO:
            worst[finding.device] = max(worst.get(finding.device, Severity.INFO), finding.severity)
    return worst


def zone_sites(policy: Policy, facts: NetworkFacts) -> dict[str, Site]:
    """Every zone at every gateway, keyed by an id like "staff@br1" (or "internet").

    Pass the facts of the network *today*, so a change that breaks a router doesn't
    make its LANs disappear from the map.
    """
    sites: dict[str, Site] = {}
    for name, zone in policy.zones.items():
        if zone.external:
            if zone.start_location:
                sites[name] = Site(name, zone.start_location, list(zone.subnets), name, external=True)
            continue
        for gateway in facts.zone_gateways(zone):
            site_id = f"{name}@{gateway.node}"
            site = sites.setdefault(site_id, Site(name, gateway.node, []))
            site.networks.append(gateway.network)
    for site in sites.values():
        if not site.external:
            several = sum(1 for s in sites.values() if s.zone == site.zone) > 1
            site.label = f"{site.zone} ({site.node.upper()})" if several else site.zone
    return sites


def place_of(address: str, sites: dict[str, Site], facts: NetworkFacts) -> str | None:
    """The site id or device an IP address belongs to (None if neither).

    A public static-NAT address is translated to the inside host first, so
    203.0.113.6 -> 10.10.50.20 -> "servers@hq-dsw".
    """
    try:
        ip = ip_address(address)
    except ValueError:
        return None
    for nat in facts.nats:
        if nat.outside_ip == ip:
            ip = nat.inside_ip
    for site_id, site in sites.items():
        if any(ip in network for network in site.networks):
            return site_id
    for iface in facts.interfaces:
        if iface.address and iface.address.ip == ip:
            return iface.node
    return None


def flow_arrows(changes: list[FlowChange], sites: dict[str, Site], facts: NetworkFacts) -> list[Arrow]:
    """Group traffic changes into arrows between places (one arrow per from/to/kind).

    Arrows that start in a zone (real users or the internet) come first, because
    packets that start on a router's own link address matter less. At most MAX_ARROWS.
    """
    arrows: dict[tuple[str, str, str], Arrow] = {}
    for change in changes:
        if change.after in SUCCESS and change.before not in SUCCESS:
            kind = "opened"
        elif change.before in SUCCESS and change.after not in SUCCESS:
            kind = "broken"
        else:
            kind = "changed"
        source = place_of(change.src_ip, sites, facts) or _outside_or(change.src_ip, sites, change.src_node)
        target = place_of(change.dst_ip, sites, facts) or change.dst_ip or "?"
        arrow = arrows.setdefault((source, target, kind), Arrow(source, target, kind))
        if change.dst_port:
            arrow.ports.add(f"{change.protocol.lower()}/{change.dst_port}")
    ordered = sorted(arrows.values(), key=lambda a: (a.source not in sites, a.source, a.target))
    return ordered[:MAX_ARROWS]


def _outside_or(address: str, sites: dict[str, Site], fallback: str) -> str:
    """A public source address that isn't in any zone is still 'the internet'.

    Otherwise (e.g. a router's own link address) use the device where the packet entered.
    """
    outside = [site_id for site_id, site in sites.items() if site.external]
    try:
        public = not is_internal(IPv4Network(IPv4Address(address)))
    except ValueError:
        public = False
    return outside[0] if public and outside else fallback


def depth_from(roots: list[str], links: list[Link]) -> dict[str, int]:
    """Hops from the nearest root device (breadth-first search over the links).

    Used to draw the map in layers: the internet edge on the left, the LANs and
    access switches on the right. Devices that can't be reached get no depth.
    """
    neighbours: dict[str, set[str]] = {}
    for link in links:
        neighbours.setdefault(link.a, set()).add(link.b)
        neighbours.setdefault(link.b, set()).add(link.a)
    depth = {root: 0 for root in roots}
    queue = deque(roots)
    while queue:
        node = queue.popleft()
        for other in sorted(neighbours.get(node, ())):
            if other not in depth:
                depth[other] = depth[node] + 1
                queue.append(other)
    return depth


def build_dot(
    devices: list[str],
    links: list[Link],
    sites: dict[str, Site],
    severities: dict[str, Severity],
    arrows: list[Arrow],
    changed: set[str] = frozenset(),
) -> str:
    """Graphviz DOT text for the whole map."""
    out = [
        "digraph network {",
        '  graph [rankdir=LR, bgcolor="transparent", fontname="Helvetica", nodesep=0.25, ranksep=0.9];',
        '  node [fontname="Helvetica", fontsize=11, style="filled,rounded", shape=box, penwidth=1.2];',
        '  edge [fontname="Helvetica", fontsize=10, arrowhead=none, color="#888780"];',
    ]
    for device in devices:
        fill, border = SEVERITY_COLOURS.get(severities.get(device), OK_COLOURS)
        label = device.upper()
        if device in severities:
            label += f"\\n{severities[device].name}"
        if device in changed:
            label += "\\n(changed)"
        width = 2.5 if device in changed else 1.2
        out.append(f'  "dev:{device}" [label="{label}", fillcolor="{fill}", color="{border}", penwidth={width}];')
    for site_id, site in sites.items():
        out.append(f'  "site:{site_id}" [label="{site.label}", shape=ellipse, style="filled", '
                   f'fillcolor="#F1EFE8", color="#B4B2A9", fontcolor="#444441"];')

    # Graphviz puts the start of an edge before its end (left of it), so point every cable away
    # from the outside world (the devices the internet attaches to).
    roots = [site.node for site in sites.values() if site.external]
    depth = depth_from(roots, links)
    for link in links:
        if link.a in devices and link.b in devices:
            upper, lower = sorted((link.a, link.b), key=lambda d: (depth.get(d, 99), d))
            out.append(f'  "dev:{upper}" -> "dev:{lower}";')
    for site_id, site in sites.items():
        if site.external:       # the internet sits left of the device it connects to
            out.append(f'  "site:{site_id}" -> "dev:{site.node}" [style=dotted];')
        else:
            out.append(f'  "dev:{site.node}" -> "site:{site_id}" [style=dotted];')

    for arrow in arrows:
        source, target = _node_id(arrow.source, devices, sites), _node_id(arrow.target, devices, sites)
        for node_id, text in ((source, arrow.source), (target, arrow.target)):
            if node_id.startswith("other:"):
                out.append(f'  "{node_id}" [label="{text}", shape=plaintext, style=""];')
        colour = ARROW_COLOURS[arrow.kind]
        out.append(f'  "{source}" -> "{target}" [label="{arrow.label}", color="{colour}", fontcolor="{colour}", '
                   f'style=dashed, penwidth=2.2, arrowhead=normal, constraint=false];')
    out.append("}")
    return "\n".join(out)


def _node_id(place: str, devices: list[str], sites: dict[str, Site]) -> str:
    if place in sites:
        return f"site:{place}"
    if place in devices:
        return f"dev:{place}"
    return f"other:{place}"
