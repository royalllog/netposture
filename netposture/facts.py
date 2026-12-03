"""Facts about the network that several checks need, gathered once per scan.

Asking Batfish the same question in every check would be slow and repetitive, so the
scanner builds one NetworkFacts object and hands it to all checks.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

from pybatfish.client.session import Session

from netposture.acl_parse import is_internal
from netposture.configs import DeviceConfig, StaticNat, static_nats
from netposture.policy import Policy, Zone


@dataclass
class InterfaceInfo:
    """One interface as Batfish sees it (from the interfaceProperties question)."""

    node: str
    name: str
    address: IPv4Interface | None   # e.g. 10.10.40.1/24
    active: bool
    in_filter: str | None           # ACL applied inbound
    out_filter: str | None          # ACL applied outbound

    @property
    def network(self) -> IPv4Network | None:
        return self.address.network if self.address else None

    @property
    def location(self) -> str:
        """Batfish location for traffic *entering* the network through this interface."""
        return f"@enter({self.node}[{self.name}])"


@dataclass
class NetworkFacts:
    interfaces: list[InterfaceInfo]
    routing_nodes: set[str]          # devices with routes beyond their own subnets (routers, L3 switches)
    external_nodes: set[str]         # devices that stand in for the outside world (e.g. "isp")
    nats: list[StaticNat]
    file_nodes: dict[str, str]       # config file name -> device name

    # ---- helpers used by checks -------------------------------------------------

    def internal_devices(self) -> list[str]:
        return sorted({i.node for i in self.interfaces} - self.external_nodes)

    def host_lan_interfaces(self) -> list[InterfaceInfo]:
        """Gateway interfaces of user/server LANs: active, private, /29 or bigger, on a routing device.

        Point-to-point links (/30) and loopbacks (/32) are not host LANs.
        """
        return [
            i for i in self.interfaces
            if i.active and i.network and i.network.prefixlen <= 29 and is_internal(i.network)
            and i.node in self.routing_nodes and i.node not in self.external_nodes
        ]

    def zone_gateways(self, zone: Zone) -> list[InterfaceInfo]:
        """Gateway interfaces whose subnet belongs to the zone (where the zone's traffic enters)."""
        return [
            i for i in self.host_lan_interfaces()
            if any(i.network.subnet_of(subnet) for subnet in zone.subnets)
        ]

    def zone_sources(self, zone: Zone) -> list[tuple[str, str]]:
        """Where traffic *from* this zone starts: a list of (Batfish start location, source IPs).

        Each internal gateway is paired with its own subnet only. Testing BR1's gateway with
        HQ's addresses would be a spoofed packet, which the ACLs rightly drop.
        """
        if zone.external:
            return [(zone.start_location, ",".join(str(s) for s in zone.subnets))]
        return [(g.location, str(g.network)) for g in self.zone_gateways(zone)]

    def public_ips_for(self, zone: Zone) -> list[IPv4Address]:
        """Outside (public) addresses that static NAT maps onto hosts in this zone."""
        return [
            nat.outside_ip for nat in self.nats
            if any(nat.inside_ip in subnet for subnet in zone.subnets)
        ]

    def device_ips(self, node: str) -> list[IPv4Address]:
        """All active interface addresses of a device."""
        return [i.address.ip for i in self.interfaces if i.node == node and i.active and i.address]

    def management_ip(self, node: str) -> IPv4Address | None:
        """The address an admin would SSH to: Loopback0 if it exists, else the first active address."""
        for i in self.interfaces:
            if i.node == node and i.name.lower() == "loopback0" and i.address:
                return i.address.ip
        ips = self.device_ips(node)
        return ips[0] if ips else None


def gather_facts(bf: Session, configs: dict[str, DeviceConfig], policy: Policy | None) -> NetworkFacts:
    """Ask Batfish the shared questions once and package the answers."""
    return NetworkFacts(
        interfaces=_interfaces(bf),
        routing_nodes=_routing_nodes(bf),
        external_nodes=_external_nodes(policy),
        nats=static_nats(configs),
        file_nodes=_file_nodes(bf),
    )


def _interfaces(bf: Session) -> list[InterfaceInfo]:
    """interfaceProperties: every interface's address, state and applied ACLs."""
    frame = bf.q.interfaceProperties(
        properties="Primary_Address,Active,Incoming_Filter_Name,Outgoing_Filter_Name"
    ).answer().frame()
    return [
        InterfaceInfo(
            node=row["Interface"].hostname,
            name=row["Interface"].interface,
            address=IPv4Interface(row["Primary_Address"]) if row["Primary_Address"] else None,
            active=bool(row["Active"]),
            in_filter=row["Incoming_Filter_Name"],
            out_filter=row["Outgoing_Filter_Name"],
        )
        for _, row in frame.iterrows()
    ]


def _routing_nodes(bf: Session) -> set[str]:
    """routes: devices that learned or were given any route other than their own subnets.

    A layer-2 switch only has 'connected'/'local' routes for its management VLAN, so
    traffic starting there tells us nothing about the network (Batfish ignores
    `ip default-gateway`).
    """
    frame = bf.q.routes().answer().frame()
    learned = frame[~frame["Protocol"].isin(["connected", "local"])]
    return set(learned["Node"])


def _external_nodes(policy: Policy | None) -> set[str]:
    if not policy:
        return set()
    return {z.start_location for z in policy.zones.values() if z.external and z.start_location}


def _file_nodes(bf: Session) -> dict[str, str]:
    """fileParseStatus: which device each config file produced."""
    frame = bf.q.fileParseStatus().answer().frame()
    return {
        row["File_Name"].split("/")[-1]: (row["Nodes"] or [""])[0]
        for _, row in frame.iterrows()
    }
