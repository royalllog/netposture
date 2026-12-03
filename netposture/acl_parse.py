"""Parse Cisco IOS ACL lines into simple Python objects (no Batfish needed).

Batfish already understands ACLs, but some checks need questions Batfish does not answer
directly ("is this line too broad?", "does this standard ACL let subnet X in?"), so we parse
the text ourselves. Only the common IOS forms are handled:

    permit ip any any
    deny   tcp host 1.2.3.4 10.0.0.0 0.0.0.255 eq 443 log
    permit 10.10.10.0 0.0.0.255            (standard ACL)
"""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

ANY = IPv4Network("0.0.0.0/0")
RFC1918 = [IPv4Network("10.0.0.0/8"), IPv4Network("172.16.0.0/12"), IPv4Network("192.168.0.0/16")]
PORT_OPERATORS = {"eq": 1, "neq": 1, "lt": 1, "gt": 1, "range": 2}  # operator -> number of values


@dataclass
class AclEntry:
    """One permit/deny line of an ACL."""

    action: str               # "permit" or "deny"
    protocol: str             # "ip", "tcp", "udp", "icmp", ... ("ip" for standard ACLs)
    src: IPv4Network
    dst: IPv4Network          # 0.0.0.0/0 for standard ACLs (they only match the source)
    dst_ports: str | None     # e.g. "eq 443"; None means "any port"
    log: bool
    raw: str                  # the original line, for evidence


def is_internal(network: IPv4Network) -> bool:
    """True if the network is inside private (RFC 1918) address space and is not 'any'."""
    return network != ANY and any(network.subnet_of(block) for block in RFC1918)


def parse_acl_line(line: str, standard: bool) -> AclEntry | None:
    """Parse one ACL line. Returns None for remarks and lines we don't understand."""
    tokens = line.split()
    if tokens and tokens[0].isdigit():  # optional sequence number, e.g. "10 permit ..."
        tokens = tokens[1:]
    if not tokens or tokens[0] not in ("permit", "deny"):
        return None
    action, rest = tokens[0], tokens[1:]
    try:
        if standard:
            src, rest = _parse_address(rest)
            return AclEntry(action, "ip", src, ANY, None, _has_log(rest), line.strip())
        protocol, rest = rest[0], rest[1:]
        src, rest = _parse_address(rest)
        _src_ports, rest = _parse_ports(rest)
        dst, rest = _parse_address(rest)
        dst_ports, rest = _parse_ports(rest)
    except (IndexError, ValueError):
        return None  # object-groups, named ports in odd places, etc.
    return AclEntry(action, protocol, src, dst, dst_ports, _has_log(rest), line.strip())


def _parse_address(tokens: list[str]) -> tuple[IPv4Network, list[str]]:
    """Read 'any', 'host X' or 'X wildcard' from the front of tokens."""
    if tokens[0] == "any":
        return ANY, tokens[1:]
    if tokens[0] == "host":
        return IPv4Network(f"{tokens[1]}/32"), tokens[2:]
    address = IPv4Address(tokens[0])  # raises ValueError if not an address
    if len(tokens) > 1 and _looks_like_ip(tokens[1]):
        # "10.0.0.0 0.255.255.255": Python accepts a wildcard (host mask) after the slash.
        return IPv4Network(f"{tokens[0]}/{tokens[1]}", strict=False), tokens[2:]
    return IPv4Network(f"{address}/32"), tokens[1:]  # standard ACL shorthand for one host


def _parse_ports(tokens: list[str]) -> tuple[str | None, list[str]]:
    """Read an optional port match like 'eq 443' or 'range 1000 2000'."""
    if tokens and tokens[0] in PORT_OPERATORS:
        count = PORT_OPERATORS[tokens[0]]
        return " ".join(tokens[: count + 1]), tokens[count + 1 :]
    return None, tokens


def _looks_like_ip(token: str) -> bool:
    try:
        IPv4Address(token)
        return True
    except ValueError:
        return False


def _has_log(tokens: list[str]) -> bool:
    return "log" in tokens or "log-input" in tokens


def first_match_permits(entries: list[AclEntry], source: IPv4Network) -> bool:
    """Would traffic from `source` be permitted by a standard ACL?

    Walks the ACL top to bottom like IOS does. The first line whose source overlaps
    `source` decides. No match means the implicit 'deny any' at the end.
    This is a simplification: a line that only partly overlaps is treated as matching.
    """
    for entry in entries:
        if entry.src.overlaps(source):
            return entry.action == "permit"
    return False
