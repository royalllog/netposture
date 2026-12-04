"""Unit tests for the web interface helpers (no Batfish or Streamlit needed).

changes.py turns uploaded files into a proposed network and finds lines to highlight;
topology.py turns Batfish facts and traffic changes into a network map.
"""

from ipaddress import IPv4Address, IPv4Interface
from pathlib import Path

from netposture.changes import (
    added_lines, build_proposed_snapshot, config_diff, hostname_of, problem_lines, read_configs,
)
from netposture.checks.diff import FlowChange
from netposture.configs import StaticNat
from netposture.facts import InterfaceInfo, NetworkFacts
from netposture.models import Finding, Severity
from netposture.policy import Policy
from netposture.topology import (
    Link, build_dot, depth_from, device_severity, flow_arrows, place_of, zone_sites,
)

BASELINE = Path(__file__).parent / "fixtures" / "lab_baseline"


# ---- changes.py ---------------------------------------------------------------

def test_hostname_of() -> None:
    assert hostname_of("!\nhostname EDGE\n!") == "edge"
    assert hostname_of("no hostname here") is None


def test_upload_replaces_device_by_hostname(tmp_path: Path) -> None:
    edge = (BASELINE / "configs" / "EDGE.cfg").read_text(encoding="utf-8")
    changed = edge.replace("no ip http server", "ip http server")
    hosts = build_proposed_snapshot(BASELINE, {"my-edit.txt": changed}, tmp_path / "p")
    assert hosts == {"edge": "EDGE.cfg"}                       # matched by hostname, not file name
    files = sorted(p.name for p in (tmp_path / "p" / "configs").iterdir())
    assert "my-edit.txt" not in files and len(files) == 9
    assert "ip http server" in read_configs(tmp_path / "p")["edge"]


def test_upload_with_new_hostname_adds_a_device(tmp_path: Path) -> None:
    hosts = build_proposed_snapshot(BASELINE, {"R9.cfg": "hostname R9\n!\nend\n"}, tmp_path / "p")
    assert hosts == {"r9": "R9.cfg"}
    assert len(list((tmp_path / "p" / "configs").iterdir())) == 10


def test_problem_lines_match_whole_lines_only() -> None:
    config = "interface G0/0\n ip nat inside\n!\nip nat inside source static 10.1.1.1 1.1.1.1\n"
    assert problem_lines(config, ["ip nat inside source static 10.1.1.1 1.1.1.1"]) == {4}


def test_problem_lines_hidden_secret_matches_prefix() -> None:
    config = "hostname R1\nenable password cisco123\n"
    assert problem_lines(config, ["enable password <hidden>"]) == {2}


def test_added_lines_and_diff() -> None:
    before, after = "a\nb\nc\n", "a\nb2\nc\nd\n"
    assert added_lines(before, after) == {2, 4}
    text = config_diff(before, after, "R1")
    assert "+b2" in text and "-b" in text


# ---- topology.py --------------------------------------------------------------

def _iface(node: str, name: str, address: str) -> InterfaceInfo:
    return InterfaceInfo(node, name, IPv4Interface(address), True, None, None)


POLICY = Policy.model_validate({
    "zones": {
        "staff": ["10.1.30.0/24", "10.2.30.0/24"],
        "servers": ["10.1.50.0/24"],
        "internet": {"subnets": ["198.51.100.0/24"], "external": True, "start_location": "isp"},
    },
})
FACTS = NetworkFacts(
    interfaces=[
        _iface("hq", "Vlan30", "10.1.30.1/24"),
        _iface("hq", "Vlan50", "10.1.50.1/24"),
        _iface("br1", "G0/0.30", "10.2.30.1/24"),
        _iface("edge", "G0/1", "203.0.113.2/29"),
    ],
    routing_nodes={"hq", "br1", "edge", "isp"},
    external_nodes={"isp"},
    nats=[StaticNat("edge", IPv4Address("10.1.50.20"), IPv4Address("203.0.113.6"), "ip nat ...")],
    file_nodes={},
)
SITES = zone_sites(POLICY, FACTS)


def test_zone_sites_split_zones_by_gateway() -> None:
    assert set(SITES) == {"staff@hq", "staff@br1", "servers@hq", "internet"}
    assert SITES["staff@br1"].label == "staff (BR1)"
    assert SITES["servers@hq"].label == "servers"        # only one site: no suffix


def test_place_of_follows_static_nat() -> None:
    assert place_of("203.0.113.6", SITES, FACTS) == "servers@hq"
    assert place_of("10.2.30.9", SITES, FACTS) == "staff@br1"
    assert place_of("198.51.100.1", SITES, FACTS) == "internet"
    assert place_of("203.0.113.2", SITES, FACTS) == "edge"   # a device's own address
    assert place_of("8.8.8.8", SITES, FACTS) is None


def test_flow_arrows_group_and_classify() -> None:
    changes = [
        FlowChange("f1", "DENIED_IN", "DELIVERED_TO_SUBNET", "", "isp", "198.51.100.1", "203.0.113.6", "1433", "TCP"),
        FlowChange("f2", "DENIED_IN", "DELIVERED_TO_SUBNET", "", "isp", "198.51.100.7", "203.0.113.6", "1433", "TCP"),
        FlowChange("f3", "ACCEPTED", "NO_ROUTE", "", "hq", "10.1.30.5", "10.2.30.9", "", "ICMP"),
        FlowChange("f4", "DENIED_IN", "ACCEPTED", "", "edge", "203.0.113.3", "10.1.50.1", "22", "TCP"),
    ]
    arrows = {(a.source, a.target): a for a in flow_arrows(changes, SITES, FACTS)}
    assert set(arrows) == {("internet", "servers@hq"), ("staff@hq", "staff@br1")}
    # f1 + f2 + f4 merge into one arrow. f4's source (203.0.113.3) is in no zone, but a
    # public address still counts as the internet.
    assert arrows[("internet", "servers@hq")].label == "NEW tcp/1433, tcp/22"
    assert arrows[("staff@hq", "staff@br1")].kind == "broken"
    assert arrows[("staff@hq", "staff@br1")].label == "BROKEN"


def test_depth_from_and_dot() -> None:
    links = [Link("edge", "isp"), Link("core", "edge"), Link("core", "hq")]
    assert depth_from(["isp"], links) == {"isp": 0, "edge": 1, "core": 2, "hq": 3}
    findings = [Finding("EXP-03", "t", Severity.HIGH, "edge", None, "", "", ""),
                Finding("HLT-01", "t", Severity.INFO, "hq", None, "", "", "")]
    severities = device_severity(findings)
    assert severities == {"edge": Severity.HIGH}                 # INFO doesn't colour a device
    arrows = flow_arrows([FlowChange("f", "DENIED_IN", "ACCEPTED", "", "isp", "198.51.100.1",
                                     "203.0.113.6", "1433", "TCP")], SITES, FACTS)
    dot = build_dot(["core", "edge", "hq", "isp"], links, SITES, severities, arrows, {"edge"})
    assert '"dev:edge" [label="EDGE\\nHIGH\\n(changed)"' in dot
    assert '"dev:isp" -> "dev:edge"' in dot                      # cables point away from the internet
    assert '"site:internet" -> "site:servers@hq" [label="NEW tcp/1433"' in dot
