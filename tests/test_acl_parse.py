"""Unit tests for ACL text parsing and the ACL-02 permissiveness rules (no Batfish needed)."""

from ipaddress import IPv4Network

from netposture.acl_parse import ANY, first_match_permits, parse_acl_line
from netposture.checks.acl import classify_permissive
from netposture.models import Severity


def test_parse_extended_line_with_ports_and_log() -> None:
    e = parse_acl_line("deny tcp host 198.51.100.66 10.0.0.0 0.0.0.255 eq 443 log", standard=False)
    assert e.action == "deny" and e.protocol == "tcp"
    assert e.src == IPv4Network("198.51.100.66/32")
    assert e.dst == IPv4Network("10.0.0.0/24")
    assert e.dst_ports == "eq 443" and e.log


def test_parse_standard_line_and_sequence_number() -> None:
    e = parse_acl_line("10 permit 10.10.10.0 0.0.0.255", standard=True)
    assert e.action == "permit" and e.src == IPv4Network("10.10.10.0/24") and e.dst == ANY


def test_remarks_and_unknown_lines_are_skipped() -> None:
    assert parse_acl_line("remark hello", standard=False) is None
    assert parse_acl_line("permit tcp object-group X any", standard=False) is None


def test_permit_ip_any_any_is_high() -> None:
    assert classify_permissive(parse_acl_line("permit ip any any", False)) == Severity.HIGH


def test_permit_any_to_internal_subnet_is_medium() -> None:
    assert classify_permissive(parse_acl_line("permit ip any 10.10.20.0 0.0.0.255", False)) == Severity.MEDIUM


def test_permit_all_tcp_ports_is_medium() -> None:
    assert classify_permissive(parse_acl_line("permit tcp any any", False)) == Severity.MEDIUM


def test_specific_lines_are_fine() -> None:
    for line in ("permit tcp any host 203.0.113.5 eq 443", "permit ip 10.10.40.0 0.0.0.255 any",
                 "deny ip any any log", "permit tcp any host 203.0.113.2 established"):
        assert classify_permissive(parse_acl_line(line, False)) is None, line


def test_standard_acl_first_match() -> None:
    acl = [parse_acl_line("permit 10.10.10.0 0.0.0.255", True), parse_acl_line("deny any log", True)]
    assert first_match_permits(acl, IPv4Network("10.10.10.0/24"))
    assert not first_match_permits(acl, IPv4Network("10.10.40.0/24"))
    assert not first_match_permits([], IPv4Network("10.10.10.0/24"))  # implicit deny
