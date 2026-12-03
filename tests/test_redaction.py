"""Redaction must remove every secret before anything is sent to an LLM."""

from netposture.explain import build_prompt, redact
from netposture.models import Finding, Severity


def test_passwords_and_secrets_are_removed() -> None:
    text = (
        "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\n"
        "enable password cisco123\n"
        "username admin privilege 15 secret 5 $1$abc$def\n"
        "username bob password 7 0822455D0A16\n"
        " password letmein\n"
    )
    out = redact(text)
    for secret in ("hx5rVt7rPNoS4wqbXKX7m0", "cisco123", "$1$abc$def", "0822455D0A16", "letmein"):
        assert secret not in out
    assert "enable secret 5 <REDACTED>" in out
    assert "username admin privilege 15 secret 5 <REDACTED>" in out


def test_snmp_communities_and_keys_are_removed() -> None:
    out = redact(
        "snmp-server community public RO\n"
        " ip ospf message-digest-key 1 md5 OspfK3y\n"
        "tacacs-server key T4cacs\n"
        "crypto isakmp key IkeSecret address 0.0.0.0\n"
        " key-string 7 ABCDEF\n"
    )
    for secret in ("public", "OspfK3y", "T4cacs", "IkeSecret", "ABCDEF"):
        assert secret not in out
    assert "snmp-server community <REDACTED> RO" in out


def test_public_ips_are_replaced_consistently_private_ips_kept() -> None:
    out = redact("permit tcp any host 203.0.113.5 eq 443\n"
                 "ip nat inside source static 10.10.50.20 203.0.113.5\n"
                 "ip route 0.0.0.0 0.0.0.0 8.8.8.8")
    assert "203.0.113.5" not in out and "8.8.8.8" not in out
    assert out.count("<PUBLIC-IP-1>") == 2       # same address, same placeholder
    assert "<PUBLIC-IP-2>" in out
    assert "10.10.50.20" in out                   # private addresses keep their meaning


def test_masks_are_not_mistaken_for_addresses() -> None:
    out = redact("ip address 10.0.0.1 255.255.255.252\n permit 10.10.10.0 0.0.0.255")
    assert "255.255.255.252" in out and "0.0.0.255" in out


def test_prompt_is_redacted() -> None:
    finding = Finding("HRD-04", "Default SNMP community", Severity.CRITICAL, "core", "snmp",
                      "snmp-server community public RO\nlogging host 198.51.100.9", "", "")
    prompt = build_prompt(finding)
    assert "public RO" not in prompt and "198.51.100.9" not in prompt
