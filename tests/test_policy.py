"""Unit tests for policy.yaml loading and validation."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from netposture.policy import Policy, find_policy, load_policy

LAB = Path(__file__).parent.parent / "lab"


def test_lab_policy_loads() -> None:
    policy = load_policy(LAB / "policy.yaml")
    assert set(policy.zones) >= {"admin", "finance", "staff", "guest", "servers", "dmz", "internet"}
    assert len(policy.zones["staff"].subnets) == 3
    assert policy.zones["internet"].external
    assert policy.must_reach[0].from_zone == "finance" and policy.must_reach[0].ports == [443, 1433]


def test_list_shorthand_and_single_target() -> None:
    policy = Policy.model_validate({
        "zones": {"a": ["10.0.0.0/24"], "b": ["10.0.1.0/24"]},
        "must_not_reach": [{"from": "a", "to": "b"}],
    })
    assert policy.must_not_reach[0].to == ["b"]


def test_unknown_zone_is_rejected() -> None:
    with pytest.raises(ValidationError, match="unknown zone"):
        Policy.model_validate({"zones": {"a": ["10.0.0.0/24"]}, "must_not_reach": [{"from": "a", "to": ["typo"]}]})


def test_bad_subnet_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate({"zones": {"a": ["10.0.0.300/24"]}})


def test_external_zone_needs_start_location() -> None:
    with pytest.raises(ValidationError, match="start_location"):
        Policy.model_validate({"zones": {"internet": {"subnets": ["198.51.100.0/24"], "external": True}}})


def test_find_policy_looks_one_level_up() -> None:
    assert find_policy(LAB / "baseline") == LAB / "policy.yaml"
