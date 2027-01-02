"""Tests of the engine itself, independent of the repository's rules."""

from sigma.collection import SigmaCollection

from dac.engine import rule_matches


def _rule(detection: str):
    yaml = f"""
title: t
logsource: {{category: test}}
detection:
{detection}
"""
    return SigmaCollection.from_yaml(yaml).rules[0]


def test_case_insensitive_by_default() -> None:
    r = _rule("  sel:\n    Image|endswith: '/BASH'\n  condition: sel")
    assert rule_matches(r, {"Image": "/bin/bash"})


def test_cased_modifier() -> None:
    r = _rule("  sel:\n    Image|cased|endswith: '/BASH'\n  condition: sel")
    assert not rule_matches(r, {"Image": "/bin/bash"})


def test_contains_all() -> None:
    r = _rule("  sel:\n    C|contains|all: [a, b]\n  condition: sel")
    assert rule_matches(r, {"C": "xaxbx"})
    assert not rule_matches(r, {"C": "xax"})


def test_cidr() -> None:
    r = _rule("  sel:\n    ip|cidr: 10.0.0.0/8\n  condition: sel")
    assert rule_matches(r, {"ip": "10.1.2.3"})
    assert not rule_matches(r, {"ip": "192.168.1.1"})
    assert not rule_matches(r, {"ip": "pas une ip"})


def test_not_and_one_of() -> None:
    r = _rule(
        "  sel_a:\n    x: 1\n  sel_b:\n    y: 2\n  filter:\n    z: 3\n"
        "  condition: 1 of sel_* and not filter"
    )
    assert rule_matches(r, {"x": 1})
    assert rule_matches(r, {"y": 2})
    assert not rule_matches(r, {"x": 1, "z": 3})


def test_missing_field_never_matches() -> None:
    r = _rule("  sel:\n    x|contains: a\n  condition: sel")
    assert not rule_matches(r, {})


def test_null_and_exists() -> None:
    r = _rule("  sel:\n    x: null\n  condition: sel")
    assert rule_matches(r, {})
    r = _rule("  sel:\n    x|exists: true\n  condition: sel")
    assert rule_matches(r, {"x": ""}) and not rule_matches(r, {})


def test_nested_field_with_dots() -> None:
    r = _rule("  sel:\n    process.name: bash\n  condition: sel")
    assert rule_matches(r, {"process": {"name": "bash"}})


def test_list_values() -> None:
    r = _rule("  sel:\n    tags: admin\n  condition: sel")
    assert rule_matches(r, {"tags": ["user", "admin"]})


def test_keywords_are_full_text() -> None:
    r = _rule("  kw:\n    - 'Failed password'\n  condition: kw")
    assert rule_matches(r, {"message": "sshd: Failed password for root"})


def test_numeric_compare() -> None:
    r = _rule("  sel:\n    size|gte: 1000\n  condition: sel")
    assert rule_matches(r, {"size": 1500})
    assert not rule_matches(r, {"size": "abc"})
