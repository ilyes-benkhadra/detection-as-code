"""Chaque règle est testée sur ses propres cas : vrais positifs et vrais négatifs.

Une règle sans cas de test fait échouer la CI : on ne fusionne pas une détection
qu'on n'a jamais vue se déclencher.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule

from dac.cases import cases_for, rule_files
from dac.engine import evaluate_correlation, load_collection, rule_matches

RULES = rule_files()
COLLECTION = load_collection(RULES)


def _rule_from_file(path: Path):
    for rule in COLLECTION.rules:
        if rule.source and Path(str(rule.source.path)).resolve() == path.resolve():
            return rule
    raise LookupError(path)


def _ids(paths: list[Path]) -> list[str]:
    return [p.stem for p in paths]


@pytest.mark.parametrize("path", RULES, ids=_ids(RULES))
def test_rule_has_cases(path: Path) -> None:
    cases = cases_for(path)
    assert cases is not None, f"aucun cas de test pour {path.name} (tests/cases/{path.name})"
    assert cases.match or cases.events, "il faut au moins un vrai positif"


@pytest.mark.parametrize("path", RULES, ids=_ids(RULES))
def test_rule_true_positives(path: Path) -> None:
    rule = _rule_from_file(path)
    if isinstance(rule, SigmaCorrelationRule):
        pytest.skip("corrélation : voir test_correlations")
    cases = cases_for(path)
    assert cases is not None
    missed = [e for e in cases.match if not rule_matches(rule, e)]
    assert not missed, f"faux négatifs : {missed}"


@pytest.mark.parametrize("path", RULES, ids=_ids(RULES))
def test_rule_true_negatives(path: Path) -> None:
    rule = _rule_from_file(path)
    if isinstance(rule, SigmaCorrelationRule):
        pytest.skip("corrélation : voir test_correlations")
    cases = cases_for(path)
    assert cases is not None
    noisy = [e for e in cases.no_match if rule_matches(rule, e)]
    assert not noisy, f"faux positifs : {noisy}"


CORRELATIONS = [r for r in COLLECTION.rules if isinstance(r, SigmaCorrelationRule)]


@pytest.mark.parametrize("corr", CORRELATIONS, ids=[c.title for c in CORRELATIONS])
def test_correlations(corr: SigmaCorrelationRule) -> None:
    cases = cases_for(Path(str(corr.source.path)))
    assert cases is not None
    alerts = evaluate_correlation(corr, cases.events)
    got = sorted((dict(a.group) for a in alerts), key=str)
    assert got == sorted(cases.expected_alerts, key=str)


def test_no_duplicate_ids() -> None:
    ids = [str(r.id) for r in COLLECTION.rules]
    assert len(ids) == len(set(ids))


def test_collection_has_no_errors() -> None:
    errors = [(r.title, e) for r in COLLECTION.rules for e in getattr(r, "errors", [])]
    assert not errors, errors


def test_every_rule_is_mapped_to_attack() -> None:
    unmapped = [
        r.title
        for r in COLLECTION.rules
        if not any(t.namespace == "attack" and t.name.startswith("t") for t in r.tags)
    ]
    assert not unmapped, f"règles sans technique ATT&CK : {unmapped}"


def test_collection_parses_standalone() -> None:
    # Sanity : la même collection se recharge depuis le YAML sans référence au dépôt.
    SigmaCollection.from_yaml(RULES[0].read_text(encoding="utf-8"))
