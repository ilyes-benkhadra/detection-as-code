"""Moteur d'évaluation Sigma minimal, pour tester les règles sur des événements JSON.

pySigma sait lire et convertir les règles, mais pas les exécuter. Ce module parcourt
l'arbre de conditions que pySigma construit et l'évalue sur un événement (un dict).
Le but n'est pas de remplacer un SIEM : c'est de pouvoir écrire des tests unitaires
« cet événement doit déclencher la règle, celui-ci non », et de les lancer en CI.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.correlations import SigmaCorrelationRule, SigmaCorrelationType
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
)

Event = Mapping[str, Any]

# Champ utilisé pour les recherches par mots-clés (sections « keywords » de Sigma).
KEYWORD_FIELDS = ("message", "raw")


class UnsupportedSigmaFeature(Exception):
    """Levée quand une règle utilise une fonction Sigma que ce moteur ne gère pas."""


_REGEX_CACHE: dict[tuple[int, bool], tuple[SigmaString, re.Pattern[str]]] = {}


def _string_regex(value: SigmaString, cased: bool) -> re.Pattern[str]:
    """Traduit une chaîne Sigma (avec jokers * et ?) en regex ancrée, avec un cache.

    Les SigmaString ne sont pas hachables : on indexe le cache par identité d'objet et
    on garde une référence à l'objet pour que son identifiant ne soit pas réutilisé.
    """
    key = (id(value), cased)
    cached = _REGEX_CACHE.get(key)
    if cached is None or cached[0] is not value:
        flags = re.DOTALL | (0 if cased else re.IGNORECASE)
        pattern = re.compile("^" + value.to_regex().regexp.to_plain() + "$", flags)
        cached = (value, pattern)
        _REGEX_CACHE[key] = cached
    return cached[1]


def _get_field(event: Event, field: str) -> Any:
    """Lit un champ, y compris un champ imbriqué écrit avec des points (process.name)."""
    if field in event:
        return event[field]
    current: Any = event
    for part in field.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list | tuple):
        return list(value)
    return [value]


def _match_value(expected: Any, actual: Any) -> bool:
    """Compare une valeur Sigma à la valeur d'un champ de l'événement."""
    if isinstance(expected, SigmaExists):
        return (actual is not None) == expected.exists
    if isinstance(expected, SigmaNull):
        return actual is None or actual == ""
    if actual is None:
        return False

    for item in _as_list(actual):
        if _match_single(expected, item):
            return True
    return False


def _match_single(expected: Any, actual: Any) -> bool:
    if isinstance(expected, SigmaCasedString):
        return bool(_string_regex(expected, True).match(str(actual)))
    if isinstance(expected, SigmaString):
        return bool(_string_regex(expected, False).match(str(actual)))
    if isinstance(expected, SigmaRegularExpression):
        flags = 0
        if SigmaRegularExpressionFlag.IGNORECASE in expected.flags:
            flags |= re.IGNORECASE
        if SigmaRegularExpressionFlag.MULTILINE in expected.flags:
            flags |= re.MULTILINE
        if SigmaRegularExpressionFlag.DOTALL in expected.flags:
            flags |= re.DOTALL
        return re.search(expected.regexp.to_plain() if isinstance(expected.regexp, SigmaString)
                         else str(expected.regexp), str(actual), flags) is not None
    if isinstance(expected, SigmaNumber):
        try:
            return float(actual) == float(expected.number)
        except (TypeError, ValueError):
            return False
    if isinstance(expected, SigmaBool):
        if isinstance(actual, bool):
            return actual == expected.boolean
        return str(actual).lower() == str(expected.boolean).lower()
    if isinstance(expected, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(str(actual)) in expected.network
        except ValueError:
            return False
    if isinstance(expected, SigmaCompareExpression):
        try:
            a, b = float(actual), float(expected.number.number)
        except (TypeError, ValueError):
            return False
        op = expected.op
        return {
            SigmaCompareExpression.CompareOperators.LT: a < b,
            SigmaCompareExpression.CompareOperators.LTE: a <= b,
            SigmaCompareExpression.CompareOperators.GT: a > b,
            SigmaCompareExpression.CompareOperators.GTE: a >= b,
        }[op]
    raise UnsupportedSigmaFeature(f"type de valeur non géré : {type(expected).__name__}")


def _match_keyword(expected: Any, actual: Any) -> bool:
    if actual is None:
        return False
    if isinstance(expected, SigmaString):
        regex = _string_regex(expected, isinstance(expected, SigmaCasedString))
        unanchored = regex.pattern.removeprefix("^").removesuffix("$")
        return re.search(unanchored, str(actual), regex.flags) is not None
    return _match_value(expected, actual)


def _evaluate(node: Any, event: Event) -> bool:
    if isinstance(node, ConditionAND):
        return all(_evaluate(arg, event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(_evaluate(arg, event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not _evaluate(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _match_value(node.value, _get_field(event, node.field))
    if isinstance(node, ConditionValueExpression):
        # Un mot-clé Sigma est une recherche plein texte : il suffit qu'il apparaisse
        # quelque part dans le message, comme dans un SIEM.
        return any(_match_keyword(node.value, event.get(f)) for f in KEYWORD_FIELDS)
    raise UnsupportedSigmaFeature(f"nœud de condition non géré : {type(node).__name__}")


def rule_matches(rule: SigmaRule, event: Event) -> bool:
    """Vrai si l'événement déclenche la règle (une des conditions suffit)."""
    for condition in rule.detection.parsed_condition:
        if _evaluate(condition.parse(), event):
            return True
    return False


@dataclass(frozen=True)
class CorrelationAlert:
    rule_title: str
    group: tuple[tuple[str, Any], ...]
    count: int
    first_seen: datetime
    last_seen: datetime


def _parse_ts(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def evaluate_correlation(
    correlation: SigmaCorrelationRule,
    events: Iterable[Event],
    timestamp_field: str = "timestamp",
) -> list[CorrelationAlert]:
    """Évalue une règle de corrélation « event_count » sur une série d'événements.

    On garde, par groupe (par exemple par IP source), une fenêtre glissante de la durée
    `timespan`. Une alerte est émise la première fois que le seuil est atteint dans la
    fenêtre, puis la fenêtre est vidée pour ne pas réémettre la même alerte en boucle.
    """
    if correlation.type != SigmaCorrelationType.EVENT_COUNT:
        raise UnsupportedSigmaFeature(f"corrélation non gérée : {correlation.type}")

    base_rules = [ref.rule for ref in correlation.rules]
    window = timedelta(seconds=correlation.timespan.seconds)
    cond = correlation.condition
    group_by = list(correlation.group_by or [])

    def threshold_reached(n: int) -> bool:
        op = cond.op.name.lower()
        return {
            "gte": n >= cond.count,
            "gt": n > cond.count,
            "lte": n <= cond.count,
            "lt": n < cond.count,
            "eq": n == cond.count,
        }[op]

    buckets: dict[tuple[tuple[str, Any], ...], list[datetime]] = {}
    alerts: list[CorrelationAlert] = []
    matching = [e for e in events if any(rule_matches(r, e) for r in base_rules)]
    matching.sort(key=lambda e: _parse_ts(_get_field(e, timestamp_field)))
    for event in matching:
        ts = _parse_ts(_get_field(event, timestamp_field))
        key = tuple((f, _get_field(event, f)) for f in group_by)
        bucket = [t for t in buckets.get(key, []) if ts - t <= window]
        bucket.append(ts)
        if threshold_reached(len(bucket)):
            alerts.append(CorrelationAlert(correlation.title, key, len(bucket), bucket[0], ts))
            bucket = []
        buckets[key] = bucket
    return alerts


def load_collection(paths: Iterable[Path]) -> SigmaCollection:
    """Charge toutes les règles (et corrélations) d'une liste de fichiers YAML."""
    collection = SigmaCollection.load_ruleset([str(p) for p in paths])
    collection.resolve_rule_references()
    return collection
