"""Lecture des cas de test associés aux règles (tests/cases/<nom de la règle>.yml)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
CASES_DIR = ROOT / "tests" / "cases"


@dataclass
class RuleCases:
    rule_path: Path
    match: list[dict[str, Any]] = field(default_factory=list)
    no_match: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    expected_alerts: list[dict[str, Any]] = field(default_factory=list)


def rule_files() -> list[Path]:
    return sorted(RULES_DIR.rglob("*.yml"))


def cases_for(rule_path: Path) -> RuleCases | None:
    case_file = CASES_DIR / rule_path.name
    if not case_file.exists():
        return None
    data = yaml.safe_load(case_file.read_text(encoding="utf-8")) or {}
    return RuleCases(
        rule_path=rule_path,
        match=data.get("match", []),
        no_match=data.get("no_match", []),
        events=data.get("events", []),
        expected_alerts=data.get("expected_alerts", []),
    )
