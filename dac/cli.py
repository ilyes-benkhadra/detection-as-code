"""Ligne de commande : valider, tester, convertir et mesurer la couverture des règles.

    dac validate          contrôle qualité des métadonnées de chaque règle
    dac test              rejoue les cas de test et affiche un tableau de résultats
    dac convert           traduit les règles en requêtes Splunk, Lucene (Elastic) et ES|QL
    dac coverage          génère la carte de couverture MITRE ATT&CK
    dac hunt FICHIER      applique toutes les règles à un fichier d'événements JSON Lines
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from sigma.backends.elasticsearch import ESQLBackend, LuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule

from dac.attack import TACTIC_ORDER, TECHNIQUES
from dac.cases import ROOT, cases_for, rule_files
from dac.engine import evaluate_correlation, load_collection, rule_matches

REQUIRED_FIELDS = ("id", "title", "description", "author", "date", "level", "falsepositives")
BACKENDS = {
    "splunk": (SplunkBackend, "spl"),
    "lucene": (LuceneBackend, "lucene"),
    "esql": (ESQLBackend, "esql"),
}


def _source(rule: SigmaRule | SigmaCorrelationRule) -> Path:
    return Path(str(rule.source.path)) if rule.source else Path("?")


def _techniques(rule: SigmaRule | SigmaCorrelationRule) -> list[str]:
    return sorted(
        t.name.upper()
        for t in rule.tags
        if t.namespace == "attack" and t.name.lower().startswith("t")
    )


def cmd_validate(_: argparse.Namespace) -> int:
    collection = load_collection(rule_files())
    problems: list[str] = []
    for rule in collection.rules:
        name = _source(rule).name
        for err in getattr(rule, "errors", []):
            problems.append(f"{name}: {err}")
        for field in REQUIRED_FIELDS:
            if not getattr(rule, field, None):
                problems.append(f"{name}: champ obligatoire manquant « {field} »")
        if not _techniques(rule):
            problems.append(f"{name}: aucune technique ATT&CK dans les tags")
        if cases_for(_source(rule)) is None:
            problems.append(f"{name}: aucun cas de test dans tests/cases/")
    for p in problems:
        print(f"✗ {p}")
    print(f"{len(collection.rules)} règles, {len(problems)} problème(s).")
    return 1 if problems else 0


def cmd_test(_: argparse.Namespace) -> int:
    collection = load_collection(rule_files())
    failed = 0
    print(f"{'Règle':<58} {'VP':>7} {'VN':>7}")
    print("-" * 74)
    for rule in collection.rules:
        cases = cases_for(_source(rule))
        if cases is None:
            print(f"{rule.title[:57]:<58} {'aucun cas':>15}")
            failed += 1
            continue
        if isinstance(rule, SigmaCorrelationRule):
            alerts = evaluate_correlation(rule, cases.events)
            got = sorted((dict(a.group) for a in alerts), key=str)
            ok = got == sorted(cases.expected_alerts, key=str)
            status = f"{len(alerts)} alerte(s) {'✓' if ok else '✗'}"
            print(f"{rule.title[:57]:<58} {status:>15}")
            failed += 0 if ok else 1
            continue
        tp = sum(rule_matches(rule, e) for e in cases.match)
        tn = sum(not rule_matches(rule, e) for e in cases.no_match)
        ok = tp == len(cases.match) and tn == len(cases.no_match)
        failed += 0 if ok else 1
        mark = "✓" if ok else "✗"
        print(
            f"{rule.title[:57]:<58} {tp:>3}/{len(cases.match):<3} "
            f"{tn:>3}/{len(cases.no_match):<3}{mark}"
        )
    print(f"\n{len(collection.rules) - failed}/{len(collection.rules)} règles conformes.")
    return 1 if failed else 0


def cmd_convert(args: argparse.Namespace) -> int:
    collection = load_collection(rule_files())
    out_dir = Path(args.output)
    targets = args.target or list(BACKENDS)
    report: list[str] = []
    for target in targets:
        backend_cls, ext = BACKENDS[target]
        backend = backend_cls(collect_errors=True)
        target_dir = out_dir / target
        target_dir.mkdir(parents=True, exist_ok=True)
        converted = 0
        for rule in collection.rules:
            if isinstance(rule, SigmaRule) and rule._backreferences:
                # Brique d'une corrélation : convertie avec la corrélation elle-même.
                continue
            sub = load_collection([_source(rule)] + _referenced_sources(rule, collection))
            try:
                queries = backend.convert(sub)
            except Exception as exc:  # noqa: BLE001 - on veut un rapport, pas un arrêt
                report.append(f"{target}: {_source(rule).name}: {exc}")
                continue
            if not queries:
                continue
            path = target_dir / f"{_source(rule).stem}.{ext}"
            path.write_text("\n".join(str(q) for q in queries) + "\n", encoding="utf-8")
            converted += 1
        for rule, err in backend.errors:
            report.append(f"{target}: {_source(rule).name}: {err}")
        report = list(dict.fromkeys(report))
        print(f"{target:<7} {converted} requête(s) dans {target_dir}")
    if report:
        print("\nNon converti (limites du langage cible) :")
        for line in report:
            print(f"  - {line}")
    return 0


def _referenced_sources(rule, collection) -> list[Path]:
    if not isinstance(rule, SigmaCorrelationRule):
        return []
    return [_source(ref.rule) for ref in rule.rules]


def build_coverage(collection) -> tuple[str, dict]:
    by_technique: dict[str, list[str]] = defaultdict(list)
    for rule in collection.rules:
        for tech in _techniques(rule):
            by_technique[tech].append(rule.title)

    lines = [
        "# Couverture MITRE ATT&CK",
        "",
        "Généré par `dac coverage` à partir des tags des règles. Ne pas éditer à la main.",
        "",
        f"**{len(collection.rules)} règles** couvrent **{len(by_technique)} techniques** "
        f"ATT&CK.",
        "",
        "| Tactique | Technique | Nom | Règles |",
        "| --- | --- | --- | --- |",
    ]
    rows = []
    for tech, rules in by_technique.items():
        name, tactic = TECHNIQUES.get(tech, ("(inconnue)", "?"))
        rows.append((TACTIC_ORDER.index(tactic) if tactic in TACTIC_ORDER else 99, tactic,
                     tech, name, rules))
    for _, tactic, tech, name, rules in sorted(rows):
        url = "https://attack.mitre.org/techniques/" + tech.replace(".", "/") + "/"
        lines.append(
            f"| {tactic} | [{tech}]({url}) | {name} | "
            + "<br>".join(sorted({r.replace("|", "\\|") for r in rules}))
            + " |"
        )

    layer = {
        "name": "detection-as-code",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Techniques couvertes par au moins une règle testée",
        "gradient": {"colors": ["#ffffff", "#2f9e44"], "minValue": 0, "maxValue": 3},
        "techniques": [
            {
                "techniqueID": tech,
                "score": min(len(rules), 3),
                "comment": "; ".join(sorted(set(rules))),
                "enabled": True,
            }
            for tech, rules in sorted(by_technique.items())
        ],
    }
    return "\n".join(lines) + "\n", layer


def cmd_coverage(args: argparse.Namespace) -> int:
    collection = load_collection(rule_files())
    markdown, layer = build_coverage(collection)
    docs = ROOT / "docs"
    md_path, layer_path = docs / "coverage.md", docs / "attack-navigator-layer.json"
    layer_json = json.dumps(layer, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        stale = [
            p.name
            for p, content in ((md_path, markdown), (layer_path, layer_json))
            if not p.exists() or p.read_text(encoding="utf-8") != content
        ]
        if stale:
            print(f"Couverture périmée : {', '.join(stale)}. Lancer `dac coverage`.")
            return 1
        print("Couverture à jour.")
        return 0
    md_path.write_text(markdown, encoding="utf-8")
    layer_path.write_text(layer_json, encoding="utf-8")
    print(f"Écrit {md_path.relative_to(ROOT)} et {layer_path.relative_to(ROOT)}")
    return 0


def cmd_hunt(args: argparse.Namespace) -> int:
    collection = load_collection(rule_files())
    events = [
        json.loads(line)
        for line in Path(args.events).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    alerts: list[dict] = []
    for rule in collection.rules:
        level = rule.level.name.lower() if rule.level else "?"
        if isinstance(rule, SigmaCorrelationRule):
            for alert in evaluate_correlation(rule, events):
                alerts.append({"timestamp": alert.last_seen.isoformat().replace("+00:00", "Z"),
                               "rule": rule.title, "level": level,
                               "techniques": _techniques(rule), "group": dict(alert.group),
                               "count": alert.count,
                               "first_seen": alert.first_seen.isoformat()})
            continue
        if level == "informational" and not args.all:
            continue
        for event in events:
            if rule_matches(rule, event):
                alerts.append({"timestamp": event.get("timestamp", ""), "rule": rule.title,
                               "level": level, "techniques": _techniques(rule),
                               "event": event})
    # Chronologie : l'ordre des alertes raconte l'attaque.
    alerts.sort(key=lambda a: str(a["timestamp"]))
    for alert in alerts:
        print(json.dumps(alert, ensure_ascii=False))
    hits = len(alerts)
    print(f"{hits} alerte(s) sur {len(events)} événement(s).", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dac", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate").set_defaults(func=cmd_validate)
    sub.add_parser("test").set_defaults(func=cmd_test)
    p = sub.add_parser("convert")
    p.add_argument("-t", "--target", action="append", choices=list(BACKENDS))
    p.add_argument("-o", "--output", default="build")
    p.set_defaults(func=cmd_convert)
    p = sub.add_parser("coverage")
    p.add_argument("--check", action="store_true", help="échoue si docs/ n'est pas à jour")
    p.set_defaults(func=cmd_coverage)
    p = sub.add_parser("hunt")
    p.add_argument("events", help="fichier JSON Lines, un événement par ligne")
    p.add_argument("--all", action="store_true", help="inclure les règles informatives")
    p.set_defaults(func=cmd_hunt)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
