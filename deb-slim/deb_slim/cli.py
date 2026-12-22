"""Interface en ligne de commande minimale pour usage headless (SSH)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from deb_slim.executor import run_rules
from deb_slim.os_check import UnsupportedOSError, assert_debian_trixie
from deb_slim.rules_engine import (
    DEFAULT_PROTECTED_PACKAGES,
    DEFAULT_PROTECTED_PATHS,
    build_rules_list,
    load_rules_config,
)
from deb_slim.version import format_version_banner
from scanner.disk_scanner import format_bytes, get_disk_usage, scan_directory


def _cmd_scan(args: argparse.Namespace) -> int:
    usage = get_disk_usage("/")
    result = scan_directory(args.path, max_depth=args.depth, prefer_ncdu=not args.no_ncdu)
    if args.json:
        print(json.dumps({"disk": usage, "scan": result}, indent=2, ensure_ascii=False))
        return 0

    print(f"Disque / : {usage['used_human']} utilisés / {usage['total_human']} ({usage['free_human']} libres)")
    print(f"Moteur de scan : {result['engine']} | Racine : {result['root']}")
    for child in result["tree"].get("children", [])[:15]:
        print(f"  {format_bytes(child['size_bytes']):>10}  {child['path']}")
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    config = load_rules_config(args.rules)
    rules = build_rules_list(config)
    print(format_version_banner(args.rules))
    print(f"{'ID':<28} {'CATÉGORIE':<15} {'RISQUE':<10} {'ESTIMATION':<10} CIBLE")
    print("-" * 96)
    for rule in rules:
        print(
            f"{rule.id:<28} {rule.category:<15} {rule.risk:<10} "
            f"{rule.reclaim_estimate:<10} {rule.target}"
        )
    return 0


def _cmd_apply(args: argparse.Namespace) -> int:
    config = load_rules_config(args.rules)
    rules = build_rules_list(config)
    protected_paths = list(config.get("protected_paths") or DEFAULT_PROTECTED_PATHS)
    protected_packages = list(config.get("protected_packages") or DEFAULT_PROTECTED_PACKAGES)

    if args.rule:
        selected = set(args.rule)
    elif args.all_safe:
        selected = {r.id for r in rules if r.risk == "SÛR"}
    else:
        selected = set()

    if not selected:
        print(
            "Aucune règle sélectionnée (politique conservatrice). "
            "Utilisez --rule <id> ou --all-safe.",
            file=sys.stderr,
        )
        return 0

    report = run_rules(
        rules=rules,
        selected_ids=selected,
        dry_run=not args.execute,
        protected_paths=protected_paths,
        protected_packages=protected_packages,
    )
    print(
        f"[{report['mode']}] {report['removed_count']} action(s), "
        f"{report['skipped_count']} ignorée(s), "
        f"{report['reclaimed_human']} mesuré(s)."
    )
    for item in report["items"]:
        if item["decision"] == "CONSERVÉ":
            continue
        print(f"  [{item['decision']:<11}] {item['target']} — {item['status']} ({item['size_human']})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="deb-slim",
        description="Nettoyage sécurisé de Debian 13 (trixie) + GNOME",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Afficher la version de deb-slim et le SHA256 du rules.yaml chargé",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="Chemin alternatif vers rules.yaml",
    )
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Analyser l'espace disque")
    scan_p.add_argument("--path", default="/home", help="Dossier racine à scanner")
    scan_p.add_argument("--depth", type=int, default=2, help="Profondeur de l'arbre")
    scan_p.add_argument("--no-ncdu", action="store_true", help="Forcer le scanner Python pur")
    scan_p.add_argument("--json", action="store_true", help="Sortie JSON")
    scan_p.set_defaults(func=_cmd_scan)

    rules_p = sub.add_parser("rules", help="Lister les règles de nettoyage")
    rules_p.set_defaults(func=_cmd_rules)

    apply_p = sub.add_parser("apply", help="Simuler (dry-run) ou appliquer des règles")
    apply_p.add_argument("--dry-run", action="store_true", help="Mode simulation (défaut)")
    apply_p.add_argument("--execute", action="store_true", help="Exécuter réellement les suppressions")
    apply_p.add_argument("--all-safe", action="store_true", help="Sélectionner toutes les règles SÛR")
    apply_p.add_argument("--rule", action="append", help="ID de règle à inclure (répétable)")
    apply_p.set_defaults(func=_cmd_apply)

    args = parser.parse_args(argv)
    if args.version:
        print(format_version_banner(args.rules))
        return 0

    if not args.command:
        parser.print_help()
        return 0

    # Contrôle OS strict pour toute opération réelle ou scan système
    if args.command == "apply" and args.execute:
        try:
            assert_debian_trixie()
        except UnsupportedOSError as exc:
            print(f"ERREUR : {exc}", file=sys.stderr)
            return 2

    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
