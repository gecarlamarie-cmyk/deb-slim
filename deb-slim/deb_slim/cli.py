"""Interface en ligne de commande pour usage headless (SSH)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from deb_slim.executor import run_rules
from deb_slim.meta_detector import (
    detect_meta_packages,
    detect_meta_packages_with_versions,
    is_gnome_meta_present,
)
from deb_slim.os_check import UnsupportedOSError, assert_debian_trixie
from deb_slim.restore import restore_from_snapshot
from deb_slim.rules_engine import (
    DEFAULT_PROTECTED_PACKAGES,
    DEFAULT_PROTECTED_PATHS,
    build_rules_list,
    get_gnome_minimal_config,
    load_rules_config,
)
from deb_slim.snapshot import get_latest_snapshot, list_snapshots
from deb_slim.version import VERSION, format_version_banner, resolve_rules_path, rules_checksum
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


def _cmd_status(args: argparse.Namespace) -> int:
    """Affiche l'état du système : méta-paquets, gnome_minimal, snapshots."""
    config = load_rules_config(args.rules)
    meta_installed = detect_meta_packages()
    meta_with_versions = detect_meta_packages_with_versions()
    gnome_minimal_cfg = get_gnome_minimal_config(config)
    latest_snapshot = get_latest_snapshot()

    print(format_version_banner(args.rules))
    print()
    print("=== Méta-paquets détectés ===")
    if meta_with_versions:
        for m in meta_with_versions:
            print(f"  🔴 {m['name']} (v{m['version']})")
    else:
        print("  Aucun méta-paquet GNOME/KDE détecté")
    print()
    print("=== Mode GNOME minimal ===")
    status = "ACTIVÉ" if gnome_minimal_cfg["enabled"] else "DÉSACTIVÉ"
    print(f"  {status}")
    if gnome_minimal_cfg["enabled"]:
        print(f"  Méta-paquets ciblés : {', '.join(gnome_minimal_cfg['meta_packages'])}")
        print(f"  Paquets préservés : {len(gnome_minimal_cfg['preserve_always'])}")
        print(f"  Redémarrage requis : {'oui' if gnome_minimal_cfg['requires_reboot'] else 'non'}")
    print()
    print("=== Dernier snapshot ===")
    if latest_snapshot:
        badge_emoji = {"recent": "🟢", "old": "🟡", "expired": "🔴"}.get(latest_snapshot["badge"], "⚪")
        print(f"  {badge_emoji} {latest_snapshot['timestamp']} "
              f"(deb-slim {latest_snapshot['deb_slim_version']}, "
              f"âge: {latest_snapshot['age_days']}j)")
    else:
        print("  Aucun snapshot disponible")
    return 0


def _cmd_snapshots(args: argparse.Namespace) -> int:
    """Liste tous les snapshots disponibles."""
    snapshots = list_snapshots()
    if not snapshots:
        print("Aucun snapshot disponible.")
        print("Les snapshots sont créés automatiquement avant chaque application réelle.")
        return 0

    print(f"Snapshots disponibles ({len(snapshots)}) :")
    print()
    print(f"{'Timestamp':<22} {'Version':<10} {'Âge':<8} {'Badge':<10} Règles appliquées")
    print("-" * 80)
    for snap in snapshots:
        badge_emoji = {"recent": "🟢", "old": "🟡", "expired": "🔴"}.get(snap["badge"], "⚪")
        rules_str = ", ".join(snap.get("rules_applied", [])) or "—"
        if len(rules_str) > 40:
            rules_str = rules_str[:37] + "..."
        print(f"{snap['timestamp']:<22} {snap['deb_slim_version']:<10} "
              f"{snap['age_days']:>3}j  {badge_emoji} {snap['badge']:<8} {rules_str}")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    """Restaure le système à partir d'un snapshot."""
    if args.list:
        return _cmd_snapshots(args)

    timestamp = args.snapshot
    dry_run = not args.apply  # Par défaut dry-run, --apply pour exécuter

    print("=== Restauration deb-slim ===")
    if timestamp:
        print(f"Snapshot cible : {timestamp}")
    else:
        latest = get_latest_snapshot()
        if latest:
            print(f"Snapshot cible : {latest['timestamp']} (plus récent)")
        else:
            print("ERREUR : Aucun snapshot disponible.")
            return 1
    print(f"Mode : {'DRY-RUN (simulation)' if dry_run else 'APPLY (réinstallation)'}")
    print()

    result = restore_from_snapshot(
        timestamp=timestamp,
        dry_run=dry_run,
        rules_path=args.rules,
    )

    print(f"Statut : {result['status']}")
    print(f"Raison : {result['reason']}")
    if result.get("snapshot_timestamp"):
        print(f"Snapshot : {result['snapshot_timestamp']} "
              f"(deb-slim {result.get('snapshot_version', 'unknown')})")
    if result["packages"]:
        print(f"\nPaquets ({result['count']}) :")
        for pkg in result["packages"][:20]:
            print(f"  - {pkg}")
        if len(result["packages"]) > 20:
            print(f"  ... et {len(result['packages']) - 20} autres")
    if not dry_run and result["status"] == "RESTORED":
        print("\n✅ Restauration terminée avec succès.")
    elif dry_run and result["status"] == "DRY_RUN_OK":
        print("\nℹ️  Simulation terminée. Utilisez --apply pour exécuter la restauration.")
    return 0 if result["status"] in ("DRY_RUN_OK", "RESTORED", "NOTHING_TO_DO") else 1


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

    status_p = sub.add_parser("status", help="Afficher l'état du système (méta-paquets, snapshots)")
    status_p.set_defaults(func=_cmd_status)

    snapshots_p = sub.add_parser("snapshots", help="Lister les snapshots disponibles")
    snapshots_p.set_defaults(func=_cmd_snapshots)

    restore_p = sub.add_parser("restore", help="Restaurer le système depuis un snapshot")
    restore_p.add_argument("--snapshot", type=str, default=None,
                           help="Timestamp du snapshot (défaut: plus récent)")
    restore_p.add_argument("--list", action="store_true", help="Lister les snapshots disponibles")
    restore_p.add_argument("--dry-run", action="store_true", help="Simulation (défaut)")
    restore_p.add_argument("--apply", action="store_true", help="Exécuter la restauration")
    restore_p.set_defaults(func=_cmd_restore)

    args = parser.parse_args(argv)
    if args.version:
        print(format_version_banner(args.rules))
        # Affichage étendu avec méta-paquets
        try:
            meta_installed = detect_meta_packages()
            config = load_rules_config(args.rules)
            gnome_minimal_cfg = get_gnome_minimal_config(config)
            if meta_installed:
                print(f"Meta packages detected: {', '.join(meta_installed)}")
            else:
                print("Meta packages detected: none")
            status = "ENABLED" if gnome_minimal_cfg["enabled"] else "DISABLED"
            print(f"GNOME minimal mode: {status}")
        except Exception:
            pass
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
