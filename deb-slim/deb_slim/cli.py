"""Interface en ligne de commande pour usage headless (SSH)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from deb_slim.analysis.execution import execute_recommendations
from deb_slim.diagnostics import (
    CATEGORIES,
    CheckStatus,
    get_diagnostic_report,
    run_all_diagnostics,
)
from deb_slim.diagnostics.redaction import sanitize_diagnostic_payload
from deb_slim.executor import run_rules
from deb_slim.ipc_client import DebSlimIPCClient
from deb_slim.ipc_protocol import DEFAULT_SOCKET_PATH, IPCError
from deb_slim.meta_detector import (
    detect_meta_packages,
    detect_meta_packages_with_versions,
    is_gnome_meta_present,
)
from deb_slim.os_check import UnsupportedOSError, assert_debian_trixie
from deb_slim.restore import analyze_snapshot, restore_from_snapshot, run_controlled_restore
from deb_slim.rules_engine import (
    DEFAULT_PROFILE,
    DEFAULT_PROTECTED_PACKAGES,
    DEFAULT_PROTECTED_PATHS,
    build_rules_list,
    get_gnome_minimal_config,
    load_rules_config,
    normalize_profile,
)
from deb_slim.snapshot import (
    create_snapshot,
    get_latest_snapshot,
    list_snapshots,
    verify_snapshot,
)
from deb_slim.maintenance import (
    AlertManager,
    MaintenanceEngine,
    build_maintenance_report,
    export_report_html,
    export_report_json,
    render_service_unit,
    render_timer_unit,
)
from deb_slim.snapshot_providers import probe_all_providers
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
    error_count = int(report.get("error_count", 0))
    if report.get("status") == "ERROR" and report.get("error"):
        print(f"ERREUR : {report['error']}", file=sys.stderr)
        return 1

    print(
        f"[{report['mode']}] {report['removed_count']} action(s), "
        f"{report['skipped_count']} ignorée(s), "
        f"{error_count} erreur(s), "
        f"{report['reclaimed_human']} mesuré(s)."
    )
    for item in report["items"]:
        if item["decision"] == "CONSERVÉ":
            continue
        print(f"  [{item['decision']:<11}] {item['target']} — {item['status']} ({item['size_human']})")
    return 1 if error_count > 0 else 0


def _cmd_status(args: argparse.Namespace) -> int:
    """Affiche l'état du système : méta-paquets, gnome_minimal, snapshots."""
    config = load_rules_config(args.rules)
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
    """Liste tous les snapshots disponibles (avec statut et intégrité)."""
    snap_dir = getattr(args, "snapshot_dir", None)
    include_invalid = bool(getattr(args, "all", True))
    snapshots = list_snapshots(snapshot_dir=snap_dir, include_invalid=include_invalid)
    if getattr(args, "json", False):
        print(json.dumps({"snapshots": snapshots, "count": len(snapshots)}, indent=2, ensure_ascii=False))
        return 0

    if not snapshots:
        print("Aucun snapshot disponible.")
        print("Les snapshots sont créés automatiquement avant chaque application réelle.")
        return 0

    print(f"Snapshots disponibles ({len(snapshots)}) :")
    print()
    print(f"{'Identifiant':<27} {'Schéma':<11} {'Statut':<12} {'Âge':<6} {'Épinglé':<8} Règles appliquées")
    print("-" * 92)
    for snap in snapshots:
        sid = snap.get("snapshot_id") or snap["timestamp"]
        schema = str(snap.get("schema_version", "unknown"))
        status = str(snap.get("status", snap.get("badge", "?")))
        pinned = "oui" if snap.get("pinned") else "non"
        rules_str = ", ".join(snap.get("rules_applied", [])) or "—"
        if len(rules_str) > 30:
            rules_str = rules_str[:27] + "..."
        print(
            f"{sid:<27} {schema:<11} {status:<12} "
            f"{snap['age_days']:>3}j  {pinned:<8} {rules_str}"
        )
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    """Gère les opérations snapshot v2 (`create`, `list`, `verify`)."""
    action = getattr(args, "snapshot_action", None)
    snap_dir = getattr(args, "snapshot_dir", None)

    if action == "create":
        try:
            manifest_path = create_snapshot(
                snapshot_dir=snap_dir,
                rules_path=args.rules,
                config_paths=args.config or None,
                trigger_type="manual",
                reason=args.reason or "Création manuelle via CLI",
            )
            snap_id = manifest_path.parent.name
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            if args.json:
                print(json.dumps({"status": "ERROR", "error": str(exc)}, indent=2, ensure_ascii=False))
            else:
                print(f"ERREUR : Échec de création du snapshot : {exc}", file=sys.stderr)
            return 1

        summary = manifest.get("summary") or {}
        if args.json:
            print(json.dumps({
                "status": "OK",
                "snapshot_id": snap_id,
                "schema_version": manifest.get("schema_version"),
                "manifest_path": str(manifest_path),
                "full_system_restore_capable": False,
                "summary": summary,
            }, indent=2, ensure_ascii=False))
        else:
            print(f"Snapshot v{manifest.get('schema_version')} créé : {snap_id}")
            print(f"Manifeste : {manifest_path}")
            print(
                f"Paquets : {summary.get('packages_installed_count', 0)} installés | "
                f"{summary.get('packages_manual_count', 0)} manuels | "
                f"{summary.get('packages_hold_count', 0)} retenus | "
                f"Sources APT : {summary.get('apt_sources_count', 0)} | "
                f"Configs : {summary.get('selected_configs_count', 0)}"
            )
            print("Avertissement : un snapshot dpkg ne permet pas une restauration intégrale du système.")
            for warn in summary.get("warnings") or []:
                print(f"  ! {warn}")
        return 0

    if action == "list":
        return _cmd_snapshots(args)

    if action == "verify":
        target_id = args.snapshot_id
        if not target_id:
            all_snaps = list_snapshots(snapshot_dir=snap_dir, include_invalid=True)
            if not all_snaps:
                if args.json:
                    print(json.dumps({"valid": False, "status": "NOT_FOUND", "errors": ["Aucun snapshot disponible."]}, indent=2, ensure_ascii=False))
                else:
                    print("Aucun snapshot disponible à vérifier.", file=sys.stderr)
                return 1
            target_id = all_snaps[0]["snapshot_id"]

        report = verify_snapshot(target_id, snapshot_dir=snap_dir, strict=bool(args.strict))
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            state = "VALIDE" if report["valid"] else "INVALIDE"
            print(f"Snapshot : {report['snapshot_id']} (schéma {report.get('schema_version') or '?'})")
            print(f"Résultat : {state} — statut={report['status']} | intégrité={report['integrity_status']}")
            print(f"Fichiers vérifiés : {report.get('checked_files', 0)}")
            for err in report.get("errors") or []:
                print(f"  ERREUR : {err}")
            for warn in report.get("warnings") or []:
                print(f"  AVERT. : {warn}")
        return 0 if report["valid"] else 1

    if action == "providers":
        report = probe_all_providers()
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print("=== Fournisseurs de snapshots natifs système (lecture seule) ===")
            print("Séparé des snapshots logiques dpkg (tous désactivés par défaut).")
            for pid, info in (report.get("providers") or {}).items():
                print(
                    f"\n[{pid.upper()}] statut={info.get('status')} | "
                    f"activé={'oui' if info.get('enabled') else 'non'} | "
                    f"testé en direct={'oui' if info.get('live_tested') else 'non'}"
                )
                print(f"  {info.get('reason')}")
                for warn in info.get("warnings") or []:
                    print(f"  AVERT. : {warn}")
        return 0

    print("Sous-commande snapshot attendue : create, list, verify ou providers.", file=sys.stderr)
    return 2


def _print_restore_plan_summary(result: dict) -> None:
    print(f"Snapshot : {result.get('snapshot_id') or '?'} (schéma {result.get('schema_version') or '?'}, intégrité : {result.get('integrity_status') or 'n/a'})")
    print(f"Statut : {result.get('status')} — {result.get('reason')}")
    print("Note : un snapshot dpkg ne permet pas une restauration intégrale du système.")
    phases = result.get("phases") or {}
    diff = phases.get("diff") or {}
    if diff and "packages" in diff:
        pkgs = diff["packages"]
        print(
            f"\nPaquets : {len(pkgs['missing_to_reinstall'])} à réinstaller | "
            f"{len(pkgs['missing_protected_excluded'])} protégé(s) exclu(s) | "
            f"{len(pkgs['version_differences'])} écart(s) de version | "
            f"{len(pkgs['added_since_snapshot'])} ajouté(s) depuis snapshot"
        )
        m_diff = diff.get("manual") or {}
        a_diff = diff.get("auto") or {}
        apt_diff = diff.get("apt_repositories") or {}
        c_diff = diff.get("configs") or {}
        print(f"Sélections manual : {m_diff.get('status')} | auto : {a_diff.get('status')}")
        print(
            f"Dépôts APT : {apt_diff.get('status')} "
            f"(manquants={len(apt_diff.get('missing_sources') or [])}, "
            f"modifiés={len(apt_diff.get('modified_sources') or [])})"
        )
        print(
            f"Configurations sauvegardées : {c_diff.get('status')} "
            f"(manquantes={len(c_diff.get('missing_to_restore') or [])}, "
            f"modifiées={len(c_diff.get('modified_to_restore') or [])}, "
            f"non restaurables={len(c_diff.get('unrestorable') or [])})"
        )
    unrest = result.get("unrestorable_items") or []
    if unrest:
        print(f"\nÉléments impossibles à restaurer automatiquement ({len(unrest)}) :")
        for item in unrest[:10]:
            print(f"  - {item.get('element')} : {item.get('reason')}")
    for warn in result.get("warnings") or []:
        print(f"  AVERT. : {warn}")


def _cmd_restore(args: argparse.Namespace) -> int:
    """Restaure partiellement les paquets/configs via le parcours contrôlé en 4 phases."""
    action = getattr(args, "restore_action", None)
    snap_dir = getattr(args, "snapshot_dir", None)
    timestamp = getattr(args, "snapshot", None)
    allow_expired = bool(getattr(args, "allow_expired", False))
    restore_configs = bool(getattr(args, "restore_configs", False))
    backup_dir = getattr(args, "backup_dir", None)
    as_json = bool(getattr(args, "json", False))

    if action == "verify":
        analysis = analyze_snapshot(
            timestamp=timestamp,
            snapshot_dir=snap_dir,
            allow_expired=allow_expired,
        )
        if as_json:
            payload = {k: v for k, v in analysis.items() if k not in ("packages", "manual", "auto", "holds")}
            payload["packages_count"] = len(analysis.get("packages") or {})
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            state = "OK" if analysis["ok"] else "REFUSÉ"
            print(f"Vérification snapshot ({state}) : {analysis.get('snapshot_id') or '?'}")
            print(f"Statut : {analysis['status']} — {analysis['reason']}")
            print(f"Intégrité : {analysis.get('integrity_status') or 'n/a'} | Schéma : {analysis.get('schema_version') or '?'}")
            print("Note : un snapshot dpkg ne permet pas une restauration intégrale du système.")
            for warn in analysis.get("warnings") or []:
                print(f"  AVERT. : {warn}")
        return 0 if analysis["ok"] else 1

    if action == "plan":
        result = run_controlled_restore(
            timestamp=timestamp,
            snapshot_dir=snap_dir,
            dry_run=True,
            confirm=False,
            rules_path=args.rules,
            allow_expired=allow_expired,
            check_versions=True,
            restore_configs=restore_configs,
            backup_dir=backup_dir,
        )
        if as_json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print("=== Plan de restauration contrôlée deb-slim (SIMULATION) ===")
            _print_restore_plan_summary(result)
        return 0 if result["status"] in ("DRY_RUN_OK", "NOTHING_TO_DO") else 1

    if action == "apply":
        confirmed = bool(getattr(args, "confirm", False))
        # Simulation par défaut tant que --confirm n'est pas fourni explicitement.
        dry_run = not confirmed
        result = run_controlled_restore(
            timestamp=timestamp,
            snapshot_dir=snap_dir,
            dry_run=dry_run,
            confirm=confirmed,
            rules_path=args.rules,
            allow_expired=allow_expired,
            check_versions=True,
            restore_configs=restore_configs,
            backup_dir=backup_dir,
        )
        if as_json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            mode_label = "SIMULATION (ajoutez --confirm pour appliquer)" if dry_run else "EXÉCUTION CONFIRMÉE"
            print(f"=== Restauration contrôlée deb-slim — {mode_label} ===")
            _print_restore_plan_summary(result)
        return 0 if result["status"] in ("DRY_RUN_OK", "RESTORED", "NOTHING_TO_DO") else 1

    if args.list:
        return _cmd_snapshots(args)

    dry_run = not args.apply  # Par défaut dry-run, --apply pour exécuter

    print("=== Restauration partielle de paquets deb-slim ===")
    print("Note : un snapshot dpkg ne permet pas une restauration intégrale du système.")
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
              f"(deb-slim {result.get('snapshot_version', 'unknown')}, "
              f"intégrité : {result.get('integrity_status', 'n/a')})")
    if result["packages"]:
        print(f"\nPaquets ({result['count']}) :")
        for pkg in result["packages"][:20]:
            print(f"  - {pkg}")
        if len(result["packages"]) > 20:
            print(f"  ... et {len(result['packages']) - 20} autres")
    if not dry_run and result["status"] == "RESTORED":
        print("\n✅ Réinstallation des paquets terminée avec succès.")
    elif dry_run and result["status"] == "DRY_RUN_OK":
        print("\nℹ️  Simulation terminée. Utilisez --apply pour exécuter la restauration.")
    return 0 if result["status"] in ("DRY_RUN_OK", "RESTORED", "NOTHING_TO_DO") else 1


def _parse_diagnose_categories(raw_values: list[str] | None) -> list[str] | None:
    if not raw_values:
        return None
    parsed: list[str] = []
    for raw in raw_values:
        parts = [item.strip() for item in raw.split(",")]
        for part in parts:
            if not part:
                raise ValueError(
                    f"Catégorie vide non autorisée. Catégories valides : {', '.join(CATEGORIES)}."
                )
            parsed.append(part)
    return parsed


def _try_worker_diagnostics(selected: list[str] | None) -> tuple[dict[str, object] | None, str | None]:
    raw_sock = os.environ.get("DEB_SLIM_WORKER_SOCKET", "").strip()
    sock_path = Path(raw_sock) if raw_sock else DEFAULT_SOCKET_PATH
    if not sock_path.exists():
        return None, None
    client = DebSlimIPCClient(sock_path, actor={"channel": "cli", "session_ref": "", "remote_addr": ""})
    try:
        payload = client.run_diagnostics(categories=selected, refresh=True)
    except IPCError as exc:
        return None, exc.message
    if isinstance(payload, dict):
        return payload, None
    return None, "Réponse inattendue du worker IPC."


def _cmd_diagnose(args: argparse.Namespace) -> int:
    """Exécute le diagnostic système Debian 13 en lecture seule (via worker IPC si disponible)."""
    try:
        selected = _parse_diagnose_categories(args.category)
        worker_payload, worker_warn = _try_worker_diagnostics(selected)
        if worker_payload is not None:
            payload = sanitize_diagnostic_payload(worker_payload)
            assert isinstance(payload, dict)
            payload["collected_via"] = "worker"
        else:
            report = run_all_diagnostics(categories=selected)
            raw_payload = get_diagnostic_report(report=report)
            payload = sanitize_diagnostic_payload(raw_payload)
            assert isinstance(payload, dict)
            payload["collected_via"] = "local"
            if worker_warn:
                payload["worker_fallback_reason"] = worker_warn
    except ValueError as exc:
        print(f"ERREUR : {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False))
        return 0

    status_icon = {
        CheckStatus.OK.value: "✅",
        CheckStatus.WARNING.value: "⚠️ ",
        CheckStatus.FAIL.value: "🔴",
        CheckStatus.UNAVAILABLE.value: "⚪",
        CheckStatus.TIMEOUT.value: "⏱️ ",
        CheckStatus.ERROR.value: "❌",
    }
    os_supported = bool(payload.get("os_supported", False))
    os_detail = str(payload.get("os_detail", "inconnu"))
    os_note = "Debian 13 (trixie)" if os_supported else f"Hors cible : {os_detail}"
    print("=== Diagnostic système deb-slim (lecture seule) ===")
    print(
        f"OS : {os_note} | Collecte : {payload.get('collected_via', 'local')} | "
        f"Statut global : {payload.get('overall_status')} | Gravité max : {payload.get('highest_severity')}"
    )
    print(f"Horodatage : {payload.get('generated_at')} | Durée : {payload.get('duration_ms', 0)} ms")
    summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
    print(
        f"Contrôles : {summary.get('total_checks', 0)} total | "
        f"{summary.get('ok', 0)} OK | {summary.get('warning', 0)} WARNING | "
        f"{summary.get('fail', 0)} FAIL | {summary.get('incomplete', 0)} incomplets"
    )
    if payload.get("worker_fallback_reason"):
        print(f"ℹ️  Repli local : {payload['worker_fallback_reason']}")
    if payload.get("incomplete"):
        inc_list = payload.get("incomplete_checks") or []
        print(f"⚠️  Diagnostic INCOMPLET : {', '.join(str(x) for x in inc_list)}")
    if payload.get("truncated"):
        print("ℹ️  Certaines sorties volumineuses ont été tronquées.")
    print()

    for mod in payload.get("modules") or []:
        if not isinstance(mod, dict):
            continue
        inc_checks = mod.get("incomplete_checks") or []
        incomplete_tag = f" [INCOMPLET: {len(inc_checks)}]" if mod.get("incomplete") else ""
        print(
            f"[{str(mod.get('module', '')).upper()}] {mod.get('status')} "
            f"(gravité: {mod.get('highest_severity')}, {mod.get('duration_ms', 0)} ms){incomplete_tag}"
        )
        for check in mod.get("checks") or []:
            if not isinstance(check, dict):
                continue
            c_status = str(check.get("status", ""))
            icon = status_icon.get(c_status, "•")
            print(f"  {icon} {check.get('id')} [{c_status}/{check.get('severity')}] — {check.get('title')}")
            print(f"     {check.get('explanation')}")
            rec = check.get("recommendation")
            if (c_status != CheckStatus.OK.value or args.verbose) and rec:
                print(f"     Recommandation : {rec}")
            if args.verbose:
                print(
                    f"     Source : {check.get('source')} | Collecté : {check.get('collected_at')} | "
                    f"Durée : {check.get('duration_ms', 0)} ms"
                )
                if check.get("error_detail"):
                    print(f"     Détail erreur : {check.get('error_detail')}")
                metrics = check.get("metrics")
                if metrics:
                    metrics_json = json.dumps(metrics, ensure_ascii=False, allow_nan=False)
                    print(f"     Métriques : {metrics_json}")
                rem = check.get("remediation") if isinstance(check.get("remediation"), dict) else {}
                print(
                    f"     Remédiation : possible={rem.get('possible')}, type={rem.get('kind')}, "
                    f"root={rem.get('requires_root')}, reboot={rem.get('requires_reboot')}"
                )
        print()
    return 0


def _cmd_recommend(args: argparse.Namespace) -> int:
    """Affiche le rapport avant exécution L3.3 ou exécute avec confirmations explicites."""
    try:
        profile = normalize_profile(args.profile)
    except ValueError as exc:
        print(f"ERREUR : {exc}", file=sys.stderr)
        return 2

    config = load_rules_config(args.rules)
    selected_ids = set(args.rule) if args.rule else None

    result = execute_recommendations(
        config=config,
        profile=profile,
        selected_ids=selected_ids,
        dry_run=not args.execute,
        confirm_execution=bool(args.confirm),
        confirm_sensitive=bool(args.confirm_sensitive),
        expected_digest=args.expect_digest,
        run_apt_simulations=not args.no_apt_sim,
    )

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False))
    else:
        pre = result.get("pre_execution_report") or {}
        print(f"=== Recommandations deb-slim L3.3 — Profil : {result['profile']} ===")
        print(f"Mode : {result['mode']} | Statut : {result['status']}")
        print(
            f"Proposées : {len(pre.get('proposed_actions') or [])} | "
            f"Sélectionnées : {len(pre.get('selected_actions') or [])} | "
            f"Gain estimé : {pre.get('estimated_reclaim_human', '0 B')}"
        )
        print(f"Empreinte du rapport : {pre.get('report_digest', '')[:16]}")
        risks = pre.get("risks") or {}
        if risks.get("factors"):
            print(f"Facteurs de risque : {', '.join(risks['factors'])}")
        if pre.get("snapshot_required"):
            print("Snapshot préalable : requis avant exécution réelle")
        if pre.get("requires_reboot"):
            print("⚠️  Redémarrage requis après application")
        if pre.get("requires_sensitive_confirmation"):
            print(
                "⚠️  Opérations sensibles nécessitant --confirm-sensitive : "
                + ", ".join(pre.get("sensitive_rule_ids") or [])
            )

        print()
        print("Actions sélectionnées :")
        selected_actions = pre.get("selected_actions") or []
        if not selected_actions:
            print("  (aucune action éligible)")
        for act in selected_actions:
            sens = " [SENSIBLE]" if act.get("sensitive") else ""
            print(
                f"  - {act['rule_id']} [{act['risk']}]{sens} — "
                f"{act['estimated_human']} ({act['confidence']})"
            )
            print(f"    {act['explanation']}")

        if pre.get("affected_packages"):
            print(f"\nPaquets concernés ({len(pre['affected_packages'])}) : "
                  + ", ".join(pre["affected_packages"][:20]))
        if pre.get("affected_files"):
            print(f"Fichiers/dossiers concernés ({len(pre['affected_files'])}) :")
            for fpath in pre["affected_files"][:15]:
                print(f"  - {fpath}")
        if pre.get("blocking_reasons"):
            print(f"\nÉléments bloqués / exclus ({len(pre['blocking_reasons'])}) :")
            for blk in pre["blocking_reasons"][:15]:
                print(f"  - {blk['rule_id']} : {blk['reason']}")

        if result.get("error"):
            print(f"\nERREUR : {result['error']}", file=sys.stderr)

        if result.get("verification"):
            ver = result["verification"]
            print(
                f"\nVérification post-exécution : "
                f"{'OK' if ver.get('verified') else 'ANOMALIE'} | "
                f"Espace réel récupéré : {ver.get('actual_reclaimed_human', '0 B')}"
            )
        elif not args.execute and selected_actions:
            print(
                "\nSimulation uniquement (aucune modification effectuée). "
                "Ajoutez --execute --confirm (et --confirm-sensitive si requis) pour appliquer."
            )

    status = str(result.get("status") or "")
    if status in ("SIMULATED", "OK"):
        return 0
    if status == "INTERRUPTED":
        return 130
    return 1


def _cmd_maintenance(args: argparse.Namespace) -> int:
    """Gère les tâches de maintenance programmée L5.2 (timers systemd)."""
    action = getattr(args, "maintenance_action", None)
    state_dir = getattr(args, "state_dir", None)
    as_json = bool(getattr(args, "json", False))
    engine = MaintenanceEngine(state_dir=state_dir, rules_path=args.rules)

    if action == "list":
        tasks = engine.list_tasks()
        if as_json:
            print(json.dumps({"tasks": tasks, "count": len(tasks)}, indent=2, ensure_ascii=False))
            return 0
        print(f"Tâches de maintenance ({len(tasks)}) :")
        print(f"{'ID':<20} {'TYPE':<11} {'ACTIVÉE':<8} {'PLANIFICATION':<20} {'DERNIER STATUT':<18} NOM")
        print("-" * 100)
        for t in tasks:
            enabled_txt = "oui" if t["enabled"] else "non"
            paused_suffix = " [PAUSE]" if t.get("paused") else ""
            last_st = str(t.get("last_status") or "—") + paused_suffix
            print(
                f"{t['id']:<20} {t['kind']:<11} {enabled_txt:<8} "
                f"{t['on_calendar']:<20} {last_st:<18} {t['name']}"
            )
        return 0

    if action == "status":
        target = getattr(args, "task_id", None)
        try:
            payload = engine.task_status(target)
        except KeyError as exc:
            print(f"ERREUR : {exc}", file=sys.stderr)
            return 2
        if as_json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return 0
        if target is None:
            print(
                f"État maintenance : {payload['tasks_count']} tâche(s) | "
                f"{payload['enabled_count']} activée(s) | {payload['paused_count']} en pause"
            )
            for t in payload["tasks"]:
                print(
                    f"  - {t['id']} [{t['kind']}] activée={'oui' if t['enabled'] else 'non'} | "
                    f"dernier={t.get('last_status') or '—'} | échecs={t.get('consecutive_failures', 0)}"
                )
        else:
            task = payload["task"]
            st = payload["state"]
            print(f"Tâche : {task['id']} ({task['kind']}) — {task['name']}")
            print(
                f"Activée : {'oui' if task['enabled'] else 'non'} | "
                f"En pause : {'oui' if st.get('paused') else 'non'} | "
                f"Échecs consécutifs : {st.get('consecutive_failures', 0)}"
            )
            print(f"Planification : {task['schedule']['on_calendar']} (+{task['schedule']['randomized_delay_sec']})")
            print(f"Dernier statut : {st.get('last_status') or '—'} ({st.get('last_run_at') or 'jamais'})")
            if st.get("last_skipped_reason"):
                print(f"Motif report/blocage : {st['last_skipped_reason']}")
        return 0

    if action == "run":
        execute = bool(getattr(args, "execute", False))
        dry_run_flag = bool(getattr(args, "dry_run", False))
        scheduled = bool(getattr(args, "scheduled", False))
        if execute and dry_run_flag:
            print("ERREUR : --execute et --dry-run sont mutuellement exclusifs.", file=sys.stderr)
            return 2
        dry_run_opt: bool | None
        if execute:
            dry_run_opt = False
        elif dry_run_flag:
            dry_run_opt = True
        else:
            # Pour scheduled, laisse le moteur appliquer dry_run_only_by_default.
            dry_run_opt = None if scheduled else True

        result = engine.run_task(
            args.task_id,
            dry_run=dry_run_opt,
            confirm=bool(getattr(args, "confirm", False)),
            scheduled=scheduled,
            trigger=str(getattr(args, "trigger", "manual") or "manual"),
            reset_breaker=bool(getattr(args, "reset_breaker", False)),
        )
        if as_json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(
                f"[{result.get('status')}] tâche={result.get('task_id')} | "
                f"code={result.get('exit_code')} | run={result.get('run_id')}"
            )
            if result.get("skipped_reason"):
                print(f"  Motif : {result['skipped_reason']}")
            if result.get("error"):
                print(f"  Erreur : {result['error']}", file=sys.stderr)
        return int(result.get("exit_code", 1))

    if action == "enable":
        try:
            res = engine.enable_task(
                args.task_id,
                confirm=bool(getattr(args, "confirm", False)),
                apply_systemd=bool(getattr(args, "systemd", False)),
            )
        except (KeyError, ValueError) as exc:
            print(f"ERREUR : {exc}", file=sys.stderr)
            return 2
        if as_json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            if res["ok"]:
                print(f"Tâche '{args.task_id}' activée ({res['kind']}).")
            else:
                print(f"REFUSÉ [{res['status']}] : {res['reason']}", file=sys.stderr)
        return int(res.get("exit_code", 0 if res["ok"] else 3))

    if action == "disable":
        try:
            res = engine.disable_task(
                args.task_id,
                apply_systemd=bool(getattr(args, "systemd", False)),
            )
        except KeyError as exc:
            print(f"ERREUR : {exc}", file=sys.stderr)
            return 2
        if as_json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"Tâche '{args.task_id}' désactivée.")
        return 0

    if action == "history":
        rows = engine.store.load_runs(
            task_id=getattr(args, "task", None),
            limit=int(getattr(args, "limit", 50)),
        )
        if as_json:
            print(json.dumps({"runs": rows, "count": len(rows)}, indent=2, ensure_ascii=False))
        else:
            for r in rows:
                print(
                    f"{r.get('timestamp', '')}  {r.get('task_id', ''):<18} "
                    f"{r.get('status', ''):<22} exit={r.get('exit_code')} ({r.get('duration_ms', 0)} ms)"
                )
        return 0

    if action == "render-units":
        tasks = engine.store.load_tasks()
        targets = [tasks[args.task]] if args.task else [tasks[k] for k in sorted(tasks)]
        out_dir = Path(args.output_dir) if args.output_dir else None
        rendered: list[str] = []
        for spec in targets:
            svc = render_service_unit(spec, state_dir=engine.store.state_dir)
            tmr = render_timer_unit(spec)
            if out_dir is not None:
                out_dir.mkdir(parents=True, exist_ok=True)
                svc_p = out_dir / f"{spec.unit_name}.service"
                tmr_p = out_dir / f"{spec.unit_name}.timer"
                svc_p.write_text(svc, encoding="utf-8")
                tmr_p.write_text(tmr, encoding="utf-8")
                rendered.extend([str(svc_p), str(tmr_p)])
            else:
                print(f"# === {spec.unit_name}.service ===")
                print(svc)
                print(f"# === {spec.unit_name}.timer ===")
                print(tmr)
        if out_dir is not None:
            print(json.dumps({"written": rendered}, indent=2, ensure_ascii=False) if as_json else f"{len(rendered)} unité(s) écrite(s) dans {out_dir}")
        return 0

    if action == "alerts":
        mgr = AlertManager(state_dir=engine.store.state_dir)
        if getattr(args, "evaluate", False):
            mounts_data = []
            for mp in ("/", "/var", "/boot", "/boot/efi", "/home"):
                if Path(mp).exists():
                    try:
                        st = os.statvfs(mp)
                        total = int(st.f_blocks) * int(st.f_frsize)
                        avail = int(st.f_bavail) * int(st.f_frsize)
                        free_pct = round((avail / total) * 100.0, 2) if total > 0 else 0.0
                        ifiles = int(getattr(st, "f_files", 0))
                        ifavail = int(getattr(st, "f_favail", 0))
                        inode_pct = round(((ifiles - ifavail) / ifiles) * 100.0, 2) if ifiles > 0 else 0.0
                        mounts_data.append({"mountpoint": mp, "free_percent": free_pct, "inode_percent": inode_pct})
                    except OSError:
                        pass
            res = mgr.evaluate(
                mounts=mounts_data,
                scheduled_runs=engine.store.load_runs(limit=50),
                snapshots=list_snapshots(include_invalid=True),
            )
        else:
            active = mgr.load_active_alerts()
            res = {"alerts_count": len(active), "active": active}
        if as_json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"Alertes actives : {res.get('alerts_count', 0)}")
        return 0

    if action == "report":
        mgr = AlertManager(state_dir=engine.store.state_dir)
        active = [
            {"trigger": v.get("trigger"), "severity": v.get("severity"), "title": v.get("title"), "message": v.get("message")}
            for v in mgr.load_active_alerts().values()
            if isinstance(v, dict)
        ]
        report = build_maintenance_report(
            alerts=active,
            scheduled_runs=engine.store.load_runs(limit=200),
            snapshots=list_snapshots(include_invalid=True),
        )
        fmt = str(getattr(args, "format", "both") or "both")
        out_base = Path(args.output) if getattr(args, "output", None) else (engine.store.reports_dir / f"maintenance-{report['period']}")
        written: list[str] = []
        if fmt in ("json", "both"):
            json_target = out_base if out_base.suffix == ".json" else out_base.with_suffix(".json")
            written.append(str(export_report_json(report, json_target)))
        if fmt in ("html", "both"):
            html_target = out_base if out_base.suffix == ".html" else out_base.with_suffix(".html")
            written.append(str(export_report_html(report, html_target)))
        if as_json:
            print(json.dumps({"written": written, "report": report}, indent=2, ensure_ascii=False))
        else:
            print(f"Rapport généré ({report['overall_status']}) : {', '.join(written)}")
        return 0

    print("Sous-commande maintenance attendue : list, status, run, enable, disable, history, alerts, report ou render-units.", file=sys.stderr)
    return 2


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
    snapshots_p.add_argument("--json", action="store_true", help="Sortie JSON")
    snapshots_p.set_defaults(func=_cmd_snapshots)

    snap_p = sub.add_parser("snapshot", help="Gérer les snapshots v2 (create, list, verify)")
    snap_sub = snap_p.add_subparsers(dest="snapshot_action")

    snap_create_p = snap_sub.add_parser("create", help="Créer un snapshot logique v2.0")
    snap_create_p.add_argument(
        "--config",
        action="append",
        help="Chemin absolu d'un fichier de configuration à inclure (répétable, secrets refusés)",
    )
    snap_create_p.add_argument("--reason", type=str, default="", help="Motif de création")
    snap_create_p.add_argument("--snapshot-dir", type=Path, default=None, help="Répertoire de snapshots")
    snap_create_p.add_argument("--json", action="store_true", help="Sortie JSON")

    snap_list_p = snap_sub.add_parser("list", help="Lister les snapshots v2 et legacy v1")
    snap_list_p.add_argument("--all", action="store_true", default=True, help="Inclure les snapshots invalides")
    snap_list_p.add_argument("--valid-only", dest="all", action="store_false", help="Masquer les snapshots invalides")
    snap_list_p.add_argument("--snapshot-dir", type=Path, default=None, help="Répertoire de snapshots")
    snap_list_p.add_argument("--json", action="store_true", help="Sortie JSON")

    snap_verify_p = snap_sub.add_parser("verify", help="Vérifier l'intégrité SHA-256 d'un snapshot")
    snap_verify_p.add_argument("snapshot_id", nargs="?", default=None, help="Identifiant du snapshot (défaut: plus récent)")
    snap_verify_p.add_argument("--strict", action="store_true", help="Considérer les fichiers inattendus comme erreur")
    snap_verify_p.add_argument("--snapshot-dir", type=Path, default=None, help="Répertoire de snapshots")
    snap_verify_p.add_argument("--json", action="store_true", help="Sortie JSON")

    snap_providers_p = snap_sub.add_parser(
        "providers",
        help="Détecter les fournisseurs natifs système (Btrfs/LVM, lecture seule, désactivés par défaut)",
    )
    snap_providers_p.add_argument("--json", action="store_true", help="Sortie JSON")
    snap_p.set_defaults(func=_cmd_snapshot)

    restore_p = sub.add_parser("restore", help="Restauration contrôlée (plan, verify, apply) — simulation par défaut")
    restore_p.add_argument("--snapshot", type=str, default=None,
                           help="Identifiant/timestamp du snapshot (défaut: plus récent)")
    restore_p.add_argument("--list", action="store_true", help="Lister les snapshots disponibles")
    restore_p.add_argument("--dry-run", action="store_true", help="Simulation (défaut)")
    restore_p.add_argument("--apply", action="store_true", help="Exécuter la réinstallation")
    restore_sub = restore_p.add_subparsers(dest="restore_action")

    for sub_name, sub_help in (
        ("plan", "Phases 1-3 en lecture seule (analyse, diff, simulation APT)"),
        ("verify", "Phase 1 : vérifier l'intégrité et la lisibilité du snapshot"),
        ("apply", "Phases 1-4 : simulation par défaut, exécution réelle uniquement avec --confirm"),
    ):
        rp = restore_sub.add_parser(sub_name, help=sub_help)
        rp.add_argument("--snapshot", type=str, default=None, help="Identifiant/timestamp du snapshot")
        rp.add_argument("--snapshot-dir", type=Path, default=None, help="Répertoire de snapshots")
        rp.add_argument("--allow-expired", action="store_true", help="Autoriser un snapshot expiré")
        rp.add_argument("--json", action="store_true", help="Sortie JSON structurée")
        if sub_name in ("plan", "apply"):
            rp.add_argument("--restore-configs", action="store_true", help="Inclure les configs sauvegardées (avec sauvegarde préalable)")
            rp.add_argument("--backup-dir", type=Path, default=None, help="Répertoire de sauvegarde des configs actuelles")
        if sub_name == "apply":
            rp.add_argument("--confirm", action="store_true", help="Confirmer explicitement l'exécution réelle")

    restore_p.set_defaults(func=_cmd_restore)

    diag_p = sub.add_parser(
        "diagnose",
        help="Exécuter le diagnostic système en lecture seule (aucune modification)",
    )
    diag_p.add_argument(
        "--category",
        action="append",
        default=None,
        help="Catégorie à analyser (répétable ou séparée par virgules : " + ", ".join(CATEGORIES) + ")",
    )
    diag_p.add_argument("--json", action="store_true", help="Sortie JSON structurée")
    diag_p.add_argument("--verbose", action="store_true", help="Afficher sources, horodatages et métriques")
    diag_p.set_defaults(func=_cmd_diagnose)

    rec_p = sub.add_parser(
        "recommend",
        help="Analyser les recommandations par profil (PRUDENT/ÉQUILIBRÉ/AVANCÉ) et rapport avant exécution",
    )
    rec_p.add_argument(
        "--profile",
        default=DEFAULT_PROFILE,
        help="Profil de nettoyage : prudent, balanced (équilibré), advanced (avancé) — défaut : prudent",
    )
    rec_p.add_argument("--rule", action="append", help="Restreindre à certains IDs de règles (répétable)")
    rec_p.add_argument("--no-apt-sim", action="store_true", help="Aperçu hors ligne sans simulation APT")
    rec_p.add_argument("--execute", action="store_true", help="Exécuter réellement après revalidation finale")
    rec_p.add_argument("--confirm", action="store_true", help="Confirmer explicitement l'exécution réelle")
    rec_p.add_argument(
        "--confirm-sensitive",
        action="store_true",
        help="Confirmer explicitement les opérations sensibles (ATTENTION, APT, noyau, irréversible)",
    )
    rec_p.add_argument(
        "--expect-digest",
        default=None,
        help="Empreinte SHA256 du rapport préalablement simulé à revalider avant exécution",
    )
    rec_p.add_argument("--json", action="store_true", help="Sortie JSON structurée")
    rec_p.set_defaults(func=_cmd_recommend)

    maint_p = sub.add_parser(
        "maintenance",
        help="Gérer la maintenance programmée L5.2 (timers systemd, diagnostic & nettoyage opt-in)",
    )
    maint_sub = maint_p.add_subparsers(dest="maintenance_action")

    for sub_name, sub_help in (
        ("list", "Lister les tâches de maintenance et leurs timers"),
        ("status", "Afficher l'état global ou détaillé d'une tâche"),
    ):
        mp = maint_sub.add_parser(sub_name, help=sub_help)
        if sub_name == "status":
            mp.add_argument("task_id", nargs="?", default=None, help="Identifiant de tâche (optionnel)")
        mp.add_argument("--state-dir", type=Path, default=None, help="Répertoire d'état alternatif")
        mp.add_argument("--json", action="store_true", help="Sortie JSON")

    m_run = maint_sub.add_parser("run", help="Exécuter une tâche de maintenance en mode oneshot")
    m_run.add_argument("task_id", help="Identifiant de la tâche")
    m_run.add_argument("--dry-run", action="store_true", help="Simuler (défaut pour cleanup)")
    m_run.add_argument("--execute", action="store_true", help="Exécuter réellement (cleanup exige --confirm)")
    m_run.add_argument("--confirm", action="store_true", help="Confirmer explicitement un nettoyage")
    m_run.add_argument("--scheduled", action="store_true", help="Mode déclenchement par timer (exige double opt-in)")
    m_run.add_argument("--trigger", default="manual", help="Origine de l'exécution (manual, timer)")
    m_run.add_argument("--reset-breaker", action="store_true", help="Réarmer le disjoncteur avant exécution")
    m_run.add_argument("--state-dir", type=Path, default=None, help="Répertoire d'état alternatif")
    m_run.add_argument("--json", action="store_true", help="Sortie JSON")

    m_en = maint_sub.add_parser("enable", help="Activer une tâche (cleanup exige --confirm et root)")
    m_en.add_argument("task_id", help="Identifiant de la tâche")
    m_en.add_argument("--confirm", action="store_true", help="Confirmer explicitement l'activation d'un nettoyage")
    m_en.add_argument("--systemd", action="store_true", help="Installer et activer le timer systemd")
    m_en.add_argument("--state-dir", type=Path, default=None, help="Répertoire d'état alternatif")
    m_en.add_argument("--json", action="store_true", help="Sortie JSON")

    m_dis = maint_sub.add_parser("disable", help="Désactiver une tâche (retire aussi le flag cleanup)")
    m_dis.add_argument("task_id", help="Identifiant de la tâche")
    m_dis.add_argument("--systemd", action="store_true", help="Désactiver le timer systemd")
    m_dis.add_argument("--state-dir", type=Path, default=None, help="Répertoire d'état alternatif")
    m_dis.add_argument("--json", action="store_true", help="Sortie JSON")

    m_hist = maint_sub.add_parser("history", help="Consulter l'historique expurgé des exécutions")
    m_hist.add_argument("--task", default=None, help="Filtrer par identifiant de tâche")
    m_hist.add_argument("--limit", type=int, default=50, help="Nombre maximal d'entrées")
    m_hist.add_argument("--state-dir", type=Path, default=None, help="Répertoire d'état alternatif")
    m_hist.add_argument("--json", action="store_true", help="Sortie JSON")

    m_render = maint_sub.add_parser("render-units", help="Générer les unités systemd .service/.timer")
    m_render.add_argument("--task", default=None, help="Limiter à une tâche précise")
    m_render.add_argument("--output-dir", type=Path, default=None, help="Écrire dans un répertoire cible")
    m_render.add_argument("--state-dir", type=Path, default=None, help="Répertoire d'état alternatif")
    m_render.add_argument("--json", action="store_true", help="Sortie JSON")

    m_alerts = maint_sub.add_parser("alerts", help="Afficher ou évaluer les alertes locales L5.3")
    m_alerts.add_argument("--evaluate", action="store_true", help="Évaluer les seuils disque, tâches et snapshots")
    m_alerts.add_argument("--state-dir", type=Path, default=None, help="Répertoire d'état alternatif")
    m_alerts.add_argument("--json", action="store_true", help="Sortie JSON")

    m_rep = maint_sub.add_parser("report", help="Générer un rapport de maintenance JSON/HTML expurgé")
    m_rep.add_argument("--format", choices=("json", "html", "both"), default="both", help="Format d'export")
    m_rep.add_argument("--output", type=Path, default=None, help="Chemin de sortie (sans extension pour 'both')")
    m_rep.add_argument("--state-dir", type=Path, default=None, help="Répertoire d'état alternatif")
    m_rep.add_argument("--json", action="store_true", help="Sortie JSON")

    maint_p.set_defaults(func=_cmd_maintenance)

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

    # Contrôle OS strict pour toute opération réelle (apply --execute, restore --apply / apply --confirm, recommend --execute)
    if (
        (args.command == "apply" and args.execute)
        or (
            args.command == "restore"
            and (
                args.apply
                or (getattr(args, "restore_action", None) == "apply" and bool(getattr(args, "confirm", False)))
            )
        )
        or (args.command == "recommend" and args.execute)
        or (
            args.command == "maintenance"
            and getattr(args, "maintenance_action", None) == "run"
            and bool(getattr(args, "execute", False))
        )
    ):
        try:
            assert_debian_trixie()
        except UnsupportedOSError as exc:
            print(f"ERREUR : {exc}", file=sys.stderr)
            return 2

    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
