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

    print("Sous-commande snapshot attendue : create, list ou verify.", file=sys.stderr)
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
    ):
        try:
            assert_debian_trixie()
        except UnsupportedOSError as exc:
            print(f"ERREUR : {exc}", file=sys.stderr)
            return 2

    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
