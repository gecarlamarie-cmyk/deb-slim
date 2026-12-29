"""Exécuteur dry-run et réel des règles sélectionnées avec journalisation stricte."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from deb_slim.desktop_fixer import ensure_github_copilot_desktop, fix_vibe_desktop_files
from deb_slim.logger import get_logger, record_run
from deb_slim.meta_detector import detect_meta_packages
from deb_slim.rules_engine import (
    DEFAULT_PROTECTED_PACKAGES,
    DEFAULT_PROTECTED_PATHS,
    RISK_BLOCKED,
    RuleItem,
    expand_rule_matches,
    is_path_protected,
    list_installed_kernel_packages,
    select_kernels_to_remove,
    simulate_apt_remove,
    simulate_gnome_minimal,
)
from deb_slim.snapshot import create_snapshot, rotate_snapshots
from scanner.disk_scanner import format_bytes

APT_DPKG_OPTS: tuple[str, ...] = (
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
)


def _apt_env() -> dict[str, str]:
    """Environnement non interactif standardisé pour les appels APT réels."""
    return {**os.environ, "DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C"}


def _measure_path_bytes(path: Path) -> int:
    if not path.exists() and not path.is_symlink():
        return 0
    if path.is_file() or path.is_symlink():
        try:
            return path.lstat().st_size
        except OSError:
            return 0
    total = 0
    for root, _, files in os.walk(path):
        for fname in files:
            try:
                total += os.lstat(os.path.join(root, fname)).st_size
            except OSError:
                continue
    return total


def _remove_path(path: Path, protected_paths: list[str] | tuple[str, ...]) -> int:
    protected, reason = is_path_protected(str(path), protected_paths)
    if protected:
        raise PermissionError(f"Refus de suppression : {reason}")
    size = _measure_path_bytes(path)
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()
    return size


def run_rules(
    rules: list[RuleItem],
    selected_ids: set[str],
    dry_run: bool = True,
    protected_paths: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_PATHS,
    protected_packages: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_PACKAGES,
    create_snapshot_before_apply: bool = True,
    write_history: bool = True,
) -> dict[str, Any]:
    """Exécute un rapport dry-run ou une application réelle sur les règles cochées.

    Avant toute application réelle (dry_run=False), un snapshot dpkg est créé
    automatiquement dans /var/backups/deb-slim/ pour permettre la restauration.
    """
    logger = get_logger()
    mode = "DRY-RUN" if dry_run else "APPLY"
    logger.info("Démarrage %s — %d règle(s) sélectionnée(s)", mode, len(selected_ids))

    # Création du snapshot AVANT toute application réelle — échec bloquant
    snapshot_path: str | None = None
    if not dry_run and create_snapshot_before_apply and selected_ids:
        try:
            enabled_rules = [r.to_dict() for r in rules if r.id in selected_ids]
            meta_path = create_snapshot(enabled_rules=enabled_rules)
            snapshot_path = str(meta_path)
            logger.info("Snapshot créé : %s", snapshot_path)
        except Exception as exc:
            error_msg = f"Échec création snapshot préalable (application annulée) : {exc}"
            logger.error(error_msg)
            report = {
                "mode": mode,
                "status": "ERROR",
                "dry_run": dry_run,
                "selected_count": len(selected_ids),
                "removed_count": 0,
                "skipped_count": 0,
                "kept_count": len(rules),
                "error_count": 1,
                "error": error_msg,
                "reclaimed_bytes": 0,
                "reclaimed_human": "0 B",
                "snapshot_path": None,
                "items": [],
            }
            if write_history:
                record_run(
                    {
                        "mode": mode,
                        "status": "ERROR",
                        "selected_count": len(selected_ids),
                        "removed_count": 0,
                        "skipped_count": 0,
                        "error_count": 1,
                        "reclaimed_bytes": 0,
                        "reclaimed_human": "0 B",
                        "selected_ids": sorted(selected_ids),
                        "snapshot_path": None,
                        "error": error_msg,
                    }
                )
            return report
        # Rotation post-commit uniquement (jamais avant la sauvegarde réussie)
        try:
            removed = rotate_snapshots()
            if removed:
                logger.info("Rotation snapshots : %d ancien(s) supprimé(s)", len(removed))
        except Exception as exc:
            logger.warning("Erreur rotation snapshots : %s", exc)

    items: list[dict[str, Any]] = []
    total_bytes = 0
    removed_count = 0
    skipped_count = 0
    kept_count = 0
    error_count = 0

    for rule in rules:
        if rule.id not in selected_ids:
            kept_count += 1
            items.append(
                {
                    "id": rule.id,
                    "category": rule.category,
                    "target": rule.target,
                    "decision": "CONSERVÉ",
                    "status": "Non cochée",
                    "bytes": 0,
                    "size_human": "0 B",
                    "detail": rule.description,
                }
            )
            continue

        if rule.risk == RISK_BLOCKED:
            skipped_count += 1
            logger.warning("SKIPPED (protégé) : %s — %s", rule.target, rule.blocked_reason)
            items.append(
                {
                    "id": rule.id,
                    "category": rule.category,
                    "target": rule.target,
                    "decision": "BLOQUÉ",
                    "status": "SKIPPED (protégé)",
                    "bytes": 0,
                    "size_human": "0 B",
                    "detail": rule.blocked_reason or "Chemin ou paquet protégé",
                }
            )
            continue

        if rule.action in ("file", "dir"):
            matches = expand_rule_matches(rule.target)
            if not matches:
                skipped_count += 1
                items.append(
                    {
                        "id": rule.id,
                        "category": rule.category,
                        "target": rule.target,
                        "decision": "IGNORÉ",
                        "status": "Aucun fichier trouvé",
                        "bytes": 0,
                        "size_human": "0 B",
                        "detail": rule.description,
                    }
                )
                continue

            rule_bytes = 0
            blocked_inside: list[str] = []
            applied_matches = 0
            errors_inside: list[str] = []
            for raw_match in matches:
                p = Path(raw_match)
                is_prot, prot_reason = is_path_protected(str(p), protected_paths)
                if is_prot:
                    blocked_inside.append(f"{p} ({prot_reason})")
                    continue
                try:
                    if dry_run:
                        rule_bytes += _measure_path_bytes(p)
                    else:
                        rule_bytes += _remove_path(p, protected_paths)
                    applied_matches += 1
                except (OSError, PermissionError) as exc:
                    errors_inside.append(f"{p}: {exc}")
                    logger.error("Erreur suppression %s : %s", p, exc)

            total_bytes += rule_bytes
            if errors_inside:
                error_count += 1
                decision = "ERREUR"
                status = f"{applied_matches} traité(s) · {len(errors_inside)} erreur(s)"
                detail = "; ".join(errors_inside)
            elif applied_matches == 0 and blocked_inside:
                skipped_count += 1
                decision = "BLOQUÉ"
                status = f"SKIPPED ({len(blocked_inside)} protégé(s))"
                detail = "; ".join(blocked_inside)
            else:
                removed_count += 1
                decision = "SUPPRIMÉ" if not dry_run else "À SUPPRIMER"
                status = f"{applied_matches} élément(s)" + (
                    f" · {len(blocked_inside)} protégé(s)" if blocked_inside else ""
                )
                detail = rule.description
                logger.info("%s %s : %s (%s)", mode, rule.id, rule.target, format_bytes(rule_bytes))

            items.append(
                {
                    "id": rule.id,
                    "category": rule.category,
                    "target": rule.target,
                    "decision": decision,
                    "status": status,
                    "bytes": rule_bytes,
                    "size_human": format_bytes(rule_bytes),
                    "detail": detail,
                }
            )
            continue

        if rule.action == "gnome_minimal":
            meta_packages = rule.extra.get("meta_packages", [])
            preserve_always = rule.extra.get("preserve_always", [])
            sim = simulate_gnome_minimal(
                meta_packages=meta_packages,
                preserve_always=preserve_always,
                protected_packages=protected_packages,
            )
            if sim["blocked"] or not sim["safe"]:
                skipped_count += 1
                logger.warning("SKIPPED gnome_minimal : %s", sim["reason"])
                items.append({
                    "id": rule.id,
                    "category": rule.category,
                    "target": rule.target,
                    "decision": "BLOQUÉ",
                    "status": "SKIPPED (paquets critiques menacés)",
                    "bytes": 0,
                    "size_human": "0 B",
                    "detail": sim["reason"],
                    "simulation": sim.get("raw_output", ""),
                })
                continue

            if not sim["to_remove"]:
                skipped_count += 1
                items.append({
                    "id": rule.id,
                    "category": rule.category,
                    "target": rule.target,
                    "decision": "IGNORÉ",
                    "status": "Aucun méta-paquet à supprimer",
                    "bytes": 0,
                    "size_human": "0 B",
                    "detail": sim["reason"],
                    "simulation": sim.get("raw_output", ""),
                })
                continue

            if not dry_run:
                # Suppression réelle des méta-paquets
                try:
                    proc = subprocess.run(
                        ["apt-get", "remove", "-y", *APT_DPKG_OPTS, *meta_packages],
                        capture_output=True,
                        text=True,
                        timeout=300,
                        check=False,
                        env=_apt_env(),
                    )
                except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
                    error_count += 1
                    logger.error("Échec exécution suppression méta-paquets : %s", exc)
                    items.append({
                        "id": rule.id,
                        "category": rule.category,
                        "target": rule.target,
                        "decision": "ERREUR",
                        "status": "Échec exécution apt-get remove",
                        "bytes": 0,
                        "size_human": "0 B",
                        "detail": str(exc),
                        "simulation": sim.get("raw_output", ""),
                    })
                    continue
                if proc.returncode != 0:
                    error_count += 1
                    err_detail = proc.stderr.strip() or proc.stdout.strip() or f"code {proc.returncode}"
                    logger.error("Échec suppression méta-paquets (code %d) : %s", proc.returncode, err_detail)
                    items.append({
                        "id": rule.id,
                        "category": rule.category,
                        "target": rule.target,
                        "decision": "ERREUR",
                        "status": f"Échec apt-get remove (code {proc.returncode})",
                        "bytes": 0,
                        "size_human": "0 B",
                        "detail": err_detail,
                        "simulation": sim.get("raw_output", ""),
                    })
                    continue

            removed_count += 1
            reboot_note = " ⚠️ REDÉMARRAGE REQUIS" if rule.extra.get("requires_reboot") else ""
            items.append({
                "id": rule.id,
                "category": rule.category,
                "target": rule.target,
                "decision": "SUPPRIMÉ" if not dry_run else "À SUPPRIMER",
                "status": f"Cascade : {len(sim['to_remove'])} paquet(s){reboot_note}",
                "bytes": 0,
                "size_human": rule.reclaim_estimate,
                "detail": sim["reason"],
                "simulation": sim.get("raw_output", ""),
                "cascade_packages": sim["to_remove"],
            })
            continue

        if rule.action == "apt":
            sim = simulate_apt_remove(rule.target, protected_packages)
            if not sim["safe"] or sim["status"].startswith("SKIPPED"):
                skipped_count += 1
                logger.warning("SKIPPED apt %s : %s", rule.target, sim["reason"])
                items.append(
                    {
                        "id": rule.id,
                        "category": rule.category,
                        "target": rule.target,
                        "decision": "SKIPPED",
                        "status": sim["status"],
                        "bytes": 0,
                        "size_human": "0 B",
                        "detail": sim["reason"],
                        "simulation": sim.get("raw_output", ""),
                    }
                )
                continue
            if sim["status"] == "ABSENT":
                skipped_count += 1
                items.append(
                    {
                        "id": rule.id,
                        "category": rule.category,
                        "target": rule.target,
                        "decision": "IGNORÉ",
                        "status": "Absent",
                        "bytes": 0,
                        "size_human": "0 B",
                        "detail": "Paquet non installé sur la machine.",
                        "simulation": sim.get("raw_output", ""),
                    }
                )
                continue

            if not dry_run:
                try:
                    proc = subprocess.run(
                        ["apt-get", "remove", "-y", *APT_DPKG_OPTS, rule.target],
                        capture_output=True,
                        text=True,
                        timeout=180,
                        check=False,
                        env=_apt_env(),
                    )
                except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
                    error_count += 1
                    logger.error("Échec exécution apt-get remove %s : %s", rule.target, exc)
                    items.append(
                        {
                            "id": rule.id,
                            "category": rule.category,
                            "target": rule.target,
                            "decision": "ERREUR",
                            "status": "Échec exécution apt-get remove",
                            "bytes": 0,
                            "size_human": "0 B",
                            "detail": str(exc),
                            "simulation": sim.get("raw_output", ""),
                        }
                    )
                    continue
                if proc.returncode != 0:
                    error_count += 1
                    err_detail = proc.stderr.strip() or proc.stdout.strip() or f"code {proc.returncode}"
                    logger.error("Échec apt-get remove %s (code %d) : %s", rule.target, proc.returncode, err_detail)
                    items.append(
                        {
                            "id": rule.id,
                            "category": rule.category,
                            "target": rule.target,
                            "decision": "ERREUR",
                            "status": f"Échec apt-get remove (code {proc.returncode})",
                            "bytes": 0,
                            "size_human": "0 B",
                            "detail": err_detail,
                            "simulation": sim.get("raw_output", ""),
                        }
                    )
                    continue

                replace_with = rule.extra.get("replace_with")
                if replace_with:
                    try:
                        proc_inst = subprocess.run(
                            ["apt-get", "install", "-y", *APT_DPKG_OPTS, str(replace_with)],
                            capture_output=True,
                            text=True,
                            timeout=180,
                            check=False,
                            env=_apt_env(),
                        )
                    except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
                        error_count += 1
                        logger.error("Échec remplacement %s -> %s : %s", rule.target, replace_with, exc)
                        items.append(
                            {
                                "id": rule.id,
                                "category": rule.category,
                                "target": rule.target,
                                "decision": "ERREUR",
                                "status": f"Supprimé mais échec installation {replace_with}",
                                "bytes": 0,
                                "size_human": rule.reclaim_estimate,
                                "detail": str(exc),
                                "simulation": sim.get("raw_output", ""),
                            }
                        )
                        continue
                    if proc_inst.returncode != 0:
                        error_count += 1
                        err_detail = proc_inst.stderr.strip() or proc_inst.stdout.strip() or f"code {proc_inst.returncode}"
                        logger.error(
                            "Échec installation remplacement %s (code %d) : %s",
                            replace_with,
                            proc_inst.returncode,
                            err_detail,
                        )
                        items.append(
                            {
                                "id": rule.id,
                                "category": rule.category,
                                "target": rule.target,
                                "decision": "ERREUR",
                                "status": f"Supprimé mais échec installation {replace_with} (code {proc_inst.returncode})",
                                "bytes": 0,
                                "size_human": rule.reclaim_estimate,
                                "detail": err_detail,
                                "simulation": sim.get("raw_output", ""),
                            }
                        )
                        continue

            removed_count += 1
            logger.info("%s apt %s : %s", mode, rule.target, sim["status"])
            items.append(
                {
                    "id": rule.id,
                    "category": rule.category,
                    "target": rule.target,
                    "decision": "SUPPRIMÉ" if not dry_run else "À SUPPRIMER",
                    "status": f"Simulé OK ({len(sim['removed'])} paquet(s))",
                    "bytes": 0,
                    "size_human": rule.reclaim_estimate,
                    "detail": sim["reason"],
                    "simulation": sim.get("raw_output", ""),
                }
            )
            continue

        if rule.action == "kernel":
            installed = list_installed_kernel_packages()
            plan = select_kernels_to_remove(
                installed,
                keep_current=bool(rule.extra.get("keep_current", True)),
                keep_one_backup=bool(rule.extra.get("keep_one_backup", True)),
            )
            removable = plan["removable"]
            if not removable:
                skipped_count += 1
                items.append(
                    {
                        "id": rule.id,
                        "category": rule.category,
                        "target": rule.target,
                        "decision": "CONSERVÉ",
                        "status": f"Aucun ancien noyau ({len(plan['kept'])} gardé(s))",
                        "bytes": 0,
                        "size_human": "0 B",
                        "detail": f"Conservés : {', '.join(plan['kept']) or 'aucun'}",
                    }
                )
                continue
            if not dry_run:
                try:
                    proc = subprocess.run(
                        ["apt-get", "purge", "-y", *APT_DPKG_OPTS, *removable],
                        capture_output=True,
                        text=True,
                        timeout=300,
                        check=False,
                        env=_apt_env(),
                    )
                except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
                    error_count += 1
                    logger.error("Échec exécution purge noyaux : %s", exc)
                    items.append(
                        {
                            "id": rule.id,
                            "category": rule.category,
                            "target": ", ".join(removable),
                            "decision": "ERREUR",
                            "status": "Échec exécution apt-get purge",
                            "bytes": 0,
                            "size_human": "0 B",
                            "detail": str(exc),
                        }
                    )
                    continue
                if proc.returncode != 0:
                    error_count += 1
                    err_detail = proc.stderr.strip() or proc.stdout.strip() or f"code {proc.returncode}"
                    logger.error("Échec purge noyaux (code %d) : %s", proc.returncode, err_detail)
                    items.append(
                        {
                            "id": rule.id,
                            "category": rule.category,
                            "target": ", ".join(removable),
                            "decision": "ERREUR",
                            "status": f"Échec apt-get purge (code {proc.returncode})",
                            "bytes": 0,
                            "size_human": "0 B",
                            "detail": err_detail,
                        }
                    )
                    continue
            removed_count += 1
            items.append(
                {
                    "id": rule.id,
                    "category": rule.category,
                    "target": ", ".join(removable),
                    "decision": "SUPPRIMÉ" if not dry_run else "À SUPPRIMER",
                    "status": f"{len(removable)} ancien(s) noyau(x)",
                    "bytes": 0,
                    "size_human": rule.reclaim_estimate,
                    "detail": f"Conservés : {', '.join(plan['kept'])}",
                }
            )
            continue

        if rule.action == "desktop":
            if rule.id == "desktop-github-copilot":
                res = ensure_github_copilot_desktop(rule.extra, dry_run=dry_run)
            elif rule.id == "desktop-vibe-fix":
                res = fix_vibe_desktop_files(rule.extra, dry_run=dry_run)
            else:
                res = {
                    "id": rule.id,
                    "status": "ERREUR",
                    "detail": f"Règle desktop inconnue : {rule.id}",
                }
            status_val = str(res.get("status", "ERREUR"))
            if status_val in ("ERREUR", "CONFLIT"):
                error_count += 1
            elif status_val.startswith("APPLIQUÉ") or status_val == "SIMULÉ":
                removed_count += 1
            else:
                skipped_count += 1
            items.append(
                {
                    "id": rule.id,
                    "category": rule.category,
                    "target": rule.target,
                    "decision": status_val,
                    "status": status_val,
                    "bytes": 0,
                    "size_human": "0 B",
                    "detail": res["detail"],
                }
            )
            continue

        if rule.action in ("system", "journal"):
            if not dry_run:
                cmd_parts = _safe_system_command(rule.target)
                if cmd_parts is not None:
                    try:
                        proc = subprocess.run(
                            cmd_parts,
                            capture_output=True,
                            text=True,
                            timeout=180,
                            check=False,
                            env=_apt_env(),
                        )
                    except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
                        error_count += 1
                        logger.error("Échec commande système %s : %s", rule.target, exc)
                        items.append(
                            {
                                "id": rule.id,
                                "category": rule.category,
                                "target": rule.target,
                                "decision": "ERREUR",
                                "status": "Échec exécution commande",
                                "bytes": 0,
                                "size_human": "0 B",
                                "detail": str(exc),
                            }
                        )
                        continue
                    if proc.returncode != 0:
                        error_count += 1
                        err_detail = proc.stderr.strip() or proc.stdout.strip() or f"code {proc.returncode}"
                        logger.error("Échec commande %s (code %d) : %s", rule.target, proc.returncode, err_detail)
                        items.append(
                            {
                                "id": rule.id,
                                "category": rule.category,
                                "target": rule.target,
                                "decision": "ERREUR",
                                "status": f"Échec commande (code {proc.returncode})",
                                "bytes": 0,
                                "size_human": "0 B",
                                "detail": err_detail,
                            }
                        )
                        continue
                elif rule.target.strip() == "rm -rf /var/lib/apt/lists/*":
                    list_errors: list[str] = []
                    for item in Path("/var/lib/apt/lists").glob("*"):
                        try:
                            if item.is_dir() and not item.is_symlink():
                                shutil.rmtree(item)
                            else:
                                item.unlink(missing_ok=True)
                        except OSError as exc:
                            list_errors.append(f"{item}: {exc}")
                    if list_errors:
                        error_count += 1
                        logger.error("Échec nettoyage /var/lib/apt/lists : %s", "; ".join(list_errors))
                        items.append(
                            {
                                "id": rule.id,
                                "category": rule.category,
                                "target": rule.target,
                                "decision": "ERREUR",
                                "status": f"{len(list_errors)} erreur(s) de suppression",
                                "bytes": 0,
                                "size_human": "0 B",
                                "detail": "; ".join(list_errors),
                            }
                        )
                        continue
                else:
                    error_count += 1
                    logger.warning("Commande système non autorisée / inconnue : %s", rule.target)
                    items.append(
                        {
                            "id": rule.id,
                            "category": rule.category,
                            "target": rule.target,
                            "decision": "BLOQUÉ",
                            "status": "Commande hors liste blanche",
                            "bytes": 0,
                            "size_human": "0 B",
                            "detail": "Commande refusée car absente de la liste blanche.",
                        }
                    )
                    continue
            removed_count += 1
            items.append(
                {
                    "id": rule.id,
                    "category": rule.category,
                    "target": rule.target,
                    "decision": "EXÉCUTÉ" if not dry_run else "À EXÉCUTER",
                    "status": "Post-traitement",
                    "bytes": 0,
                    "size_human": rule.reclaim_estimate,
                    "detail": rule.description,
                }
            )

    overall_status = "PARTIAL_ERROR" if error_count and removed_count else ("ERROR" if error_count else "OK")
    report = {
        "mode": mode,
        "status": overall_status,
        "dry_run": dry_run,
        "selected_count": len(selected_ids),
        "removed_count": removed_count,
        "skipped_count": skipped_count,
        "kept_count": kept_count,
        "error_count": error_count,
        "reclaimed_bytes": total_bytes,
        "reclaimed_human": format_bytes(total_bytes),
        "snapshot_path": snapshot_path,
        "items": items,
    }
    if write_history:
        record_run(
            {
                "mode": mode,
                "status": overall_status,
                "selected_count": len(selected_ids),
                "removed_count": removed_count,
                "skipped_count": skipped_count,
                "error_count": error_count,
                "reclaimed_bytes": total_bytes,
                "reclaimed_human": format_bytes(total_bytes),
                "selected_ids": sorted(selected_ids),
                "snapshot_path": snapshot_path,
            }
        )
    logger.info(
        "Fin %s — %d traité(s), %d ignoré(s), %d erreur(s), %s",
        mode,
        removed_count,
        skipped_count,
        error_count,
        format_bytes(total_bytes),
    )
    return report


def _safe_system_command(command: str) -> list[str] | None:
    """Liste blanche des commandes système autorisées sans shell=True."""
    allowed = {
        "apt-get autoremove --purge -y": ["apt-get", "autoremove", "--purge", "-y"],
        "apt-get clean": ["apt-get", "clean"],
        "journalctl --vacuum-time=7d": ["journalctl", "--vacuum-time=7d"],
        "journalctl --vacuum-size=100M": ["journalctl", "--vacuum-size=100M"],
        "update-desktop-database /usr/share/applications": [
            "update-desktop-database",
            "/usr/share/applications",
        ],
    }
    return allowed.get(command.strip())
