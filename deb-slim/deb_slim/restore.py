"""Restauration du système à partir d'un snapshot dpkg.

Calcule la différence entre l'état snapshoté et l'état actuel,
puis réinstalle les paquets manquants en excluant les paquets protégés.

Limites connues de la restauration (v1.1.x) :
- Le fichier `manual-<timestamp>.txt` est archivé pour référence mais les
  marques `apt-mark manual/auto` ne sont pas réappliquées automatiquement.
- Les versions exactes enregistrées dans `packages-<timestamp>.tsv` ne sont
  pas épinglées : APT réinstalle la version courante disponible dans les dépôts.
- Les fichiers personnels supprimés (caches, doublons AppImage/.deb) et la
  configuration système ne sont pas couverts par les snapshots dpkg.
- La restauration nécessite une connectivité ou des dépôts APT fonctionnels.
"""

from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path
from typing import Any

from deb_slim.rules_engine import (
    DEFAULT_PROTECTED_PACKAGES,
    is_package_protected,
    load_rules_config,
)
from deb_slim.snapshot import find_snapshot, get_latest_snapshot

_logger = logging.getLogger("deb-slim")

APT_DPKG_OPTS: tuple[str, ...] = (
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
)


def _load_snapshot_packages(snapshot_tsv: Path) -> set[str]:
    """Charge la liste des paquets installés depuis un snapshot TSV."""
    packages: set[str] = set()
    for line in snapshot_tsv.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and "install ok installed" in parts[2]:
            packages.add(parts[0])
    return packages


def _get_current_packages() -> set[str]:
    """Retourne la liste actuelle des paquets installés via dpkg-query."""
    try:
        output = subprocess.check_output(
            ["dpkg-query", "-W", "-f", "${Package}\t${Status}\n"],
            text=True,
            timeout=30,
        )
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        raise RuntimeError(f"Échec de lecture des paquets installés (dpkg-query) : {exc}") from exc

    packages: set[str] = set()
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and "install ok installed" in parts[1]:
            packages.add(parts[0])
    if not packages:
        raise RuntimeError("dpkg-query a retourné une liste de paquets installés vide.")
    return packages


def _load_protected_packages(rules_path: Path | None = None) -> list[str]:
    """Charge la liste des paquets protégés depuis rules.yaml."""
    try:
        config = load_rules_config(rules_path)
        return list(config.get("protected_packages") or DEFAULT_PROTECTED_PACKAGES)
    except Exception as exc:
        _logger.warning("Repli sur DEFAULT_PROTECTED_PACKAGES (échec lecture rules.yaml) : %s", exc)
        return list(DEFAULT_PROTECTED_PACKAGES)


def compute_restore_diff(
    snapshot_tsv: Path,
    protected_packages: list[str] | None = None,
) -> list[str]:
    """Calcule la liste des paquets à réinstaller pour restaurer le snapshot.

    Retourne les paqués présents dans le snapshot mais absents actuellement,
    en excluant les paquets protégés.
    """
    snapshot_packages = _load_snapshot_packages(snapshot_tsv)
    current_packages = _get_current_packages()

    to_reinstall = snapshot_packages - current_packages

    if protected_packages is None:
        protected_packages = _load_protected_packages()

    # Exclure les paquets protégés
    filtered: list[str] = []
    for pkg in to_reinstall:
        blocked, _ = is_package_protected(pkg, protected_packages)
        if not blocked:
            filtered.append(pkg)

    return sorted(filtered)


def simulate_restore(
    packages: list[str],
    protected_packages: list[str] | None = None,
) -> dict[str, Any]:
    """Simule la réinstallation des paquets avec apt-get install --simulate.

    Vérifie qu'aucun paquet protégé ne serait affecté.
    """
    if not packages:
        return {
            "safe": True,
            "packages": [],
            "count": 0,
            "reason": "Aucun paquet à réinstaller",
            "raw_output": "",
        }

    if protected_packages is None:
        protected_packages = _load_protected_packages()

    # Vérification préalable : aucun paquet de la liste ne doit être protégé
    for pkg in packages:
        blocked, reason = is_package_protected(pkg, protected_packages)
        if blocked:
            return {
                "safe": False,
                "packages": packages,
                "count": len(packages),
                "reason": f"Paquet protégé détecté : {pkg} ({reason})",
                "raw_output": "",
            }

    try:
        proc = subprocess.run(
            ["apt-get", "install", "--simulate", "-y", *packages],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env={"LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
        return {
            "safe": False,
            "packages": packages,
            "count": len(packages),
            "reason": f"Erreur simulation apt : {exc}",
            "raw_output": "",
        }

    output = f"{proc.stdout}\n{proc.stderr}".strip()
    if proc.returncode != 0:
        detail = proc.stderr.strip() or output or f"code retour {proc.returncode}"
        return {
            "safe": False,
            "packages": packages,
            "count": len(packages),
            "reason": f"Échec simulation apt (code {proc.returncode}) : {detail}",
            "raw_output": output,
        }

    # Parser la sortie pour vérifier qu'aucun paquet protégé n'est affecté
    from deb_slim.rules_engine import parse_apt_simulate_removals
    removals = parse_apt_simulate_removals(output)
    for pkg in removals:
        blocked, _ = is_package_protected(pkg, protected_packages)
        if blocked:
            return {
                "safe": False,
                "packages": packages,
                "count": len(packages),
                "reason": f"La simulation menace un paquet protégé : {pkg}",
                "raw_output": output,
            }

    return {
        "safe": True,
        "packages": packages,
        "count": len(packages),
        "reason": f"Simulation OK : {len(packages)} paquet(s) à réinstaller",
        "raw_output": output,
    }


def execute_restore(
    packages: list[str],
    dry_run: bool = True,
    protected_packages: list[str] | None = None,
) -> dict[str, Any]:
    """Exécute la restauration des paquets (ou simulation si dry_run)."""
    if protected_packages is None:
        protected_packages = _load_protected_packages()

    # Toujours simuler d'abord
    sim_result = simulate_restore(packages, protected_packages)
    if not sim_result["safe"]:
        return {
            "status": "BLOCKED",
            "dry_run": dry_run,
            "packages": packages,
            "count": len(packages),
            "reason": sim_result["reason"],
            "simulation": sim_result["raw_output"],
        }

    if dry_run:
        return {
            "status": "DRY_RUN_OK",
            "dry_run": True,
            "packages": packages,
            "count": len(packages),
            "reason": f"Simulation OK : {len(packages)} paquet(s) seraient réinstallés",
            "simulation": sim_result["raw_output"],
        }

    # Exécution réelle
    if not packages:
        return {
            "status": "NOTHING_TO_DO",
            "dry_run": False,
            "packages": [],
            "count": 0,
            "reason": "Aucun paquet à réinstaller",
            "simulation": "",
        }

    try:
        proc = subprocess.run(
            ["apt-get", "install", "-y", *APT_DPKG_OPTS, *packages],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
            env={**os.environ, "DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C"},
        )
        output = f"{proc.stdout}\n{proc.stderr}".strip()
        success = proc.returncode == 0
    except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
        return {
            "status": "ERROR",
            "dry_run": False,
            "packages": packages,
            "count": len(packages),
            "reason": f"Erreur lors de la restauration : {exc}",
            "simulation": "",
        }

    return {
        "status": "RESTORED" if success else "FAILED",
        "dry_run": False,
        "packages": packages,
        "count": len(packages),
        "reason": (
            f"{len(packages)} paquet(s) réinstallé(s) avec succès"
            if success
            else f"Échec de la restauration (code {proc.returncode})"
        ),
        "simulation": output,
    }


def restore_from_snapshot(
    timestamp: str | None = None,
    snapshot_dir: Path | None = None,
    dry_run: bool = True,
    rules_path: Path | None = None,
    allow_expired: bool = False,
) -> dict[str, Any]:
    """Restaure le système à partir d'un snapshot.

    Si timestamp est None, utilise le snapshot le plus récent.
    Refuse les snapshots expirés (>30 jours) sauf si allow_expired=True.
    """
    if timestamp is None:
        snapshot = get_latest_snapshot(snapshot_dir)
    else:
        snapshot = find_snapshot(timestamp, snapshot_dir)

    if snapshot is None:
        return {
            "status": "NOT_FOUND",
            "dry_run": dry_run,
            "packages": [],
            "count": 0,
            "reason": (
                f"Snapshot '{timestamp}' introuvable"
                if timestamp
                else "Aucun snapshot disponible"
            ),
            "simulation": "",
        }

    if snapshot.get("badge") == "expired" and not allow_expired:
        return {
            "status": "EXPIRED",
            "dry_run": dry_run,
            "packages": [],
            "count": 0,
            "reason": (
                f"Snapshot {snapshot['timestamp']} expiré ({snapshot.get('age_days', '?')}j) ; "
                "restauration refusée."
            ),
            "simulation": "",
            "snapshot_timestamp": snapshot["timestamp"],
            "snapshot_version": snapshot.get("deb_slim_version", "unknown"),
        }

    packages_file = snapshot.get("packages_file")
    if not packages_file or not Path(packages_file).is_file():
        return {
            "status": "INVALID_SNAPSHOT",
            "dry_run": dry_run,
            "packages": [],
            "count": 0,
            "reason": f"Fichier packages introuvable ou vide pour le snapshot {snapshot['timestamp']}",
            "simulation": "",
            "snapshot_timestamp": snapshot["timestamp"],
            "snapshot_version": snapshot.get("deb_slim_version", "unknown"),
        }

    snapshot_pkgs = _load_snapshot_packages(Path(packages_file))
    if not snapshot_pkgs:
        return {
            "status": "INVALID_SNAPSHOT",
            "dry_run": dry_run,
            "packages": [],
            "count": 0,
            "reason": f"Le snapshot {snapshot['timestamp']} ne contient aucun paquet installé valide.",
            "simulation": "",
            "snapshot_timestamp": snapshot["timestamp"],
            "snapshot_version": snapshot.get("deb_slim_version", "unknown"),
        }

    protected = _load_protected_packages(rules_path)
    try:
        to_reinstall = compute_restore_diff(Path(packages_file), protected)
    except (RuntimeError, OSError) as exc:
        return {
            "status": "ERROR",
            "dry_run": dry_run,
            "packages": [],
            "count": 0,
            "reason": str(exc),
            "simulation": "",
            "snapshot_timestamp": snapshot["timestamp"],
            "snapshot_version": snapshot.get("deb_slim_version", "unknown"),
        }

    result = execute_restore(to_reinstall, dry_run=dry_run, protected_packages=protected)
    result["snapshot_timestamp"] = snapshot["timestamp"]
    result["snapshot_version"] = snapshot.get("deb_slim_version", "unknown")
    return result
