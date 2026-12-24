"""Création, listing et rotation des snapshots dpkg avant chaque apply.

Permet une restauration complète en cas de problème après nettoyage.
Les snapshots sont stockés dans /var/backups/deb-slim/ avec rotation 30 jours.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from deb_slim.meta_detector import detect_meta_packages
from deb_slim.version import VERSION

DEFAULT_SNAPSHOT_DIR = Path("/var/backups/deb-slim")
FALLBACK_SNAPSHOT_DIR = Path.home() / ".local" / "share" / "deb-slim" / "snapshots"
SNAPSHOT_RETENTION_DAYS = 30


def _select_snapshot_dir(snapshot_dir: Path | None = None) -> Path:
    """Sélectionne le dossier de snapshots accessible en écriture."""
    if snapshot_dir is not None:
        return snapshot_dir
    try:
        DEFAULT_SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True, mode=0o750)
        # Test d'écriture
        test_file = DEFAULT_SNAPSHOT_DIR / ".write_test"
        test_file.touch()
        test_file.unlink()
        return DEFAULT_SNAPSHOT_DIR
    except OSError:
        FALLBACK_SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True, mode=0o750)
        return FALLBACK_SNAPSHOT_DIR


def create_snapshot(
    snapshot_dir: Path | None = None,
    enabled_rules: list[dict[str, Any]] | None = None,
    rules_path: Path | None = None,
) -> Path:
    """Crée un snapshot complet de l'état dpkg actuel.

    Crée 3 fichiers :
    - packages-<timestamp>.tsv : liste complète des paquets installés
    - manual-<timestamp>.txt   : paquets marqués "manual" (apt-mark showmanual)
    - meta-<timestamp>.json    : métadonnées JSON

    Retourne le chemin du fichier meta-<timestamp>.json.
    """
    target_dir = _select_snapshot_dir(snapshot_dir)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")

    # 1. Liste complète des paquets installés (format TSV)
    try:
        packages = subprocess.check_output(
            ["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Status}\n"],
            text=True,
            timeout=30,
        )
    except (subprocess.SubprocessError, FileNotFoundError):
        packages = ""
    (target_dir / f"packages-{timestamp}.tsv").write_text(packages, encoding="utf-8")

    # 2. Paquets marqués "manual" (installés explicitement par l'utilisateur)
    try:
        manual = subprocess.check_output(
            ["apt-mark", "showmanual"],
            text=True,
            timeout=15,
        )
    except (subprocess.SubprocessError, FileNotFoundError):
        manual = ""
    (target_dir / f"manual-{timestamp}.txt").write_text(manual, encoding="utf-8")

    # 3. Métadonnées JSON
    if rules_path is None:
        from deb_slim.version import resolve_rules_path
        rules_path = resolve_rules_path()

    try:
        disk_usage = shutil.disk_usage("/")
        disk_usage_dict = {
            "total": disk_usage.total,
            "used": disk_usage.used,
            "free": disk_usage.free,
        }
    except OSError:
        disk_usage_dict = {}

    metadata = {
        "timestamp": timestamp,
        "deb_slim_version": VERSION,
        "rules_hash": (
            hashlib.sha256(rules_path.read_bytes()).hexdigest()
            if rules_path.is_file()
            else None
        ),
        "hostname": socket.gethostname(),
        "kernel": os.uname().release,
        "meta_packages_detected": detect_meta_packages(),
        "rules_applied": [r.get("id", "") for r in (enabled_rules or [])],
        "disk_usage_before": disk_usage_dict,
    }
    meta_path = target_dir / f"meta-{timestamp}.json"
    meta_path.write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    return meta_path


def list_snapshots(snapshot_dir: Path | None = None) -> list[dict[str, Any]]:
    """Liste tous les snapshots disponibles avec leurs métadonnées."""
    target_dir = _select_snapshot_dir(snapshot_dir)
    snapshots: list[dict[str, Any]] = []

    for meta_file in sorted(target_dir.glob("meta-*.json"), reverse=True):
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
            timestamp = data.get("timestamp", "")
            # Déterminer l'âge du snapshot
            try:
                snap_dt = datetime.strptime(timestamp, "%Y-%m-%d_%H%M%S").replace(
                    tzinfo=timezone.utc
                )
                age_days = (datetime.now(timezone.utc) - snap_dt).days
            except ValueError:
                age_days = 999

            if age_days < 7:
                badge = "recent"
            elif age_days <= SNAPSHOT_RETENTION_DAYS:
                badge = "old"
            else:
                badge = "expired"

            # Vérifier que les fichiers associés existent
            pkg_file = target_dir / f"packages-{timestamp}.tsv"
            manual_file = target_dir / f"manual-{timestamp}.txt"

            snapshots.append({
                "timestamp": timestamp,
                "meta_file": str(meta_file),
                "packages_file": str(pkg_file) if pkg_file.is_file() else None,
                "manual_file": str(manual_file) if manual_file.is_file() else None,
                "deb_slim_version": data.get("deb_slim_version", "unknown"),
                "rules_applied": data.get("rules_applied", []),
                "meta_packages_detected": data.get("meta_packages_detected", []),
                "disk_usage_before": data.get("disk_usage_before", {}),
                "hostname": data.get("hostname", ""),
                "kernel": data.get("kernel", ""),
                "age_days": age_days,
                "badge": badge,
            })
        except (json.JSONDecodeError, OSError):
            continue

    return snapshots


def get_latest_snapshot(snapshot_dir: Path | None = None) -> dict[str, Any] | None:
    """Retourne le snapshot le plus récent, ou None s'il n'y en a pas."""
    snapshots = list_snapshots(snapshot_dir)
    return snapshots[0] if snapshots else None


def find_snapshot(timestamp: str, snapshot_dir: Path | None = None) -> dict[str, Any] | None:
    """Trouve un snapshot par son timestamp."""
    for snap in list_snapshots(snapshot_dir):
        if snap["timestamp"] == timestamp:
            return snap
    return None


def rotate_snapshots(
    snapshot_dir: Path | None = None,
    retention_days: int = SNAPSHOT_RETENTION_DAYS,
) -> list[str]:
    """Supprime les snapshots de plus de retention_days jours.

    Retourne la liste des timestamps supprimés.
    """
    target_dir = _select_snapshot_dir(snapshot_dir)
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    removed: list[str] = []

    for meta_file in target_dir.glob("meta-*.json"):
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
            timestamp = data.get("timestamp", "")
            snap_dt = datetime.strptime(timestamp, "%Y-%m-%d_%H%M%S").replace(
                tzinfo=timezone.utc
            )
            if snap_dt < cutoff:
                # Supprimer les 3 fichiers du snapshot
                for suffix, ext in (("meta", ".json"), ("packages", ".tsv"), ("manual", ".txt")):
                    f = target_dir / f"{suffix}-{timestamp}{ext}"
                    if f.is_file():
                        f.unlink()
                removed.append(timestamp)
        except (json.JSONDecodeError, ValueError, OSError):
            continue

    return removed
