"""Création, listing et rotation des snapshots dpkg avant chaque apply.

Permet une restauration complète en cas de problème après nettoyage.
Les snapshots sont stockés dans /var/backups/deb-slim/ avec rotation 30 jours.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from deb_slim.meta_detector import detect_meta_packages
from deb_slim.version import VERSION

DEFAULT_SNAPSHOT_DIR = Path("/var/backups/deb-slim")
FALLBACK_SNAPSHOT_DIR = Path.home() / ".local" / "share" / "deb-slim" / "snapshots"
SNAPSHOT_RETENTION_DAYS = 30
_TIMESTAMP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}_\d{6})(?:_([0-9]+))?$")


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


def get_snapshot_dir(snapshot_dir: Path | None = None) -> Path:
    """Retourne le dossier de snapshots effectivement utilisé (avec fallback éventuel)."""
    return _select_snapshot_dir(snapshot_dir)


def _parse_snapshot_timestamp(timestamp: str) -> datetime | None:
    """Valide strictement un timestamp de snapshot et retourne sa date UTC."""
    match = _TIMESTAMP_RE.match(timestamp)
    if not match:
        return None
    base_ts = match.group(1)
    try:
        return datetime.strptime(base_ts, "%Y-%m-%d_%H%M%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _atomic_write_text(path: Path, content: str, mode: int = 0o640) -> None:
    """Écrit un fichier texte de façon atomique dans le même répertoire."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            tmp_path = Path(handle.name)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except OSError:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def _unique_timestamp(target_dir: Path) -> str:
    """Génère un timestamp unique afin d'éviter l'écrasement dans la même seconde."""
    base = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
    candidate = base
    counter = 1
    while (
        (target_dir / f"meta-{candidate}.json").exists()
        or (target_dir / f"packages-{candidate}.tsv").exists()
        or (target_dir / f"manual-{candidate}.txt").exists()
    ):
        candidate = f"{base}_{counter}"
        counter += 1
    return candidate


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
    target_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    timestamp = _unique_timestamp(target_dir)

    pkg_path = target_dir / f"packages-{timestamp}.tsv"
    manual_path = target_dir / f"manual-{timestamp}.txt"
    meta_path = target_dir / f"meta-{timestamp}.json"

    # 1. Liste complète des paquets installés (format TSV) — obligatoire et non vide
    try:
        packages = subprocess.check_output(
            ["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Status}\n"],
            text=True,
            timeout=30,
        )
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        raise RuntimeError(f"Échec de capture dpkg-query pour le snapshot : {exc}") from exc

    if not packages.strip():
        raise RuntimeError("Échec du snapshot : dpkg-query a retourné une liste de paquets vide.")

    # 2. Paquets marqués "manual" (installés explicitement par l'utilisateur)
    try:
        manual = subprocess.check_output(
            ["apt-mark", "showmanual"],
            text=True,
            timeout=15,
        )
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        raise RuntimeError(f"Échec de capture apt-mark showmanual pour le snapshot : {exc}") from exc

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
        "created_at": datetime.now(timezone.utc).isoformat(),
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

    written: list[Path] = []
    try:
        _atomic_write_text(pkg_path, packages)
        written.append(pkg_path)
        _atomic_write_text(manual_path, manual)
        written.append(manual_path)
        _atomic_write_text(meta_path, json.dumps(metadata, indent=2, ensure_ascii=False))
        written.append(meta_path)
    except OSError as exc:
        for created in written:
            created.unlink(missing_ok=True)
        raise RuntimeError(f"Échec d'écriture atomique du snapshot : {exc}") from exc

    return meta_path


def list_snapshots(snapshot_dir: Path | None = None) -> list[dict[str, Any]]:
    """Liste tous les snapshots disponibles avec leurs métadonnées."""
    target_dir = _select_snapshot_dir(snapshot_dir)
    snapshots: list[dict[str, Any]] = []

    for meta_file in sorted(target_dir.glob("meta-*.json"), reverse=True):
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            timestamp = str(data.get("timestamp", ""))
            snap_dt = _parse_snapshot_timestamp(timestamp)
            if snap_dt is None:
                continue

            age_days = max(0, (datetime.now(timezone.utc) - snap_dt).days)
            if age_days < 7:
                badge = "recent"
            elif age_days <= SNAPSHOT_RETENTION_DAYS:
                badge = "old"
            else:
                badge = "expired"

            # Vérifier que les fichiers associés existent et que packages n'est pas vide
            pkg_file = target_dir / f"packages-{timestamp}.tsv"
            manual_file = target_dir / f"manual-{timestamp}.txt"
            pkg_valid = pkg_file.is_file() and pkg_file.stat().st_size > 0

            snapshots.append({
                "timestamp": timestamp,
                "meta_file": str(meta_file),
                "packages_file": str(pkg_file) if pkg_valid else None,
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
            if not isinstance(data, dict):
                continue
            timestamp = str(data.get("timestamp", ""))
            snap_dt = _parse_snapshot_timestamp(timestamp)
            if snap_dt is None:
                continue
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
