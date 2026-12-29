"""Restauration contrôlée en 4 phases à partir d'un snapshot deb-slim (v2.0 / legacy v1).

Phases :
1. Analyse du snapshot (`analyze_snapshot`) : existence, expiration, intégrité SHA-256.
2. Calcul des différences (`compute_controlled_diff`) : paquets & versions exactes,
   sélections `manual` et `auto`, dépôts APT, fichiers de configuration sauvegardés,
   et inventaire explicite des éléments impossibles à restaurer.
3. Simulation et validation (`simulate_and_validate_restore`) : disponibilité des
   versions exactes dans APT, simulation `apt-get install --simulate`, blocage de
   toute suppression de paquet protégé et validation des sauvegardes de config.
4. Exécution confirmée (`execute_controlled_restore`) : mode simulation par défaut,
   confirmation explicite requise, sauvegarde préalable des configurations actuelles,
   journalisation complète et rapport final honnête.

IMPORTANT : Un snapshot logique dpkg NE permet PAS une restauration intégrale du système.
- `full_system_restore_capable` vaut toujours `False`.
- Les marques `manual`/`auto`/`hold` et les fichiers de dépôts APT sont comparés
  mais ne sont pas réappliqués automatiquement.
- Les données personnelles (`/home`), bases de données, `/opt`, `/usr/local`,
  caches/doublons supprimés et fichiers `/etc` non sauvegardés ne sont pas restaurés.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from deb_slim.logger import get_logger, record_run
from deb_slim.rules_engine import (
    DEFAULT_PROTECTED_PACKAGES,
    compare_debian_versions,
    is_package_protected,
    load_rules_config,
    parse_apt_simulate_details,
)
from deb_slim.snapshot import (
    STATE_CORRUPTED,
    STATE_INCOMPLETE,
    STATE_LEGACY_V1,
    _APT_SOURCES_DIR_DEFAULT,
    _atomic_write_bytes,
    _is_forbidden_config_path,
    _parse_packages_tsv,
    _sha256_bytes,
    _sha256_file,
    find_snapshot,
    get_latest_snapshot,
    get_snapshot_dir,
    redact_apt_text,
    verify_snapshot,
)

_logger = logging.getLogger("deb-slim")

APT_DPKG_OPTS: tuple[str, ...] = (
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
)

_SANITIZED_ENV: dict[str, str] = {
    "LC_ALL": "C",
    "DEBIAN_FRONTEND": "noninteractive",
    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
}

_APT_POLICY_CANDIDATE_RE = re.compile(r"^\s*Candidate:\s*(\S+)\s*$", re.MULTILINE)
_APT_POLICY_HEADER_RE = re.compile(r"^([^\s:]+):\s*$")

_BASE_UNRESTORABLE_ELEMENTS: tuple[dict[str, str], ...] = (
    {"element": "home_data", "reason": "Les données utilisateur (/home) ne sont pas incluses dans un snapshot logique dpkg."},
    {"element": "databases_and_var_lib", "reason": "Les bases de données et états applicatifs (/var/lib/**) ne sont pas sauvegardés."},
    {"element": "opt_and_usr_local", "reason": "Les logiciels installés hors dpkg (/opt, /usr/local) ne sont pas couverts."},
    {"element": "unselected_etc", "reason": "Seuls les fichiers /etc explicitement sélectionnés à la capture sont restaurables."},
    {"element": "apt_marks_and_holds", "reason": "Les sélections manual/auto/hold sont comparées à titre informatif mais non réappliquées automatiquement."},
    {"element": "apt_repositories", "reason": "Les sources APT sont comparées mais ne sont pas écrasées automatiquement (risque de blocage réseau/sécurité)."},
    {"element": "boot_and_efi", "reason": "La partition /boot/efi et le chargeur de démarrage ne sont pas restaurés par dpkg."},
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_snapshot_packages(snapshot_tsv: Path) -> set[str]:
    """Charge les noms des paquets installés depuis un packages.tsv v2 (6 col.) ou v1 (3 col.)."""
    packages: set[str] = set()
    for line in snapshot_tsv.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) >= 4 and "install ok installed" in parts[3]:
            packages.add(parts[0].strip())
        elif len(parts) == 3 and "install ok installed" in parts[2]:
            packages.add(parts[0].strip())
    return packages


def _load_snapshot_package_details(snapshot_tsv: Path) -> dict[str, dict[str, str]]:
    """Charge {paquet: {version, arch, status}} depuis un packages.tsv v2 ou v1."""
    details: dict[str, dict[str, str]] = {}
    for row in _parse_packages_tsv(snapshot_tsv.read_text(encoding="utf-8")):
        if "install ok installed" in row["status"] and row["package"]:
            details[row["package"]] = {
                "version": row["version"],
                "arch": row["arch"],
                "status": row["status"],
            }
    return details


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


def _get_current_package_details() -> dict[str, dict[str, str]]:
    """Retourne {paquet: {version, arch, status}} via dpkg-query (compatible mocks 2/3/4 col.)."""
    try:
        output = subprocess.check_output(
            ["dpkg-query", "-W", "-f", "${Package}\t${Architecture}\t${Version}\t${Status}\n"],
            text=True,
            timeout=30,
        )
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        raise RuntimeError(f"Échec de lecture des paquets installés (dpkg-query) : {exc}") from exc

    details: dict[str, dict[str, str]] = {}
    for raw_line in output.splitlines():
        parts = raw_line.split("\t")
        if len(parts) >= 4 and "install ok installed" in parts[3]:
            details[parts[0].strip()] = {
                "arch": parts[1].strip(),
                "version": parts[2].strip(),
                "status": parts[3].strip(),
            }
        elif len(parts) == 3 and "install ok installed" in parts[2]:
            details[parts[0].strip()] = {
                "arch": "",
                "version": parts[1].strip(),
                "status": parts[2].strip(),
            }
        elif len(parts) == 2 and "install ok installed" in parts[1]:
            details[parts[0].strip()] = {
                "arch": "",
                "version": "",
                "status": parts[1].strip(),
            }
    if not details:
        raise RuntimeError("dpkg-query a retourné une liste de paquets installés vide.")
    return details


def _query_apt_mark(subcommand: str) -> set[str] | None:
    try:
        out = subprocess.check_output(["apt-mark", subcommand], text=True, timeout=15)
        return {line.strip() for line in out.splitlines() if line.strip()}
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        return None


def _read_lines_set(path_str: str | None) -> set[str] | None:
    if not path_str:
        return None
    p = Path(path_str)
    if not p.is_file() or p.is_symlink():
        return None
    try:
        return {line.strip() for line in p.read_text(encoding="utf-8").splitlines() if line.strip()}
    except OSError:
        return None


def _collect_current_apt_sources_hashes(apt_root: Path = _APT_SOURCES_DIR_DEFAULT) -> dict[str, str]:
    """Collecte {nom_source: sha256_expurgé} des sources APT actuelles sans exposer de secrets."""
    result: dict[str, str] = {}
    candidates: list[tuple[str, Path]] = []
    main_list = apt_root / "sources.list"
    if main_list.is_file() and not main_list.is_symlink():
        candidates.append(("sources.list", main_list))
    sources_d = apt_root / "sources.list.d"
    if sources_d.is_dir() and not sources_d.is_symlink():
        for entry in sorted(sources_d.iterdir(), key=lambda p: p.name):
            if entry.is_file() and not entry.is_symlink() and entry.suffix in (".list", ".sources"):
                candidates.append((f"sources.list.d__{entry.name}", entry))
    for key, path in candidates:
        try:
            raw = path.read_bytes().decode("utf-8", errors="replace")
            cleaned, _ = redact_apt_text(raw)
            result[key] = _sha256_bytes(cleaned.encode("utf-8"))
        except OSError:
            continue
    return result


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

    Retourne les paquets présents dans le snapshot mais absents actuellement,
    en excluant les paquets protégés.
    """
    snapshot_packages = _load_snapshot_packages(snapshot_tsv)
    current_packages = _get_current_packages()

    to_reinstall = snapshot_packages - current_packages

    if protected_packages is None:
        protected_packages = _load_protected_packages()

    filtered: list[str] = []
    for pkg in to_reinstall:
        blocked, _ = is_package_protected(pkg, protected_packages)
        if not blocked:
            filtered.append(pkg)

    return sorted(filtered)


# ---------------------------------------------------------------------------
# Phase 1 : Analyse du snapshot
# ---------------------------------------------------------------------------

def analyze_snapshot(
    timestamp: str | None = None,
    snapshot_dir: Path | None = None,
    *,
    allow_expired: bool = False,
) -> dict[str, Any]:
    """Phase 1 : localise, vérifie l'intégrité SHA-256 et charge les artefacts du snapshot."""
    if timestamp is None:
        snapshot = get_latest_snapshot(snapshot_dir)
    else:
        snapshot = find_snapshot(timestamp, snapshot_dir, include_invalid=True)

    if snapshot is None:
        return {
            "ok": False,
            "status": "NOT_FOUND",
            "reason": f"Snapshot '{timestamp}' introuvable" if timestamp else "Aucun snapshot disponible",
            "snapshot_id": timestamp,
            "snapshot_timestamp": timestamp,
            "schema_version": None,
            "integrity_status": None,
            "full_system_restore_capable": False,
            "verification": None,
            "warnings": [],
        }

    snap_id = snapshot.get("snapshot_id") or snapshot["timestamp"]
    schema_version = snapshot.get("schema_version", "unknown")
    verification = verify_snapshot(snap_id, snapshot_dir=snapshot_dir)
    warnings = list(verification.get("warnings") or [])

    if not verification["valid"]:
        if verification["status"] == STATE_CORRUPTED:
            status_code = "CORRUPTED_SNAPSHOT"
            prefix = f"Snapshot {snap_id} corrompu (vérification SHA-256 échouée)"
        else:
            status_code = "INVALID_SNAPSHOT"
            prefix = f"Snapshot {snap_id} incomplet ou invalide ({verification['status']})"
        detail = "; ".join(verification.get("errors") or [])
        return {
            "ok": False,
            "status": status_code,
            "reason": f"{prefix} : {detail}" if detail else prefix,
            "snapshot_id": snap_id,
            "snapshot_timestamp": snap_id,
            "snapshot_version": snapshot.get("deb_slim_version", "unknown"),
            "schema_version": schema_version,
            "integrity_status": verification.get("integrity_status"),
            "full_system_restore_capable": False,
            "verification": verification,
            "warnings": warnings,
        }

    if snapshot.get("badge") == "expired" and not allow_expired:
        return {
            "ok": False,
            "status": "EXPIRED",
            "reason": f"Snapshot {snap_id} expiré ({snapshot.get('age_days', '?')}j) ; restauration refusée.",
            "snapshot_id": snap_id,
            "snapshot_timestamp": snap_id,
            "snapshot_version": snapshot.get("deb_slim_version", "unknown"),
            "schema_version": schema_version,
            "integrity_status": verification.get("integrity_status"),
            "full_system_restore_capable": False,
            "verification": verification,
            "warnings": warnings,
        }

    packages_file = snapshot.get("packages_file")
    if not packages_file or not Path(packages_file).is_file():
        return {
            "ok": False,
            "status": "INVALID_SNAPSHOT",
            "reason": f"Fichier packages introuvable ou vide pour le snapshot {snap_id}",
            "snapshot_id": snap_id,
            "snapshot_timestamp": snap_id,
            "snapshot_version": snapshot.get("deb_slim_version", "unknown"),
            "schema_version": schema_version,
            "integrity_status": verification.get("integrity_status"),
            "full_system_restore_capable": False,
            "verification": verification,
            "warnings": warnings,
        }

    pkg_details = _load_snapshot_package_details(Path(packages_file))
    if not pkg_details:
        return {
            "ok": False,
            "status": "INVALID_SNAPSHOT",
            "reason": f"Le snapshot {snap_id} ne contient aucun paquet installé valide.",
            "snapshot_id": snap_id,
            "snapshot_timestamp": snap_id,
            "snapshot_version": snapshot.get("deb_slim_version", "unknown"),
            "schema_version": schema_version,
            "integrity_status": verification.get("integrity_status"),
            "full_system_restore_capable": False,
            "verification": verification,
            "warnings": warnings,
        }

    meta_path = Path(snapshot["meta_file"]) if snapshot.get("meta_file") else None
    snap_root = meta_path.parent if (meta_path and meta_path.name == "manifest.json") else None

    apt_repositories: list[dict[str, Any]] = []
    if snap_root and (snap_root / "apt" / "repositories.json").is_file():
        try:
            apt_doc = json.loads((snap_root / "apt" / "repositories.json").read_text(encoding="utf-8"))
            apt_repositories = list(apt_doc.get("sources") or [])
        except (json.JSONDecodeError, OSError):
            warnings.append("apt/repositories.json illisible.")

    saved_configs: list[dict[str, Any]] = []
    if snap_root and (snap_root / "configs" / "index.json").is_file():
        try:
            cfg_doc = json.loads((snap_root / "configs" / "index.json").read_text(encoding="utf-8"))
            for entry in cfg_doc.get("entries") or []:
                if isinstance(entry, dict):
                    item = dict(entry)
                    if item.get("status") == "CAPTURED" and item.get("stored_as"):
                        item["snapshot_file"] = str(snap_root / item["stored_as"])
                    saved_configs.append(item)
        except (json.JSONDecodeError, OSError):
            warnings.append("configs/index.json illisible.")

    if verification["status"] == STATE_LEGACY_V1:
        warnings.append("Snapshot legacy v1 : aucune empreinte SHA-256 vérifiable ; auto/APT/configs absents.")

    manual_pkgs = _read_lines_set(snapshot.get("manual_file"))
    auto_pkgs = _read_lines_set(snapshot.get("auto_file"))
    hold_pkgs = _read_lines_set(snapshot.get("holds_file"))

    return {
        "ok": True,
        "status": "ANALYZED",
        "reason": f"Snapshot {snap_id} vérifié ({verification['status']}).",
        "snapshot_id": snap_id,
        "snapshot_timestamp": snap_id,
        "snapshot_version": snapshot.get("deb_slim_version", "unknown"),
        "schema_version": schema_version,
        "integrity_status": verification.get("integrity_status"),
        "full_system_restore_capable": False,
        "age_days": snapshot.get("age_days"),
        "badge": snapshot.get("badge"),
        "packages_file": str(packages_file),
        "snapshot_root": str(snap_root) if snap_root else None,
        "packages": pkg_details,
        "manual": manual_pkgs,
        "auto": auto_pkgs,
        "holds": hold_pkgs,
        "apt_repositories": apt_repositories,
        "saved_configs": saved_configs,
        "verification": verification,
        "warnings": warnings,
        "unrestorable_elements": list(_BASE_UNRESTORABLE_ELEMENTS),
    }


# ---------------------------------------------------------------------------
# Phase 2 : Calcul des différences
# ---------------------------------------------------------------------------

def compute_controlled_diff(
    analysis: dict[str, Any],
    *,
    protected_packages: list[str] | None = None,
    apt_root: Path | None = None,
) -> dict[str, Any]:
    """Phase 2 : compare paquets/versions, manual, auto, configs sauvegardées et dépôts APT."""
    if protected_packages is None:
        protected_packages = _load_protected_packages()

    snap_pkgs: dict[str, dict[str, str]] = analysis["packages"]
    current_pkgs = _get_current_package_details()

    snap_names = set(snap_pkgs.keys())
    curr_names = set(current_pkgs.keys())

    missing_all = sorted(snap_names - curr_names)
    missing_to_reinstall: list[str] = []
    missing_protected_excluded: list[dict[str, str]] = []
    for pkg in missing_all:
        blocked, reason = is_package_protected(pkg, protected_packages)
        if blocked:
            missing_protected_excluded.append({"package": pkg, "reason": reason})
        else:
            missing_to_reinstall.append(pkg)

    added_since = sorted(curr_names - snap_names)

    version_differences: list[dict[str, str]] = []
    for pkg in sorted(snap_names & curr_names):
        s_ver = snap_pkgs[pkg].get("version", "")
        c_ver = current_pkgs[pkg].get("version", "")
        if s_ver and c_ver and s_ver != c_ver:
            cmp_val = compare_debian_versions(c_ver, s_ver)
            if cmp_val > 0:
                direction = "upgraded_since_snapshot"
            elif cmp_val < 0:
                direction = "downgraded_since_snapshot"
            else:
                direction = "changed"
            version_differences.append({
                "package": pkg,
                "snapshot_version": s_ver,
                "current_version": c_ver,
                "direction": direction,
            })

    # Comparaison manual / auto
    snap_manual: set[str] | None = analysis.get("manual")
    snap_auto: set[str] | None = analysis.get("auto")
    curr_manual = _query_apt_mark("showmanual")
    curr_auto = _query_apt_mark("showauto")

    if snap_manual is not None and curr_manual is not None:
        manual_diff: dict[str, Any] = {
            "status": "COMPARED",
            "missing_in_current": sorted(snap_manual - curr_manual),
            "added_in_current": sorted(curr_manual - snap_manual),
        }
    else:
        manual_diff = {"status": "UNAVAILABLE", "missing_in_current": [], "added_in_current": []}

    if snap_auto is not None and curr_auto is not None:
        manual_to_auto = sorted((snap_manual or set()) & curr_auto) if snap_manual is not None else []
        auto_to_manual = sorted(snap_auto & (curr_manual or set())) if curr_manual is not None else []
        auto_diff: dict[str, Any] = {
            "status": "COMPARED",
            "missing_in_current": sorted(snap_auto - curr_auto),
            "added_in_current": sorted(curr_auto - snap_auto),
            "manual_to_auto": manual_to_auto,
            "auto_to_manual": auto_to_manual,
        }
    else:
        status_auto = "UNAVAILABLE_IN_LEGACY_V1" if analysis.get("schema_version") == "1.0-legacy" else "UNAVAILABLE"
        auto_diff = {
            "status": status_auto,
            "missing_in_current": [],
            "added_in_current": [],
            "manual_to_auto": [],
            "auto_to_manual": [],
        }

    # Comparaison des sources APT (hashes expurgés uniquement)
    snap_apt_list: list[dict[str, Any]] = analysis.get("apt_repositories") or []
    snap_apt_map: dict[str, str] = {}
    for entry in snap_apt_list:
        stored_as = str(entry.get("stored_as") or "")
        key = stored_as.split("/")[-1] if stored_as else Path(str(entry.get("origin") or "")).name
        if key and entry.get("sha256"):
            snap_apt_map[key] = str(entry["sha256"])

    if snap_apt_map:
        curr_apt_map = _collect_current_apt_sources_hashes(apt_root or _APT_SOURCES_DIR_DEFAULT)
        apt_diff: dict[str, Any] = {
            "status": "COMPARED",
            "missing_sources": sorted(set(snap_apt_map) - set(curr_apt_map)),
            "added_sources": sorted(set(curr_apt_map) - set(snap_apt_map)),
            "modified_sources": sorted(
                k for k in (set(snap_apt_map) & set(curr_apt_map)) if snap_apt_map[k] != curr_apt_map[k]
            ),
            "auto_restored": False,
        }
    else:
        apt_diff = {
            "status": "UNAVAILABLE_IN_LEGACY_V1" if analysis.get("schema_version") == "1.0-legacy" else "NONE",
            "missing_sources": [],
            "added_sources": [],
            "modified_sources": [],
            "auto_restored": False,
        }

    # Comparaison des configurations explicitement sauvegardées
    cfg_added: list[dict[str, Any]] = []
    cfg_modified: list[dict[str, Any]] = []
    cfg_unchanged: list[str] = []
    cfg_unrestorable: list[dict[str, Any]] = []
    for entry in analysis.get("saved_configs") or []:
        origin = str(entry.get("origin_path") or "")
        if entry.get("status") != "CAPTURED":
            cfg_unrestorable.append({
                "origin_path": origin,
                "reason": entry.get("reason") or f"Non capturé ({entry.get('status')})",
            })
            continue
        p = Path(origin)
        forbidden = _is_forbidden_config_path(origin, p)
        if forbidden:
            cfg_unrestorable.append({"origin_path": origin, "reason": forbidden})
            continue
        snap_sha = str(entry.get("sha256") or "")
        if p.is_symlink():
            cfg_unrestorable.append({"origin_path": origin, "reason": "La cible actuelle est un lien symbolique (refusé)."})
            continue
        if not p.exists():
            cfg_added.append({
                "origin_path": origin,
                "snapshot_file": entry.get("snapshot_file"),
                "snapshot_sha256": snap_sha,
                "mode": entry.get("mode"),
                "exists_now": False,
                "current_sha256": None,
            })
        elif p.is_file():
            try:
                curr_sha, _ = _sha256_file(p)
            except OSError as exc:
                cfg_unrestorable.append({"origin_path": origin, "reason": f"Cible illisible : {exc}"})
                continue
            if hmac.compare_digest(curr_sha, snap_sha):
                cfg_unchanged.append(origin)
            else:
                cfg_modified.append({
                    "origin_path": origin,
                    "snapshot_file": entry.get("snapshot_file"),
                    "snapshot_sha256": snap_sha,
                    "mode": entry.get("mode"),
                    "exists_now": True,
                    "current_sha256": curr_sha,
                })
        else:
            cfg_unrestorable.append({"origin_path": origin, "reason": "La cible actuelle n'est pas un fichier régulier."})

    configs_diff = {
        "status": "COMPARED" if (analysis.get("saved_configs") or []) else "NONE",
        "missing_to_restore": cfg_added,
        "modified_to_restore": cfg_modified,
        "unchanged": cfg_unchanged,
        "unrestorable": cfg_unrestorable,
    }

    unrestorable_items = list(analysis.get("unrestorable_elements") or _BASE_UNRESTORABLE_ELEMENTS)
    for exc_pkg in missing_protected_excluded:
        unrestorable_items.append({
            "element": f"package:{exc_pkg['package']}",
            "reason": f"Paquet protégé exclu de la restauration ({exc_pkg['reason']}).",
        })
    for bad_cfg in cfg_unrestorable:
        unrestorable_items.append({
            "element": f"config:{bad_cfg['origin_path']}",
            "reason": bad_cfg["reason"],
        })

    return {
        "packages": {
            "missing_to_reinstall": missing_to_reinstall,
            "missing_protected_excluded": missing_protected_excluded,
            "added_since_snapshot": added_since,
            "version_differences": version_differences,
            "unchanged_count": len(snap_names & curr_names) - len(version_differences),
        },
        "manual": manual_diff,
        "auto": auto_diff,
        "apt_repositories": apt_diff,
        "configs": configs_diff,
        "unrestorable_items": unrestorable_items,
    }


# ---------------------------------------------------------------------------
# Phase 3 : Simulation et validation
# ---------------------------------------------------------------------------

def _check_apt_version_availability(
    packages: list[str],
    snapshot_packages: dict[str, dict[str, str]],
) -> dict[str, Any]:
    """Vérifie via `apt-cache policy` si chaque paquet (et sa version exacte) est disponible."""
    if not packages:
        return {
            "status": "NOTHING_TO_CHECK",
            "available_exact": [],
            "available_other_version": [],
            "unavailable": [],
            "warnings": [],
        }

    try:
        proc = subprocess.run(
            ["apt-cache", "policy", *packages],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env=_SANITIZED_ENV,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
        return {
            "status": "UNAVAILABLE",
            "available_exact": [],
            "available_other_version": [],
            "unavailable": [],
            "warnings": [f"Vérification apt-cache policy indisponible : {exc}"],
        }

    if proc.returncode != 0:
        return {
            "status": "UNAVAILABLE",
            "available_exact": [],
            "available_other_version": [],
            "unavailable": [],
            "warnings": [f"apt-cache policy a retourné {proc.returncode}"],
        }

    # Découpe de la sortie apt-cache policy par paquet
    candidates: dict[str, str] = {}
    current_pkg: str | None = None
    for line in proc.stdout.splitlines():
        m_hdr = _APT_POLICY_HEADER_RE.match(line)
        if m_hdr and not line.startswith(" "):
            current_pkg = m_hdr.group(1).strip()
            continue
        if current_pkg:
            m_cand = _APT_POLICY_CANDIDATE_RE.match(line)
            if m_cand:
                candidates[current_pkg] = m_cand.group(1).strip()

    available_exact: list[dict[str, str]] = []
    available_other: list[dict[str, str]] = []
    unavailable: list[str] = []
    warnings: list[str] = []

    for pkg in packages:
        cand = candidates.get(pkg)
        snap_ver = (snapshot_packages.get(pkg) or {}).get("version", "")
        if not cand or cand == "(none)":
            unavailable.append(pkg)
            warnings.append(f"Paquet '{pkg}' indisponible dans les dépôts APT actuels.")
        elif snap_ver and cand == snap_ver:
            available_exact.append({"package": pkg, "version": snap_ver})
        else:
            available_other.append({
                "package": pkg,
                "snapshot_version": snap_ver,
                "candidate_version": cand,
            })
            warnings.append(
                f"Version exacte indisponible pour '{pkg}' (snapshot={snap_ver or '?'}, dépôt={cand})."
            )

    return {
        "status": "CHECKED",
        "available_exact": available_exact,
        "available_other_version": available_other,
        "unavailable": unavailable,
        "warnings": warnings,
    }


def simulate_restore(
    packages: list[str],
    protected_packages: list[str] | None = None,
) -> dict[str, Any]:
    """Simule la réinstallation des paquets avec apt-get install --simulate.

    Vérifie qu'aucun paquet protégé ne serait supprimé ou purgé.
    """
    if not packages:
        return {
            "safe": True,
            "packages": [],
            "count": 0,
            "reason": "Aucun paquet à réinstaller",
            "raw_output": "",
            "details": {"removed": [], "purged": [], "installed_or_upgraded": [], "issues": []},
        }

    if protected_packages is None:
        protected_packages = _load_protected_packages()

    for pkg in packages:
        blocked, reason = is_package_protected(pkg, protected_packages)
        if blocked:
            return {
                "safe": False,
                "packages": packages,
                "count": len(packages),
                "reason": f"Paquet protégé détecté : {pkg} ({reason})",
                "raw_output": "",
                "details": {"removed": [], "purged": [], "installed_or_upgraded": [], "issues": [reason]},
            }

    try:
        proc = subprocess.run(
            ["apt-get", "install", "--simulate", "-y", *packages],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env=_SANITIZED_ENV,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
        return {
            "safe": False,
            "packages": packages,
            "count": len(packages),
            "reason": f"Erreur simulation apt : {exc}",
            "raw_output": "",
            "details": {"removed": [], "purged": [], "installed_or_upgraded": [], "issues": [str(exc)]},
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
            "details": parse_apt_simulate_details(output),
        }

    details = parse_apt_simulate_details(output)
    for pkg in list(details.get("removed") or []) + list(details.get("purged") or []):
        blocked, _ = is_package_protected(pkg, protected_packages)
        if blocked:
            return {
                "safe": False,
                "packages": packages,
                "count": len(packages),
                "reason": f"La simulation menace un paquet protégé : {pkg}",
                "raw_output": output,
                "details": details,
            }

    real_issues = [
        msg for msg in (details.get("issues") or [])
        if any(
            marker in msg.lower()
            for marker in ("e:", "unmet dependencies", "broken packages", "unable to correct", "not going to be installed", "cannot be satisfied")
        )
    ]
    if real_issues:
        return {
            "safe": False,
            "packages": packages,
            "count": len(packages),
            "reason": f"Anomalies APT détectées en simulation : {real_issues[0]}",
            "raw_output": output,
            "details": details,
        }

    warnings = [msg for msg in (details.get("issues") or []) if msg not in real_issues]
    return {
        "safe": True,
        "packages": packages,
        "count": len(packages),
        "reason": f"Simulation OK : {len(packages)} paquet(s) à réinstaller",
        "raw_output": output,
        "details": details,
        "warnings": warnings,
    }


def simulate_and_validate_restore(
    analysis: dict[str, Any],
    diff: dict[str, Any],
    *,
    protected_packages: list[str] | None = None,
    check_versions: bool = True,
    restore_configs: bool = False,
) -> dict[str, Any]:
    """Phase 3 : vérifie disponibilité des versions, simule APT et valide le plan de configs."""
    if protected_packages is None:
        protected_packages = _load_protected_packages()

    packages = list(diff["packages"]["missing_to_reinstall"])
    blocking_reasons: list[str] = []
    warnings: list[str] = list(analysis.get("warnings") or [])

    if check_versions:
        version_availability = _check_apt_version_availability(packages, analysis["packages"])
        warnings.extend(version_availability.get("warnings") or [])
        if version_availability.get("unavailable"):
            blocking_reasons.append(
                "Paquet(s) absent(s) des dépôts APT actuels : "
                + ", ".join(version_availability["unavailable"][:10])
            )
    else:
        version_availability = {
            "status": "SKIPPED",
            "available_exact": [],
            "available_other_version": [],
            "unavailable": [],
            "warnings": [],
        }

    apt_sim = simulate_restore(packages, protected_packages=protected_packages)
    if not apt_sim["safe"]:
        blocking_reasons.append(apt_sim["reason"])

    unexpected_removals = list((apt_sim.get("details") or {}).get("removed") or []) + list(
        (apt_sim.get("details") or {}).get("purged") or []
    )
    if unexpected_removals:
        warnings.append(
            "La simulation APT prévoit des suppressions : " + ", ".join(unexpected_removals[:10])
        )

    # Validation du plan de restauration sélective de configurations
    config_items: list[dict[str, Any]] = []
    if restore_configs:
        candidates = list(diff["configs"]["missing_to_restore"]) + list(diff["configs"]["modified_to_restore"])
        for entry in candidates:
            origin = str(entry.get("origin_path") or "")
            src_str = entry.get("snapshot_file")
            expected_sha = str(entry.get("snapshot_sha256") or "")
            if not src_str:
                blocking_reasons.append(f"Fichier source manquant pour la configuration '{origin}'.")
                continue
            src = Path(src_str)
            if not src.is_file() or src.is_symlink():
                blocking_reasons.append(f"Fichier source invalide ou lien symbolique pour '{origin}'.")
                continue
            try:
                actual_sha, _ = _sha256_file(src)
            except OSError as exc:
                blocking_reasons.append(f"Lecture source configuration impossible '{origin}' : {exc}")
                continue
            if not expected_sha or not hmac.compare_digest(actual_sha, expected_sha):
                blocking_reasons.append(f"Empreinte SHA-256 invalide pour la configuration sauvegardée '{origin}'.")
                continue
            config_items.append(dict(entry))

    safe = len(blocking_reasons) == 0
    return {
        "safe": safe,
        "can_execute": safe,
        "blocking_reasons": blocking_reasons,
        "warnings": warnings,
        "version_availability": version_availability,
        "apt_simulation": apt_sim,
        "config_plan": {
            "enabled": restore_configs,
            "count": len(config_items),
            "items": config_items,
            "backup_current_required": any(item.get("exists_now") for item in config_items),
        },
    }


# ---------------------------------------------------------------------------
# Phase 4 : Exécution confirmée
# ---------------------------------------------------------------------------

def _backup_and_restore_configs(
    config_items: list[dict[str, Any]],
    snapshot_id: str,
    *,
    backup_dir: Path | None = None,
) -> dict[str, Any]:
    """Sauvegarde atomiquement les configs actuelles puis restaure les fichiers validés."""
    if not config_items:
        return {"status": "NOTHING_TO_DO", "backup_dir": None, "restored": [], "backed_up": [], "errors": []}

    root_backup = backup_dir if backup_dir is not None else (get_snapshot_dir() / "restore-backups")
    ts_tag = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    run_backup_dir = root_backup / f"{ts_tag}-{snapshot_id}"
    backed_up: list[dict[str, Any]] = []
    restored: list[str] = []
    errors: list[str] = []

    # 1. Sauvegarde préalable obligatoire de tout fichier existant avant écrasement
    need_backup = [it for it in config_items if it.get("exists_now")]
    if need_backup:
        try:
            run_backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            for idx, item in enumerate(need_backup, start=1):
                target = Path(item["origin_path"])
                if target.is_symlink() or not target.is_file():
                    raise RuntimeError(f"Cible actuelle modifiée en lien/non-régulier : {target}")
                data = target.read_bytes()
                bname = f"{idx:04d}.bak"
                _atomic_write_bytes(run_backup_dir / bname, data, mode=0o600)
                backed_up.append({
                    "origin_path": str(target),
                    "backup_file": bname,
                    "sha256": _sha256_bytes(data),
                    "size_bytes": len(data),
                })
            _atomic_write_bytes(
                run_backup_dir / "backup_manifest.json",
                json.dumps(
                    {"created_at": _utc_now_iso(), "snapshot_id": snapshot_id, "files": backed_up},
                    indent=2,
                    ensure_ascii=False,
                ).encode("utf-8"),
                mode=0o600,
            )
        except Exception as exc:
            return {
                "status": "BACKUP_FAILED",
                "backup_dir": str(run_backup_dir),
                "restored": [],
                "backed_up": backed_up,
                "errors": [f"Échec de sauvegarde préalable des configurations actuelles (restauration annulée) : {exc}"],
            }

    # 2. Restauration atomique fichier par fichier
    for item in config_items:
        origin = str(item["origin_path"])
        target = Path(origin)
        src = Path(item["snapshot_file"])
        expected_sha = str(item["snapshot_sha256"])
        try:
            forbidden = _is_forbidden_config_path(origin, target)
            if forbidden:
                errors.append(f"Refus secret pour '{origin}' : {forbidden}")
                continue
            if target.is_symlink():
                errors.append(f"Refus lien symbolique pour '{origin}'.")
                continue
            data = src.read_bytes()
            if not hmac.compare_digest(_sha256_bytes(data), expected_sha):
                errors.append(f"SHA-256 altéré pour '{origin}'.")
                continue
            mode_str = item.get("mode")
            try:
                mode_int = int(str(mode_str), 8) if mode_str else 0o644
            except ValueError:
                mode_int = 0o644
            _atomic_write_bytes(target, data, mode=mode_int)
            restored.append(origin)
        except Exception as exc:
            errors.append(f"Échec restauration config '{origin}' : {exc}")

    if errors and not restored:
        status = "FAILED"
    elif errors:
        status = "PARTIAL_ERROR"
    else:
        status = "RESTORED"
    return {
        "status": status,
        "backup_dir": str(run_backup_dir) if need_backup else None,
        "restored": restored,
        "backed_up": backed_up,
        "errors": errors,
    }


def execute_restore(
    packages: list[str],
    dry_run: bool = True,
    protected_packages: list[str] | None = None,
) -> dict[str, Any]:
    """Exécute la réinstallation des paquets (ou simulation si dry_run)."""
    if protected_packages is None:
        protected_packages = _load_protected_packages()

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
            env=_SANITIZED_ENV,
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


def execute_controlled_restore(
    analysis: dict[str, Any],
    diff: dict[str, Any],
    validation: dict[str, Any],
    *,
    dry_run: bool = True,
    confirm: bool = False,
    restore_configs: bool = False,
    backup_dir: Path | None = None,
    snapshot_dir: Path | None = None,
    protected_packages: list[str] | None = None,
) -> dict[str, Any]:
    """Phase 4 : exécute (après simulation + confirmation) la restauration partielle contrôlée."""
    logger = get_logger()
    snap_id = analysis.get("snapshot_id") or ""
    packages = list(diff["packages"]["missing_to_reinstall"])
    config_items = list((validation.get("config_plan") or {}).get("items") or []) if restore_configs else []

    if not validation.get("safe"):
        reason = "; ".join(validation.get("blocking_reasons") or ["Validation non sûre"])
        logger.warning("Restauration refusée pour %s : %s", snap_id, reason)
        return {
            "status": "BLOCKED",
            "dry_run": dry_run,
            "packages": packages,
            "count": len(packages),
            "reason": reason,
            "simulation": (validation.get("apt_simulation") or {}).get("raw_output", ""),
            "config_result": None,
            "restoration_scope": "none",
            "full_system_restore_capable": False,
        }

    if dry_run:
        return {
            "status": "DRY_RUN_OK",
            "dry_run": True,
            "packages": packages,
            "count": len(packages),
            "reason": (
                f"Simulation OK : {len(packages)} paquet(s) seraient réinstallés"
                + (f", {len(config_items)} configuration(s) seraient restaurées (avec sauvegarde préalable)" if config_items else "")
            ),
            "simulation": (validation.get("apt_simulation") or {}).get("raw_output", ""),
            "config_result": {"status": "DRY_RUN", "count": len(config_items), "restored": [], "backed_up": [], "errors": []},
            "restoration_scope": "packages_and_selected_configs" if config_items else "packages_only",
            "full_system_restore_capable": False,
        }

    if not confirm:
        return {
            "status": "CONFIRMATION_REQUIRED",
            "dry_run": False,
            "packages": packages,
            "count": len(packages),
            "reason": "Confirmation explicite requise (--confirm) pour appliquer la restauration.",
            "simulation": (validation.get("apt_simulation") or {}).get("raw_output", ""),
            "config_result": None,
            "restoration_scope": "none",
            "full_system_restore_capable": False,
        }

    # Re-vérification d'intégrité immédiatement avant écriture réelle
    recheck = verify_snapshot(snap_id, snapshot_dir=snapshot_dir)
    if not recheck["valid"]:
        status_code = "CORRUPTED_SNAPSHOT" if recheck["status"] == STATE_CORRUPTED else "INVALID_SNAPSHOT"
        reason = f"Re-vérification pré-exécution échouée ({recheck['status']})"
        logger.error("Restauration annulée pour %s : %s", snap_id, reason)
        return {
            "status": status_code,
            "dry_run": False,
            "packages": packages,
            "count": len(packages),
            "reason": reason,
            "simulation": "",
            "config_result": None,
            "restoration_scope": "none",
            "full_system_restore_capable": False,
        }

    logger.info(
        "Démarrage RESTAURATION CONTRÔLÉE snapshot=%s — %d paquet(s), %d config(s)",
        snap_id,
        len(packages),
        len(config_items),
    )

    pkg_result = execute_restore(packages, dry_run=False, protected_packages=protected_packages)
    config_result: dict[str, Any] | None = None
    if restore_configs and config_items and pkg_result["status"] in ("RESTORED", "NOTHING_TO_DO"):
        config_result = _backup_and_restore_configs(config_items, snap_id, backup_dir=backup_dir)
    elif restore_configs and config_items:
        config_result = {
            "status": "SKIPPED_AFTER_APT_FAILURE",
            "backup_dir": None,
            "restored": [],
            "backed_up": [],
            "errors": ["Restauration des configurations annulée suite à l'échec APT."],
        }

    if pkg_result["status"] in ("RESTORED", "NOTHING_TO_DO"):
        if config_result is None or config_result["status"] in ("RESTORED", "NOTHING_TO_DO"):
            final_status = pkg_result["status"] if (not config_result or not config_result["restored"]) else "RESTORED"
        elif config_result["status"] == "PARTIAL_ERROR":
            final_status = "PARTIAL_ERROR"
        else:
            final_status = "FAILED"
    else:
        final_status = pkg_result["status"]

    scope = (
        "packages_and_selected_configs"
        if (config_result and config_result.get("restored"))
        else "packages_only"
    )
    if final_status == "RESTORED":
        if scope == "packages_and_selected_configs":
            reason = (
                f"Restauration partielle terminée : {len(packages)} paquet(s) et "
                f"{len(config_result['restored'])} configuration(s) restaurés "
                "(ne constitue pas une restauration intégrale du système)."
            )
        else:
            reason = (
                f"Restauration partielle terminée : {len(packages)} paquet(s) réinstallés "
                "(seules les listes de paquets ont été restaurées)."
            )
    elif final_status == "NOTHING_TO_DO":
        reason = "Aucun paquet ni aucune configuration à restaurer."
    else:
        extra = "; ".join(config_result.get("errors") or []) if config_result else ""
        reason = f"{pkg_result['reason']}" + (f" | {extra}" if extra else "")

    logger.info("Fin RESTAURATION CONTRÔLÉE snapshot=%s statut=%s portée=%s", snap_id, final_status, scope)
    try:
        record_run({
            "mode": "RESTORE",
            "status": final_status,
            "snapshot_id": snap_id,
            "restoration_scope": scope,
            "full_system_restore_capable": False,
            "selected_count": len(packages) + len(config_items),
            "restored_packages_count": len(packages) if pkg_result["status"] == "RESTORED" else 0,
            "restored_configs_count": len(config_result["restored"]) if config_result else 0,
            "config_backup_dir": config_result.get("backup_dir") if config_result else None,
            "error_count": 0 if final_status in ("RESTORED", "NOTHING_TO_DO") else 1,
            "reason": reason,
        })
    except OSError as exc:
        logger.warning("Impossible d'écrire l'historique de restauration : %s", exc)

    return {
        "status": final_status,
        "dry_run": False,
        "packages": packages,
        "count": len(packages),
        "reason": reason,
        "simulation": pkg_result.get("simulation", ""),
        "config_result": config_result,
        "restoration_scope": scope,
        "full_system_restore_capable": False,
    }


def run_controlled_restore(
    timestamp: str | None = None,
    snapshot_dir: Path | None = None,
    *,
    dry_run: bool = True,
    confirm: bool = False,
    rules_path: Path | None = None,
    allow_expired: bool = False,
    check_versions: bool = True,
    restore_configs: bool = False,
    backup_dir: Path | None = None,
    apt_root: Path | None = None,
) -> dict[str, Any]:
    """Orchestre les 4 phases de la restauration contrôlée (simulation par défaut)."""
    # Phase 1
    analysis = analyze_snapshot(
        timestamp=timestamp,
        snapshot_dir=snapshot_dir,
        allow_expired=allow_expired,
    )
    if not analysis["ok"]:
        return {
            "status": analysis["status"],
            "dry_run": dry_run,
            "packages": [],
            "count": 0,
            "reason": analysis["reason"],
            "simulation": "",
            "snapshot_timestamp": analysis.get("snapshot_timestamp"),
            "snapshot_id": analysis.get("snapshot_id"),
            "snapshot_version": analysis.get("snapshot_version", "unknown"),
            "schema_version": analysis.get("schema_version"),
            "integrity_status": analysis.get("integrity_status"),
            "full_system_restore_capable": False,
            "restoration_scope": "none",
            "verification": analysis.get("verification"),
            "warnings": analysis.get("warnings") or [],
            "unrestorable_items": list(_BASE_UNRESTORABLE_ELEMENTS),
            "phases": {
                "analysis": {"ok": False, "status": analysis["status"], "reason": analysis["reason"]},
                "diff": None,
                "simulation": None,
                "execution": None,
            },
        }

    protected = _load_protected_packages(rules_path)
    # Phase 2
    try:
        diff = compute_controlled_diff(
            analysis,
            protected_packages=protected,
            apt_root=apt_root,
        )
    except (RuntimeError, OSError) as exc:
        return {
            "status": "ERROR",
            "dry_run": dry_run,
            "packages": [],
            "count": 0,
            "reason": str(exc),
            "simulation": "",
            "snapshot_timestamp": analysis["snapshot_id"],
            "snapshot_id": analysis["snapshot_id"],
            "snapshot_version": analysis.get("snapshot_version", "unknown"),
            "schema_version": analysis.get("schema_version"),
            "integrity_status": analysis.get("integrity_status"),
            "full_system_restore_capable": False,
            "restoration_scope": "none",
            "verification": analysis.get("verification"),
            "warnings": analysis.get("warnings") or [],
            "phases": {
                "analysis": {"ok": True, "status": analysis["status"]},
                "diff": {"ok": False, "error": str(exc)},
                "simulation": None,
                "execution": None,
            },
        }

    # Phase 3
    validation = simulate_and_validate_restore(
        analysis,
        diff,
        protected_packages=protected,
        check_versions=check_versions,
        restore_configs=restore_configs,
    )

    # Phase 4
    exec_res = execute_controlled_restore(
        analysis,
        diff,
        validation,
        dry_run=dry_run,
        confirm=confirm,
        restore_configs=restore_configs,
        backup_dir=backup_dir,
        snapshot_dir=snapshot_dir,
        protected_packages=protected,
    )

    result: dict[str, Any] = {
        **exec_res,
        "snapshot_timestamp": analysis["snapshot_id"],
        "snapshot_id": analysis["snapshot_id"],
        "snapshot_version": analysis.get("snapshot_version", "unknown"),
        "schema_version": analysis.get("schema_version"),
        "integrity_status": analysis.get("integrity_status"),
        "full_system_restore_capable": False,
        "verification": analysis.get("verification"),
        "warnings": validation.get("warnings") or [],
        "unrestorable_items": diff["unrestorable_items"],
        "phases": {
            "analysis": {
                "ok": True,
                "status": analysis["status"],
                "snapshot_id": analysis["snapshot_id"],
                "integrity_status": analysis["integrity_status"],
            },
            "diff": diff,
            "simulation": validation,
            "execution": {
                "status": exec_res["status"],
                "dry_run": exec_res["dry_run"],
                "restoration_scope": exec_res.get("restoration_scope"),
                "config_result": exec_res.get("config_result"),
            },
        },
    }
    return result


def restore_from_snapshot(
    timestamp: str | None = None,
    snapshot_dir: Path | None = None,
    dry_run: bool = True,
    rules_path: Path | None = None,
    allow_expired: bool = False,
) -> dict[str, Any]:
    """Point d'entrée rétrocompatible vers la restauration contrôlée en 4 phases.

    Note : `restore_from_snapshot(..., dry_run=False)` conserve le contrat existant
    d'appel privilégié (confirmation déjà vérifiée par l'appelant CLI/IPC).
    """
    return run_controlled_restore(
        timestamp=timestamp,
        snapshot_dir=snapshot_dir,
        dry_run=dry_run,
        confirm=not dry_run,
        rules_path=rules_path,
        allow_expired=allow_expired,
        check_versions=False,
        restore_configs=False,
    )
