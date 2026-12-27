"""Détecteurs en lecture seule pour le moteur de recommandations L3.2.

Implémente les détecteurs conçus en L3.1 (§6.1, §6.2, §6.4, §6.6) :
- `detect_app_caches` : caches utilisateurs et détection de processus actifs (`/proc/*/comm`).
- `detect_old_kernels` : noyaux + en-têtes/modules compagnons (`dpkg --compare-versions`).
- `detect_duplicate_installers` : vérification `/opt` et `dpkg`, empreinte SHA-256, âge minimal.
- `detect_large_directories` : classification stricte `PROTÉGÉ` / `NETTOYABLE` / `NEUTRE`.

Aucun appel shell arbitraire (`shell=False`), aucun suivi de lien symbolique.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

from deb_slim.analysis.models import (
    DetectorResult,
    format_bytes_binary,
    utc_now_iso,
)
from deb_slim.analysis.size_estimator import (
    detect_mount_point,
    expand_glob_safe,
    measure_paths_disk_usage,
)
from deb_slim.rules_engine import (
    DEFAULT_PROTECTED_PATHS,
    classify_path_status,
    compare_debian_versions,
    is_path_protected,
    select_kernels_to_remove,
)

_MAX_HASH_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
_DEFAULT_MIN_DUPLICATE_AGE_SECONDS = 86_400.0  # 24 h
_KERNEL_PKG_RE = re.compile(r"^(linux-(?:image|headers|modules))-([0-9][^\s]*)$")

_PROCESS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "brave": ("brave", "brave-browser"),
    "firefox": ("firefox", "firefox-esr", "thunderbird"),
    "chromium": ("chromium", "chrome"),
}


def detect_running_process_names(*, proc_root: str | Path = "/proc") -> set[str]:
    """Lit uniquement `/proc/<pid>/comm` (jamais `environ` ni `cmdline`)."""
    names: set[str] = set()
    root = Path(proc_root)
    if not root.is_dir():
        return names
    try:
        entries = os.scandir(root)
    except OSError:
        return names
    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            comm_path = Path(entry.path) / "comm"
            try:
                comm = comm_path.read_text(encoding="utf-8", errors="ignore").strip().lower()
            except OSError:
                continue
            if comm:
                names.add(comm)
    return names


def is_app_process_running(app_hint: str, running_names: set[str] | None = None) -> bool:
    """Indique si un processus correspondant à `app_hint` est actif."""
    if not app_hint:
        return False
    names = running_names if running_names is not None else detect_running_process_names()
    key = app_hint.strip().lower()
    keywords = _PROCESS_KEYWORDS.get(key, (key,))
    return any(any(kw in proc for kw in keywords) for proc in names)


def classify_cache_kind(rule_id: str, path_str: str) -> str:
    """Classe la nature d'un cache utilisateur pour adapter le risque."""
    low_id = rule_id.lower()
    low_path = path_str.lower()
    if "trash" in low_id or "/.local/share/trash" in low_path:
        return "IRREVERSIBLE_TRASH"
    if "vibehistory" in low_path or "vibe-history" in low_id:
        return "USER_HISTORY"
    if "playwright" in low_id or "ms-playwright" in low_path:
        return "HEAVY_REGENERABLE"
    return "REGENERABLE"


def detect_app_caches(
    cache_rules: list[dict[str, Any]],
    *,
    protected_paths: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_PATHS,
    running_procs: set[str] | None = None,
) -> DetectorResult:
    """Analyse les cibles de caches utilisateurs sans jamais toucher aux chemins protégés."""
    start = time.monotonic()
    collected_at = utc_now_iso()
    procs = running_procs if running_procs is not None else detect_running_process_names()
    findings: list[dict[str, Any]] = []
    warnings: list[str] = []
    truncated = False

    for rule in cache_rules:
        rid = str(rule.get("id") or "")
        pattern = str(rule.get("target") or "")
        if not pattern:
            continue
        prot, prot_reason = is_path_protected(pattern, protected_paths)
        if prot:
            findings.append({
                "rule_id": rid,
                "pattern": pattern,
                "matches": [],
                "status": "PROTECTED",
                "reason": prot_reason,
                "disk_usage_bytes": 0,
                "apparent_bytes": 0,
                "kind": "PROTECTED",
                "process_running": False,
            })
            continue

        matches = expand_glob_safe(pattern)
        safe_matches: list[str] = []
        for match in matches:
            m_prot, _ = is_path_protected(match, protected_paths)
            if not m_prot:
                safe_matches.append(match)
        if not safe_matches:
            continue

        detail = measure_paths_disk_usage(safe_matches)
        if detail.truncated:
            truncated = True

        kind = classify_cache_kind(rid, pattern)
        app_hint = ""
        for cond in rule.get("protection_conditions") or []:
            if isinstance(cond, str) and cond.startswith("warn_if_process_running:"):
                app_hint = cond.split(":", 1)[1].strip()
                break
        active = is_app_process_running(app_hint, procs) if app_hint else False
        if active:
            warnings.append(
                f"Application '{app_hint}' en cours d'exécution : fermez-la avant de vider {rid}."
            )

        findings.append({
            "rule_id": rid,
            "pattern": pattern,
            "matches": safe_matches,
            "status": "FOUND",
            "disk_usage_bytes": detail.disk_usage_bytes,
            "apparent_bytes": detail.apparent_bytes,
            "size_human": format_bytes_binary(detail.disk_usage_bytes),
            "item_count": detail.item_count,
            "kind": kind,
            "process_running": active,
            "process_name": app_hint or None,
        })

    return DetectorResult(
        detector_id="cache_detector",
        status="PARTIAL" if truncated else "OK",
        collected_at=collected_at,
        duration_ms=int((time.monotonic() - start) * 1000),
        findings=findings,
        warnings=warnings,
        metadata={"matched_rules": sum(1 for f in findings if f.get("status") == "FOUND")},
        truncated=truncated,
    )


def _query_kernel_packages(*, timeout: float = 10.0) -> list[dict[str, Any]] | None:
    """Interroge `dpkg-query` pour lister images, en-têtes et modules noyau."""
    try:
        proc = subprocess.run(
            [
                "dpkg-query",
                "-W",
                "-f=${Package}\t${Version}\t${Installed-Size}\t${Status}\n",
                "linux-image-*",
                "linux-headers-*",
                "linux-modules-*",
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 and not proc.stdout.strip():
        return None

    rows: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) < 4 or "install ok installed" not in cols[3]:
            continue
        pkg, ver, size_kib = cols[0].strip(), cols[1].strip(), cols[2].strip()
        try:
            size_bytes = max(0, int(size_kib)) * 1024
        except ValueError:
            size_bytes = 0
        rows.append({"package": pkg, "version": ver, "installed_size_bytes": size_bytes})
    return rows


def detect_old_kernels(
    *,
    current_release: str | None = None,
    keep_current: bool = True,
    keep_one_backup: bool = True,
    diagnostic_report: dict[str, Any] | None = None,
    boot_path: str | Path = "/boot",
) -> DetectorResult:
    """Analyse complète des anciens noyaux et de leurs paquets compagnons."""
    start = time.monotonic()
    collected_at = utc_now_iso()
    running = (current_release if current_release is not None else platform.release()).strip()
    warnings: list[str] = []

    if not running or running == "unknown":
        return DetectorResult(
            detector_id="kernel_detector",
            status="SKIPPED",
            collected_at=collected_at,
            duration_ms=int((time.monotonic() - start) * 1000),
            warnings=["Impossible d'identifier le noyau en cours d'exécution (uname -r) : suppression bloquée."],
            metadata={"safe_to_prune": False, "running_kernel": running},
        )

    rows = _query_kernel_packages()
    if rows is None:
        return DetectorResult(
            detector_id="kernel_detector",
            status="FAILED",
            collected_at=collected_at,
            duration_ms=int((time.monotonic() - start) * 1000),
            warnings=["dpkg-query indisponible pour inventorier les noyaux."],
            metadata={"safe_to_prune": False, "running_kernel": running},
        )

    images_map: dict[str, dict[str, Any]] = {}
    companions_by_ver: dict[str, list[dict[str, Any]]] = {}
    meta_packages: list[str] = []

    for row in rows:
        pkg = str(row["package"])
        m = _KERNEL_PKG_RE.match(pkg)
        if not m:
            if pkg.startswith("linux-image-"):
                meta_packages.append(pkg)
            continue
        kind, raw_ver = m.group(1), m.group(2)
        base_ver = raw_ver[: -len("-unsigned")] if raw_ver.endswith("-unsigned") else raw_ver
        if kind == "linux-image":
            images_map[pkg] = {**row, "base_version": base_ver}
        else:
            companions_by_ver.setdefault(base_ver, []).append(row)

    installed_images = list(images_map.keys())
    if len(installed_images) <= (2 if (keep_current and keep_one_backup) else 1):
        return DetectorResult(
            detector_id="kernel_detector",
            status="SKIPPED",
            collected_at=collected_at,
            duration_ms=int((time.monotonic() - start) * 1000),
            warnings=[
                f"Seulement {len(installed_images)} noyau(x) installé(s) : aucun ancien noyau à supprimer."
            ],
            metadata={
                "safe_to_prune": False,
                "running_kernel": running,
                "installed_images": installed_images,
                "kept": installed_images,
                "removable": [],
                "meta_packages": meta_packages,
                "reclaimable_bytes": 0,
            },
        )

    plan = select_kernels_to_remove(
        installed_images,
        current_release=running,
        keep_current=keep_current,
        keep_one_backup=keep_one_backup,
    )
    kept_vers = {images_map[p]["base_version"] for p in plan["kept"] if p in images_map}

    removable_packages: list[str] = []
    removable_bytes = 0
    findings: list[dict[str, Any]] = []
    for img in plan["removable"]:
        info = images_map[img]
        ver = str(info["base_version"])
        pkgs_for_ver = [img]
        ver_bytes = int(info["installed_size_bytes"])
        if ver not in kept_vers:
            for comp in companions_by_ver.get(ver, []):
                pkgs_for_ver.append(str(comp["package"]))
                ver_bytes += int(comp["installed_size_bytes"])
        removable_packages.extend(pkgs_for_ver)
        removable_bytes += ver_bytes
        findings.append({
            "image": img,
            "version": ver,
            "packages": pkgs_for_ver,
            "installed_size_bytes": ver_bytes,
            "installed_size_human": format_bytes_binary(ver_bytes),
        })

    # Détection de redémarrage requis (depuis diagnostic L2 ou comparaison version)
    reboot_required = False
    if isinstance(diagnostic_report, dict):
        for mod in diagnostic_report.get("modules") or []:
            if isinstance(mod, dict) and mod.get("module") == "kernel":
                for chk in mod.get("checks") or []:
                    if isinstance(chk, dict) and chk.get("id") == "kernel.reboot_required":
                        metrics = chk.get("metrics") or {}
                        if isinstance(metrics.get("reboot_required"), bool):
                            reboot_required = bool(metrics["reboot_required"])
    if not reboot_required and plan["kept"]:
        for img in plan["kept"]:
            kver = str(images_map.get(img, {}).get("base_version", ""))
            if kver and compare_debian_versions(kver, running) > 0:
                reboot_required = True
                break
    if reboot_required:
        warnings.append(
            "Un noyau plus récent que le noyau actif est installé : planifiez un redémarrage."
        )

    boot_free_bytes: int | None = None
    boot_mount = detect_mount_point(boot_path)
    try:
        if Path(boot_path).exists():
            boot_free_bytes = shutil.disk_usage(boot_path).free
    except OSError:
        boot_free_bytes = None

    return DetectorResult(
        detector_id="kernel_detector",
        status="OK",
        collected_at=collected_at,
        duration_ms=int((time.monotonic() - start) * 1000),
        findings=findings,
        warnings=warnings,
        metadata={
            "safe_to_prune": bool(removable_packages),
            "running_kernel": running,
            "kept": plan["kept"],
            "removable_images": plan["removable"],
            "removable_packages": removable_packages,
            "meta_packages": meta_packages,
            "reclaimable_bytes": removable_bytes,
            "reboot_required": reboot_required,
            "boot_mount": boot_mount,
            "boot_free_bytes": boot_free_bytes,
        },
    )


def _file_sha256(path: Path, *, max_bytes: int = _MAX_HASH_BYTES) -> str | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        return None
    digest = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def _verify_opt_installation(opt_dir: str | Path) -> bool:
    """Vérifie qu'un répertoire /opt/<app> contient réellement un exécutable ou des fichiers."""
    base = Path(opt_dir)
    if not base.is_dir() or base.is_symlink():
        return False
    try:
        for entry in base.iterdir():
            if entry.is_symlink():
                continue
            if entry.is_file() and (os.access(entry, os.X_OK) or entry.name.lower().endswith(".appimage")):
                return True
            if entry.is_dir() and any(True for _ in entry.iterdir()):
                return True
    except OSError:
        return False
    return False


def _query_deb_metadata(deb_path: Path, *, timeout: float = 8.0) -> tuple[str, str] | None:
    """Extrait `(Package, Version)` d'un fichier `.deb` via `dpkg-deb -f`."""
    try:
        proc = subprocess.run(
            ["dpkg-deb", "-f", str(deb_path), "Package", "Version"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    pkg, ver = "", ""
    for line in proc.stdout.splitlines():
        if line.startswith("Package:"):
            pkg = line.split(":", 1)[1].strip()
        elif line.startswith("Version:"):
            ver = line.split(":", 1)[1].strip()
    return (pkg, ver) if pkg else None


def _query_installed_pkg_version(pkg_name: str, *, timeout: float = 5.0) -> str | None:
    try:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Status}\t${Version}", pkg_name],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or "install ok installed" not in proc.stdout:
        return None
    parts = proc.stdout.strip().split("\t", 1)
    return parts[1].strip() if len(parts) == 2 and parts[1].strip() else None


def _target_opt_from_conditions(conditions: list[str], rule_id: str) -> str | None:
    for cond in conditions:
        if isinstance(cond, str) and ":" in cond:
            prefix, val = cond.split(":", 1)
            if prefix in ("target_installed_in_opt", "target_installed_deb_or_opt"):
                return val.strip()
    low = rule_id.lower()
    if "copilot" in low:
        return "/opt/github-copilot"
    if "vibe" in low:
        return "/opt/Vibe"
    return None


def detect_duplicate_installers(
    duplicate_rules: list[dict[str, Any]],
    *,
    protected_paths: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_PATHS,
    min_age_seconds: float = _DEFAULT_MIN_DUPLICATE_AGE_SECONDS,
    now_ts: float | None = None,
) -> DetectorResult:
    """Vérifie réellement si les installateurs `.AppImage` / `.deb` sont des doublons confirmés."""
    start = time.monotonic()
    collected_at = utc_now_iso()
    current_time = now_ts if now_ts is not None else time.time()
    findings: list[dict[str, Any]] = []
    warnings: list[str] = []
    seen_hashes: dict[str, str] = {}

    for rule in duplicate_rules:
        rid = str(rule.get("id") or "")
        pattern = str(rule.get("target") or "")
        conditions = list(rule.get("protection_conditions") or [])
        if not pattern:
            continue
        opt_dir = _target_opt_from_conditions(conditions, rid)
        opt_verified = _verify_opt_installation(opt_dir) if opt_dir else False

        matches = expand_glob_safe(pattern)
        for match in matches:
            m_prot, _ = is_path_protected(match, protected_paths)
            if m_prot:
                continue
            path = Path(match)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue

            age_s = max(0.0, current_time - st.st_mtime)
            disk_bytes = int(getattr(st, "st_blocks", 0) or 0) * 512 if hasattr(st, "st_blocks") else int(st.st_size)
            sha = _file_sha256(path)
            exact_copy_of = seen_hashes.get(sha) if sha else None
            if sha and sha not in seen_hashes:
                seen_hashes[sha] = str(path)

            status = "UNVERIFIED_INSTALL"
            reason = f"Installation cible introuvable ou non vérifiée ({opt_dir or 'inconnue'})."

            if exact_copy_of:
                status = "DUPLICATE_CONFIRMED"
                reason = f"Copie binaire identique (SHA-256) à {exact_copy_of}."
            elif path.name.lower().endswith(".deb"):
                deb_meta = _query_deb_metadata(path)
                if deb_meta is not None:
                    pkg_name, deb_ver = deb_meta
                    inst_ver = _query_installed_pkg_version(pkg_name)
                    if inst_ver is not None:
                        cmp_res = compare_debian_versions(inst_ver, deb_ver) if deb_ver else 0
                        if cmp_res > 0:
                            status = "OUTDATED_INSTALLER"
                            reason = f"Paquet '{pkg_name}' déjà installé en version plus récente ({inst_ver} > {deb_ver})."
                        elif cmp_res == 0:
                            status = "DUPLICATE_CONFIRMED"
                            reason = f"Paquet '{pkg_name}' ({inst_ver}) déjà installé via dpkg."
                        else:
                            status = "NEWER_INSTALLER"
                            reason = f"Cet installateur ({deb_ver}) est plus récent que la version installée ({inst_ver})."
                    elif opt_verified:
                        status = "DUPLICATE_CONFIRMED"
                        reason = f"Application déjà présente dans {opt_dir}."
                elif opt_verified:
                    status = "DUPLICATE_CONFIRMED"
                    reason = f"Application déjà présente dans {opt_dir} (métadonnées .deb non vérifiées)."
            elif opt_verified:
                status = "DUPLICATE_CONFIRMED"
                reason = f"Application déjà installée et vérifiée dans {opt_dir}."

            if status in ("DUPLICATE_CONFIRMED", "OUTDATED_INSTALLER") and age_s < min_age_seconds:
                status = "TOO_RECENT"
                reason = (
                    f"Fichier téléchargé récemment (< {int(min_age_seconds // 3600)} h) : "
                    "conservé par précaution."
                )

            if status == "UNVERIFIED_INSTALL":
                warnings.append(f"{path.name} : {reason}")

            findings.append({
                "rule_id": rid,
                "path": str(path),
                "disk_usage_bytes": disk_bytes,
                "apparent_bytes": int(st.st_size),
                "size_human": format_bytes_binary(disk_bytes),
                "age_hours": round(age_s / 3600.0, 1),
                "sha256_prefix": sha[:12] if sha else None,
                "exact_copy_of": exact_copy_of,
                "opt_target": opt_dir,
                "opt_verified": opt_verified,
                "status": status,
                "confirmed": status in ("DUPLICATE_CONFIRMED", "OUTDATED_INSTALLER"),
                "reason": reason,
            })

    return DetectorResult(
        detector_id="duplicate_detector",
        status="OK",
        collected_at=collected_at,
        duration_ms=int((time.monotonic() - start) * 1000),
        findings=findings,
        warnings=warnings,
        metadata={
            "total_found": len(findings),
            "confirmed_count": sum(1 for f in findings if f.get("confirmed")),
        },
    )


def detect_large_directories(
    scan_result: dict[str, Any] | list[dict[str, Any]] | None,
    *,
    protected_paths: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_PATHS,
    cleanable_patterns: list[str] | tuple[str, ...] = (),
    min_size_bytes: int = 250 * 1024 * 1024,
) -> DetectorResult:
    """Classe les résultats du scanner en `PROTÉGÉ` / `NETTOYABLE` / `NEUTRE`.

    Ne propose JAMAIS automatiquement la suppression d'un dossier `NEUTRE` ou `PROTÉGÉ`.
    """
    start = time.monotonic()
    collected_at = utc_now_iso()
    findings: list[dict[str, Any]] = []
    warnings: list[str] = []

    raw_dirs: list[dict[str, Any]] = []
    if isinstance(scan_result, list):
        raw_dirs = [d for d in scan_result if isinstance(d, dict)]
    elif isinstance(scan_result, dict):
        if isinstance(scan_result.get("directories"), list):
            raw_dirs = [d for d in scan_result["directories"] if isinstance(d, dict)]
        elif isinstance(scan_result.get("tree"), dict):
            tree = scan_result["tree"]
            children = tree.get("children")
            if isinstance(children, list):
                raw_dirs = [c for c in children if isinstance(c, dict)]

    # Protections système additionnelles (toujours PROTÉGÉ dans l'analyse de gros dossiers)
    sys_protected = tuple(protected_paths) + (
        "/etc/**",
        "/boot/**",
        "/usr/**",
        "/lib/**",
        "/var/lib/dpkg/**",
        "/proc/**",
        "/sys/**",
        "/dev/**",
        "/run/**",
    )

    for entry in raw_dirs:
        path = str(entry.get("path") or "").strip()
        if not path:
            continue
        size_bytes = int(entry.get("size_bytes", 0) or 0)
        apparent_bytes = int(entry.get("apparent_bytes", size_bytes) or 0)
        status, reason = classify_path_status(path, sys_protected, cleanable_patterns)
        if status == "NEUTRE" and size_bytes >= min_size_bytes:
            warnings.append(
                f"Dossier volumineux neutre détecté ({path}, {format_bytes_binary(size_bytes)}) : "
                "inspection manuelle recommandée, aucune suppression automatique."
            )
        findings.append({
            "path": path,
            "user": entry.get("user"),
            "disk_usage_bytes": size_bytes,
            "apparent_bytes": apparent_bytes,
            "size_human": format_bytes_binary(size_bytes),
            "item_count": int(entry.get("item_count", 0) or 0),
            "classification": status,
            "reason": reason,
            "auto_selectable": False,
            "is_large": size_bytes >= min_size_bytes,
        })

    findings.sort(key=lambda item: int(item["disk_usage_bytes"]), reverse=True)
    return DetectorResult(
        detector_id="large_dir_detector",
        status="OK" if raw_dirs else "SKIPPED",
        collected_at=collected_at,
        duration_ms=int((time.monotonic() - start) * 1000),
        findings=findings,
        warnings=warnings,
        metadata={
            "scanned_count": len(findings),
            "protected_count": sum(1 for f in findings if f["classification"] == "PROTÉGÉ"),
            "cleanable_count": sum(1 for f in findings if f["classification"] == "NETTOYABLE"),
            "neutral_count": sum(1 for f in findings if f["classification"] == "NEUTRE"),
            "large_neutral_count": sum(
                1 for f in findings if f["classification"] == "NEUTRE" and f["is_large"]
            ),
        },
    )
