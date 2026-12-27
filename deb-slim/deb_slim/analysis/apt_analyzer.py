"""Analyseur APT strict en lecture seule (simulations complètes, dépendances, orphelins).

Garanties :
- Aucun appel shell arbitraire (`shell=False`, `LC_ALL=C`).
- Détecte les paquets protégés (y compris `GNOME_CRITICAL_PACKAGES` et `libmutter-*`).
- Détecte les suppressions en cascade ET les installations/mises à niveau inattendues.
- Refuse toute opération dont la simulation échoue, expire, est tronquée ou incohérente.
- Gèle les recommandations APT si le diagnostic `apt.broken_packages` signale un état cassé.
"""

from __future__ import annotations

import os
import subprocess
import time
from typing import Any

from deb_slim.analysis.models import (
    DetectorResult,
    EstimationConfidence,
    EstimationDetail,
    format_bytes_binary,
    utc_now_iso,
)
from deb_slim.analysis.size_estimator import detect_mount_point
from deb_slim.meta_detector import GNOME_CRITICAL_PACKAGES
from deb_slim.rules_engine import (
    DEFAULT_PROTECTED_PACKAGES,
    analyze_apt_remove_simulation,
    is_package_protected,
    parse_apt_simulate_details,
)


def query_installed_sizes_bytes(
    package_names: list[str],
    *,
    timeout: float = 10.0,
) -> dict[str, int] | None:
    """Retourne `{package: Installed-Size en octets}` via `dpkg-query` (KiB × 1024).

    Retourne None si `dpkg-query` est indisponible ou échoue.
    """
    unique = sorted({p.split(":")[0].strip() for p in package_names if p.strip()})
    if not unique:
        return {}
    try:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Installed-Size}\t${Status}\n", *unique],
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

    sizes: dict[str, int] = {}
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) < 3:
            continue
        pkg, size_kib_str, status = cols[0].strip(), cols[1].strip(), cols[2].strip()
        if "install ok installed" not in status:
            continue
        try:
            sizes[pkg] = max(0, int(size_kib_str)) * 1024
        except ValueError:
            sizes[pkg] = 0
    return sizes


def query_reverse_depends(
    package_name: str,
    *,
    timeout: float = 8.0,
) -> list[str]:
    """Retourne la liste des paquets installés dépendant inversement de `package_name`."""
    try:
        proc = subprocess.run(
            ["apt-cache", "rdepends", "--installed", package_name],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    rdeps: list[str] = []
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Reverse Depends:") or stripped == package_name:
            continue
        # Ignorer les dépendances faibles (|...) ou recommandations préfixées
        if stripped.startswith("|"):
            stripped = stripped[1:].strip()
        pkg = stripped.split(":")[0].strip()
        if pkg and pkg not in rdeps and " " not in pkg:
            rdeps.append(pkg)
    return rdeps


def is_package_installed(package_name: str, *, timeout: float = 5.0) -> bool | None:
    """Vérifie si un paquet est installé (`True`/`False`, ou `None` si indisponible)."""
    try:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Status}", package_name],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return False
    return "install ok installed" in proc.stdout


def extract_apt_diagnostics_flags(diagnostic_report: dict[str, Any] | None) -> dict[str, Any]:
    """Extrait les signaux APT utiles d'un rapport de diagnostic L2 (sans le dupliquer)."""
    flags: dict[str, Any] = {
        "broken_packages": [],
        "broken_count": 0,
        "residual_configs": [],
        "meta_packages": [],
        "has_gnome_meta": False,
        "dependency_health_ok": None,
        "apt_incomplete": False,
    }
    if not isinstance(diagnostic_report, dict):
        return flags

    modules = diagnostic_report.get("modules")
    if not isinstance(modules, list):
        return flags

    for mod in modules:
        if not isinstance(mod, dict) or mod.get("module") != "apt":
            continue
        for chk in mod.get("checks") or []:
            if not isinstance(chk, dict):
                continue
            cid = str(chk.get("id") or "")
            metrics = chk.get("metrics") if isinstance(chk.get("metrics"), dict) else {}
            incomplete = bool(chk.get("incomplete", False))
            if cid == "apt.broken_packages":
                if incomplete:
                    flags["apt_incomplete"] = True
                else:
                    pkgs = metrics.get("packages") or []
                    flags["broken_packages"] = list(pkgs)
                    flags["broken_count"] = int(metrics.get("broken_count", len(pkgs)) or 0)
            elif cid == "apt.residual_configs" and not incomplete:
                flags["residual_configs"] = list(metrics.get("packages") or [])
            elif cid == "apt.meta_packages" and not incomplete:
                flags["meta_packages"] = [
                    str(m.get("name")) for m in (metrics.get("installed") or []) if isinstance(m, dict) and m.get("name")
                ]
                flags["has_gnome_meta"] = bool(metrics.get("has_gnome_meta", False))
            elif cid == "apt.dependency_health":
                if incomplete:
                    flags["apt_incomplete"] = True
                else:
                    flags["dependency_health_ok"] = bool(metrics.get("ok", False))
    return flags


def simulate_apt_package_removal(
    package_name: str,
    *,
    protected_packages: list[str] | tuple[str, ...] = (*DEFAULT_PROTECTED_PACKAGES, *GNOME_CRITICAL_PACKAGES),
    replace_with: str | None = None,
    broken_apt_state: bool = False,
    timeout: float = 30.0,
) -> tuple[dict[str, Any], EstimationDetail]:
    """Simule la suppression d'un paquet APT et retourne `(simulation, estimation)`."""
    if broken_apt_state:
        sim = {
            "package": package_name,
            "status": "BLOQUÉ_APT_CASSÉ",
            "safe": False,
            "reliable": False,
            "removed": [],
            "purged": [],
            "unexpected_removals": [],
            "unexpected_installs": [],
            "conflicts": [],
            "reverse_depends": [],
            "disk_delta_bytes": None,
            "issues": ["État APT/dpkg incohérent détecté : réparez avant tout nettoyage."],
            "reason": "Gel préventif : des paquets cassés sont présents sur le système.",
        }
        est = EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="0 B",
            confidence=EstimationConfidence.UNKNOWN,
            source="apt-get remove --simulate",
            note="Simulation refusée en raison d'un état APT cassé.",
        )
        return sim, est

    allowed_installs = [replace_with] if replace_with else []
    sim = analyze_apt_remove_simulation(
        package_name,
        protected_packages=protected_packages,
        allowed_installs=allowed_installs,
        timeout=timeout,
    )
    # Vérification complémentaire de `replace_with` (ex: locales-all -> locales).
    if replace_with and sim.get("safe") and sim.get("removed"):
        repl_installed = is_package_installed(replace_with)
        if repl_installed is False:
            sim["safe"] = False
            sim["status"] = "CONDITION_NON_SATISFAITE"
            msg = (
                f"Le paquet de remplacement '{replace_with}' n'est pas installé ; "
                "installez-le d'abord ou vérifiez la connectivité APT avant de retirer ce paquet."
            )
            sim.setdefault("issues", []).append(msg)
            sim["reason"] = msg
        elif repl_installed is None:
            sim["safe"] = False
            sim["reliable"] = False
            sim["status"] = "SIMULATION_INCOMPLETE"
            msg = f"Impossible de vérifier la présence du paquet de remplacement '{replace_with}'."
            sim.setdefault("issues", []).append(msg)
            sim["reason"] = msg

    rdeps = query_reverse_depends(package_name) if sim.get("removed") or sim.get("conflicts") else []
    sim["reverse_depends"] = rdeps[:30]

    # Estimation honnête basée sur dpkg Installed-Size (ou delta APT si positif).
    if not sim.get("reliable") or not sim.get("safe"):
        est = EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="0 B",
            confidence=EstimationConfidence.UNKNOWN if not sim.get("reliable") else EstimationConfidence.SIMULATED,
            source="apt-get remove --simulate",
            note=str(sim.get("reason") or "Opération refusée par l'analyse de simulation."),
        )
        return sim, est

    removed_pkgs: list[str] = list(sim.get("removed") or [])
    if not removed_pkgs:
        est = EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="0 B",
            confidence=EstimationConfidence.SIMULATED,
            source="apt-get remove --simulate",
            note="Paquet absent : aucun espace à libérer.",
        )
        return sim, est

    sizes_map = query_installed_sizes_bytes(removed_pkgs)
    if sizes_map is not None:
        total_bytes = sum(sizes_map.get(p, 0) for p in removed_pkgs)
        sim["removed_sizes"] = {p: sizes_map.get(p, 0) for p in removed_pkgs}
        mp = detect_mount_point("/usr")
        est = EstimationDetail(
            reclaimable_bytes=total_bytes,
            disk_usage_bytes=total_bytes,
            apparent_bytes=total_bytes,
            min_bytes=total_bytes,
            max_bytes=total_bytes,
            size_human=format_bytes_binary(total_bytes),
            confidence=EstimationConfidence.SIMULATED,
            source="dpkg-query(Installed-Size) + apt-get --simulate",
            item_count=len(removed_pkgs),
            mount_breakdown={mp: total_bytes} if total_bytes > 0 else {},
            note=f"{len(removed_pkgs)} paquet(s) simulé(s) pour suppression.",
        )
        return sim, est

    delta = sim.get("disk_delta_bytes")
    if isinstance(delta, int) and delta > 0:
        mp = detect_mount_point("/usr")
        est = EstimationDetail(
            reclaimable_bytes=delta,
            disk_usage_bytes=delta,
            apparent_bytes=delta,
            min_bytes=delta,
            max_bytes=delta,
            size_human=format_bytes_binary(delta),
            confidence=EstimationConfidence.SIMULATED,
            source="apt-get --simulate",
            item_count=len(removed_pkgs),
            mount_breakdown={mp: delta},
        )
        return sim, est

    est = EstimationDetail(
        reclaimable_bytes=0,
        disk_usage_bytes=0,
        apparent_bytes=0,
        min_bytes=0,
        max_bytes=0,
        size_human="Inconnu",
        confidence=EstimationConfidence.UNKNOWN,
        source="apt-get --simulate",
        item_count=len(removed_pkgs),
        note="Impossible de déterminer Installed-Size pour les paquets simulés.",
    )
    return sim, est


def analyze_orphan_packages(
    *,
    protected_packages: list[str] | tuple[str, ...] = (*DEFAULT_PROTECTED_PACKAGES, *GNOME_CRITICAL_PACKAGES),
    residual_configs: list[str] | None = None,
    broken_apt_state: bool = False,
    timeout: float = 30.0,
) -> tuple[DetectorResult, dict[str, Any], EstimationDetail]:
    """Analyse `apt-get autoremove --simulate` sans jamais rien exécuter."""
    start = time.monotonic()
    collected_at = utc_now_iso()
    warnings: list[str] = []
    rc_list = list(residual_configs or [])

    if broken_apt_state:
        sim = {
            "package": "apt-autoremove",
            "status": "BLOQUÉ_APT_CASSÉ",
            "safe": False,
            "reliable": False,
            "removed": [],
            "purged": [],
            "unexpected_removals": [],
            "unexpected_installs": [],
            "conflicts": [],
            "issues": ["État APT cassé : autoremove gelé."],
            "reason": "Gel préventif : des paquets cassés ont été détectés.",
        }
        est = EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="0 B",
            confidence=EstimationConfidence.UNKNOWN,
            source="apt-get autoremove --simulate",
            note="Analyse refusée tant que l'état APT n'est pas réparé.",
        )
        res = DetectorResult(
            detector_id="orphan_detector",
            status="FAILED",
            collected_at=collected_at,
            duration_ms=int((time.monotonic() - start) * 1000),
            warnings=["État APT cassé détecté : autoremove bloqué."],
            metadata={"residual_configs": rc_list, "residual_configs_count": len(rc_list)},
        )
        return res, sim, est

    try:
        proc = subprocess.run(
            ["apt-get", "autoremove", "--simulate"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"},
        )
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        err_msg = f"Simulation autoremove indisponible : {exc}"
        sim = {
            "package": "apt-autoremove",
            "status": "SIMULATION_INCOMPLETE",
            "safe": False,
            "reliable": False,
            "removed": [],
            "purged": [],
            "unexpected_removals": [],
            "unexpected_installs": [],
            "conflicts": [],
            "issues": [err_msg],
            "reason": err_msg,
        }
        est = EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="Inconnu",
            confidence=EstimationConfidence.UNKNOWN,
            source="apt-get autoremove --simulate",
            note=err_msg,
        )
        res = DetectorResult(
            detector_id="orphan_detector",
            status="FAILED",
            collected_at=collected_at,
            duration_ms=int((time.monotonic() - start) * 1000),
            warnings=[err_msg],
            metadata={"residual_configs": rc_list, "residual_configs_count": len(rc_list)},
        )
        return res, sim, est

    output = f"{proc.stdout}\n{proc.stderr}".strip()
    if proc.returncode != 0:
        detail = proc.stderr.strip() or output or f"code retour {proc.returncode}"
        sim = {
            "package": "apt-autoremove",
            "status": "ERREUR_SIMULATION",
            "safe": False,
            "reliable": False,
            "removed": [],
            "purged": [],
            "unexpected_removals": [],
            "unexpected_installs": [],
            "conflicts": [],
            "issues": [detail],
            "reason": f"Échec simulation autoremove (code {proc.returncode}) : {detail}",
        }
        est = EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="Inconnu",
            confidence=EstimationConfidence.UNKNOWN,
            source="apt-get autoremove --simulate",
            note=sim["reason"],
        )
        res = DetectorResult(
            detector_id="orphan_detector",
            status="FAILED",
            collected_at=collected_at,
            duration_ms=int((time.monotonic() - start) * 1000),
            warnings=[sim["reason"]],
            metadata={"residual_configs": rc_list, "residual_configs_count": len(rc_list)},
        )
        return res, sim, est

    details = parse_apt_simulate_details(output)
    all_removals = details["all_removals"]
    unexpected_installs = details["installed_or_upgraded"]

    conflicts: list[str] = []
    for pkg in (*all_removals, *unexpected_installs):
        blocked, _ = is_package_protected(pkg, protected_packages)
        if blocked and pkg not in conflicts:
            conflicts.append(pkg)

    sizes_map = query_installed_sizes_bytes(all_removals) if all_removals else {}
    findings: list[dict[str, Any]] = []
    for pkg in all_removals:
        is_prot, prot_reason = is_package_protected(pkg, protected_packages)
        findings.append({
            "package": pkg,
            "installed_size_bytes": (sizes_map or {}).get(pkg, 0),
            "installed_size_human": format_bytes_binary((sizes_map or {}).get(pkg, 0)),
            "is_protected": is_prot,
            "protected_reason": prot_reason,
            "kind": "orphan",
        })

    if rc_list:
        warnings.append(
            f"{len(rc_list)} configuration(s) résiduelle(s) (rc) détectée(s) — affichée(s) à titre informatif uniquement."
        )

    if not details["reliable"]:
        sim = {
            "package": "apt-autoremove",
            "status": "SIMULATION_INCOMPLETE",
            "safe": False,
            "reliable": False,
            "removed": all_removals,
            "purged": details["purged"],
            "unexpected_removals": [],
            "unexpected_installs": unexpected_installs,
            "conflicts": conflicts,
            "issues": list(details["issues"]),
            "reason": "Simulation autoremove incomplète ou non fiable : " + "; ".join(details["issues"]),
        }
        status_det = "FAILED"
    elif conflicts:
        sim = {
            "package": "apt-autoremove",
            "status": "SKIPPED (protège GNOME)",
            "safe": False,
            "reliable": True,
            "removed": all_removals,
            "purged": details["purged"],
            "unexpected_removals": [],
            "unexpected_installs": unexpected_installs,
            "conflicts": conflicts,
            "issues": [f"Paquet(s) protégé(s) menacé(s) par autoremove : {', '.join(conflicts)}"],
            "reason": f"autoremove bloqué : menace {', '.join(conflicts)}",
        }
        status_det = "PARTIAL"
    elif unexpected_installs:
        sim = {
            "package": "apt-autoremove",
            "status": "CHANGEMENTS_INATTENDUS",
            "safe": False,
            "reliable": True,
            "removed": all_removals,
            "purged": details["purged"],
            "unexpected_removals": [],
            "unexpected_installs": unexpected_installs,
            "conflicts": [],
            "issues": [
                f"Installations/mises à niveau inattendues prévues par autoremove : {', '.join(unexpected_installs)}"
            ],
            "reason": (
                f"autoremove refusé : changements inattendus ({', '.join(unexpected_installs)})"
            ),
        }
        status_det = "PARTIAL"
    else:
        sim = {
            "package": "apt-autoremove",
            "status": "OK" if all_removals else "ABSENT",
            "safe": True,
            "reliable": True,
            "removed": all_removals,
            "purged": details["purged"],
            "unexpected_removals": [],
            "unexpected_installs": [],
            "conflicts": [],
            "issues": [],
            "reason": (
                f"{len(all_removals)} paquet(s) orphelin(s) simulé(s) sans impact protégé."
                if all_removals
                else "Aucun paquet orphelin détecté."
            ),
        }
        status_det = "OK"

    if sim["safe"] and sim["reliable"] and all_removals:
        if sizes_map is not None:
            total_bytes = sum(sizes_map.get(p, 0) for p in all_removals)
            mp = detect_mount_point("/usr")
            est = EstimationDetail(
                reclaimable_bytes=total_bytes,
                disk_usage_bytes=total_bytes,
                apparent_bytes=total_bytes,
                min_bytes=total_bytes,
                max_bytes=total_bytes,
                size_human=format_bytes_binary(total_bytes),
                confidence=EstimationConfidence.SIMULATED,
                source="dpkg-query(Installed-Size) + apt-get autoremove --simulate",
                item_count=len(all_removals),
                mount_breakdown={mp: total_bytes} if total_bytes > 0 else {},
                note=sim["reason"],
            )
        else:
            delta = details.get("disk_delta_bytes") or 0
            total_bytes = max(0, int(delta))
            est = EstimationDetail(
                reclaimable_bytes=total_bytes,
                disk_usage_bytes=total_bytes,
                apparent_bytes=total_bytes,
                min_bytes=total_bytes,
                max_bytes=total_bytes,
                size_human=format_bytes_binary(total_bytes),
                confidence=EstimationConfidence.SIMULATED if total_bytes > 0 else EstimationConfidence.UNKNOWN,
                source="apt-get autoremove --simulate",
                item_count=len(all_removals),
                note=sim["reason"],
            )
    else:
        est = EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="0 B",
            confidence=EstimationConfidence.SIMULATED if sim["reliable"] else EstimationConfidence.UNKNOWN,
            source="apt-get autoremove --simulate",
            note=sim["reason"],
        )

    res = DetectorResult(
        detector_id="orphan_detector",
        status=status_det,
        collected_at=collected_at,
        duration_ms=int((time.monotonic() - start) * 1000),
        findings=findings,
        warnings=warnings,
        metadata={
            "orphan_count": len(all_removals),
            "residual_configs": rc_list,
            "residual_configs_count": len(rc_list),
            "safe": sim["safe"],
            "reliable": sim["reliable"],
        },
    )
    return res, sim, est
