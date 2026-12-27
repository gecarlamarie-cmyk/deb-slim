"""Sous-module diagnostic : noyau actif, noyaux installés et redémarrage requis."""

from __future__ import annotations

import platform
import re
import time
from pathlib import Path

from deb_slim.diagnostics.exec_utils import run_readonly_command
from deb_slim.diagnostics.models import (
    CheckStatus,
    DiagnosticCheck,
    RemediationInfo,
    RemediationKind,
    Severity,
    SubmoduleReport,
    make_check,
    make_incomplete_check,
    summarize_module,
)

MODULE = "kernel"
_MAX_IMAGES = 32
_IMG_VERSION_RE = re.compile(r"^linux-image-(\d+\.\d+\.\d+[^\s]*)$")


def _version_sort_key(text: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", text)]
    return tuple(nums)


def run_kernel_diagnostics(*, timeout: float = 5.0) -> SubmoduleReport:
    start = time.monotonic()
    running_rel = platform.release()
    checks: list[DiagnosticCheck] = [
        make_check(
            check_id="kernel.running",
            module=MODULE,
            title="Noyau actif",
            description="Version et architecture du noyau Linux actuellement en cours d'exécution.",
            status=CheckStatus.OK,
            severity=Severity.INFO,
            metrics={
                "release": running_rel,
                "version": platform.version(),
                "arch": platform.machine(),
            },
            explanation=f"Noyau actif : {running_rel} ({platform.machine()}).",
            recommendation="Ce noyau ne sera jamais supprimé par deb-slim.",
            remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
            source="platform.release",
            duration_ms=0,
        )
    ]

    # kernel.installed_images
    res = run_readonly_command(
        ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\n", "linux-image-*", "linux-headers-*"],
        timeout=min(timeout, 5.0),
    )
    images: list[dict[str, object]] = []
    headers_count = 0
    if not res.ok:
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        checks.append(make_incomplete_check(
            check_id="kernel.installed_images", module=MODULE, title="Noyaux installés",
            description="Inventaire des paquets linux-image-* et linux-headers-* installés.",
            status=st, source="dpkg-query", error_detail=res.error or "Indisponible", duration_ms=res.duration_ms,
        ))
    else:
        for line in res.stdout.splitlines():
            cols = line.split("\t")
            if len(cols) != 3 or cols[2].strip() != "install ok installed":
                continue
            pkg, ver = cols[0].strip(), cols[1].strip()
            if pkg.startswith("linux-headers-"):
                headers_count += 1
                continue
            if _IMG_VERSION_RE.match(pkg):
                images.append({
                    "package": pkg,
                    "version": ver,
                    "is_running": pkg == f"linux-image-{running_rel}",
                })
        images.sort(key=lambda it: _version_sort_key(str(it["package"])), reverse=True)
        removable_candidates = max(0, len(images) - 2)
        if len(images) >= 5:
            k_status, k_sev = CheckStatus.WARNING, Severity.WARNING
            k_expl = f"{len(images)} images noyau installées ({removable_candidates} ancien(s) candidat(s) au nettoyage)."
        elif len(images) >= 3:
            k_status, k_sev = CheckStatus.OK, Severity.INFO
            k_expl = f"{len(images)} images noyau installées ({removable_candidates} ancien(s) candidat(s))."
        else:
            k_status, k_sev = CheckStatus.OK, Severity.INFO
            k_expl = f"{len(images)} image(s) noyau installée(s)."
        checks.append(make_check(
            check_id="kernel.installed_images",
            module=MODULE,
            title="Noyaux installés",
            description="Inventaire des noyaux et en-têtes Linux installés.",
            status=k_status,
            severity=k_sev,
            metrics={
                "images": images[:_MAX_IMAGES],
                "images_count": len(images),
                "headers_count": headers_count,
                "removable_candidates_count": removable_candidates,
            },
            explanation=k_expl,
            recommendation="La règle deb-slim dédiée conserve toujours le noyau actif et au moins un noyau de secours.",
            remediation=RemediationInfo(
                possible=removable_candidates > 0,
                kind=RemediationKind.DEB_SLIM_RULE if removable_candidates > 0 else RemediationKind.NONE,
                reference="old-kernels" if removable_candidates > 0 else None,
            ),
            source="dpkg-query linux-image-*",
            duration_ms=res.duration_ms,
            truncated=res.truncated or len(images) > _MAX_IMAGES,
        ))

    # kernel.reboot_required
    flag_present = Path("/run/reboot-required").exists() or Path("/var/run/reboot-required").exists()
    latest_pkg = str(images[0]["package"]) if images else None
    newer_installed = bool(latest_pkg and latest_pkg != f"linux-image-{running_rel}" and _version_sort_key(latest_pkg) > _version_sort_key(running_rel))
    reboot_needed = flag_present or newer_installed
    checks.append(make_check(
        check_id="kernel.reboot_required",
        module=MODULE,
        title="Redémarrage requis",
        description="Vérifie si un noyau plus récent est installé ou si reboot-required est présent.",
        status=CheckStatus.WARNING if reboot_needed else CheckStatus.OK,
        severity=Severity.WARNING if reboot_needed else Severity.INFO,
        metrics={
            "reboot_required": reboot_needed,
            "running_release": running_rel,
            "latest_installed_package": latest_pkg,
            "flag_file_present": flag_present,
        },
        explanation=(
            "Un redémarrage est recommandé pour activer le noyau ou les correctifs récemment installés."
            if reboot_needed else "Aucun redémarrage requis détecté."
        ),
        recommendation="Planifiez un redémarrage propre de la VM." if reboot_needed else "Aucune action requise.",
        remediation=RemediationInfo(
            possible=reboot_needed,
            kind=RemediationKind.MANUAL if reboot_needed else RemediationKind.NONE,
            requires_reboot=reboot_needed,
        ),
        source="/run/reboot-required + dpkg-query",
        duration_ms=0,
    ))

    # kernel.modules_present
    modules_dir = Path("/lib/modules") / running_rel
    initrd_path = Path("/boot") / f"initrd.img-{running_rel}"
    vmlinuz_path = Path("/boot") / f"vmlinuz-{running_rel}"
    mod_ok = modules_dir.is_dir()
    initrd_ok = initrd_path.is_file()
    vmlinuz_ok = vmlinuz_path.is_file()
    all_ok = mod_ok and initrd_ok and vmlinuz_ok
    checks.append(make_check(
        check_id="kernel.modules_present",
        module=MODULE,
        title="Intégrité de base du noyau actif",
        description="Vérifie la présence de /lib/modules/<release>, vmlinuz et initrd.img.",
        status=CheckStatus.OK if all_ok else CheckStatus.WARNING,
        severity=Severity.INFO if all_ok else Severity.CRITICAL,
        metrics={
            "modules_dir_exists": mod_ok,
            "initrd_exists": initrd_ok,
            "vmlinuz_exists": vmlinuz_ok,
        },
        explanation=(
            "Les modules, l'image noyau et l'initrd du noyau actif sont présents."
            if all_ok else "Un ou plusieurs fichiers essentiels du noyau actif sont absents (ou /boot est inaccessible)."
        ),
        recommendation="Vérifiez /boot et /lib/modules avant tout redémarrage." if not all_ok else "Aucune action requise.",
        remediation=RemediationInfo(possible=not all_ok, kind=RemediationKind.MANUAL if not all_ok else RemediationKind.NONE),
        source="/lib/modules + /boot",
        duration_ms=0,
    ))

    return summarize_module(MODULE, checks, duration_ms=int((time.monotonic() - start) * 1000))
