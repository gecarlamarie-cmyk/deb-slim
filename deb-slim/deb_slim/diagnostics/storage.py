"""Sous-module diagnostic : stockage, partitions, occupation, inodes et montages."""

from __future__ import annotations

import json
import os
import time

from deb_slim.diagnostics.exec_utils import read_text_bounded, run_readonly_command
from deb_slim.diagnostics.models import (
    CheckStatus,
    DiagnosticCheck,
    RemediationInfo,
    RemediationKind,
    Severity,
    SubmoduleReport,
    format_bytes_human,
    make_check,
    make_incomplete_check,
    summarize_module,
)

MODULE = "storage"
_MAX_MOUNTS = 64
_MAX_DEVICES = 64
_IGNORED_FSTYPES = frozenset({
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "securityfs", "cgroup", "cgroup2",
    "pstore", "bpf", "autofs", "mqueue", "hugetlbfs", "debugfs", "tracefs", "fusectl",
    "configfs", "ramfs", "efivarfs", "binfmt_misc", "nsfs", "squashfs", "overlay",
})


def _unescape_mount(raw: str) -> str:
    return raw.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def parse_mounts(text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    seen_targets: set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        device, mountpoint, fstype, options = parts[0], _unescape_mount(parts[1]), parts[2], parts[3]
        if fstype in _IGNORED_FSTYPES or mountpoint in seen_targets:
            continue
        seen_targets.add(mountpoint)
        rows.append({"device": device, "mountpoint": mountpoint, "fstype": fstype, "options": options})
    return rows


def _check_block_devices(timeout: float) -> DiagnosticCheck:
    start = time.monotonic()
    res = run_readonly_command(
        ["lsblk", "-J", "-b", "-o", "NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,MODEL,RO,RM"],
        timeout=min(timeout, 5.0),
    )
    if res.ok:
        try:
            payload = json.loads(res.stdout)
            raw_list = payload.get("blockdevices", [])
            flat: list[dict[str, object]] = []

            def _walk(items: list[dict[str, object]]) -> None:
                for it in items:
                    if len(flat) >= _MAX_DEVICES:
                        return
                    flat.append({
                        "name": it.get("name"),
                        "type": it.get("type"),
                        "size_bytes": int(it["size"]) if isinstance(it.get("size"), (int, str)) and str(it["size"]).isdigit() else 0,
                        "fstype": it.get("fstype"),
                        "mountpoint": it.get("mountpoint"),
                        "model": it.get("model"),
                        "readonly": bool(it.get("ro", False)),
                    })
                    children = it.get("children")
                    if isinstance(children, list):
                        _walk(children)

            if isinstance(raw_list, list):
                _walk(raw_list)
            return make_check(
                check_id="storage.block_devices",
                module=MODULE,
                title="Disques et partitions",
                description="Inventaire des périphériques blocs physiques et virtuels.",
                status=CheckStatus.OK,
                severity=Severity.INFO,
                metrics={"devices": flat, "count": len(flat)},
                explanation=f"{len(flat)} périphérique(s)/partition(s) bloc détecté(s).",
                recommendation="Vérifiez que les partitions non montées correspondent à votre configuration prévue.",
                remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
                source="lsblk -J -b",
                duration_ms=res.duration_ms,
                truncated=res.truncated or len(flat) >= _MAX_DEVICES,
            )
        except (ValueError, TypeError) as exc:
            return make_incomplete_check(
                check_id="storage.block_devices",
                module=MODULE,
                title="Disques et partitions",
                description="Inventaire des périphériques blocs physiques et virtuels.",
                status=CheckStatus.ERROR,
                source="lsblk -J -b",
                error_detail=f"Sortie lsblk illisible : {exc}",
                duration_ms=res.duration_ms,
            )

    if res.status == "TIMEOUT":
        return make_incomplete_check(
            check_id="storage.block_devices",
            module=MODULE,
            title="Disques et partitions",
            description="Inventaire des périphériques blocs.",
            status=CheckStatus.TIMEOUT,
            source="lsblk",
            error_detail=res.error or "Timeout lsblk",
            duration_ms=res.duration_ms,
        )

    # Fallback lecture seule /proc/partitions
    part_text, truncated, err = read_text_bounded("/proc/partitions")
    if part_text is None:
        return make_incomplete_check(
            check_id="storage.block_devices",
            module=MODULE,
            title="Disques et partitions",
            description="Inventaire des périphériques blocs.",
            status=CheckStatus.UNAVAILABLE,
            source="/proc/partitions",
            error_detail=err or res.error or "Source indisponible",
            duration_ms=int((time.monotonic() - start) * 1000),
        )
    devices: list[dict[str, object]] = []
    for line in part_text.splitlines()[2:]:
        cols = line.split()
        if len(cols) >= 4 and len(devices) < _MAX_DEVICES:
            blocks = int(cols[2]) if cols[2].isdigit() else 0
            devices.append({"name": cols[3], "type": "unknown", "size_bytes": blocks * 1024, "fstype": None, "mountpoint": None, "readonly": False})
    return make_check(
        check_id="storage.block_devices",
        module=MODULE,
        title="Disques et partitions",
        description="Inventaire des périphériques blocs (fallback /proc/partitions).",
        status=CheckStatus.OK,
        severity=Severity.INFO,
        metrics={"devices": devices, "count": len(devices)},
        explanation=f"{len(devices)} partition(s) détectée(s) via /proc/partitions (lsblk indisponible).",
        recommendation="Installez util-linux (lsblk) pour obtenir les types de systèmes de fichiers et points de montage.",
        remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
        source="/proc/partitions",
        duration_ms=int((time.monotonic() - start) * 1000),
        truncated=truncated or len(devices) >= _MAX_DEVICES,
    )


def _collect_statvfs_mounts(mounts: list[dict[str, str]]) -> tuple[list[dict[str, object]], list[dict[str, object]], bool]:
    disk_rows: list[dict[str, object]] = []
    inode_rows: list[dict[str, object]] = []
    truncated = len(mounts) > _MAX_MOUNTS
    for m in mounts[:_MAX_MOUNTS]:
        mp = m["mountpoint"]
        try:
            st = os.statvfs(mp)
        except OSError:
            continue
        total_b = st.f_blocks * st.f_frsize
        free_b = st.f_bavail * st.f_frsize
        used_b = max(0, (st.f_blocks - st.f_bfree) * st.f_frsize)
        if total_b > 0:
            pct = round((used_b / total_b) * 100.0, 1)
            disk_rows.append({
                "mountpoint": mp,
                "fstype": m["fstype"],
                "total_bytes": total_b,
                "used_bytes": used_b,
                "free_bytes": free_b,
                "used_percent": pct,
                "total_human": format_bytes_human(total_b),
                "free_human": format_bytes_human(free_b),
            })
        if st.f_files > 0:
            used_i = max(0, st.f_files - st.f_ffree)
            ipct = round((used_i / st.f_files) * 100.0, 1)
            inode_rows.append({
                "mountpoint": mp,
                "total_inodes": st.f_files,
                "free_inodes": st.f_ffree,
                "used_percent": ipct,
            })
    return disk_rows, inode_rows, truncated


def run_storage_diagnostics(*, timeout: float = 10.0) -> SubmoduleReport:
    start = time.monotonic()
    checks: list[DiagnosticCheck] = [_check_block_devices(timeout)]

    mounts_text, mounts_trunc, mounts_err = read_text_bounded("/proc/self/mounts")
    if mounts_text is None:
        for cid, title, desc in (
            ("storage.disk_usage", "Occupation disque", "Occupation espace par point de montage."),
            ("storage.inodes_usage", "Occupation des inodes", "Occupation des inodes par point de montage."),
            ("storage.mount_options", "Options de montage critiques", "Vérification des montages critiques en lecture seule."),
        ):
            checks.append(make_incomplete_check(
                check_id=cid, module=MODULE, title=title, description=desc,
                status=CheckStatus.UNAVAILABLE, source="/proc/self/mounts",
                error_detail=mounts_err or "Impossible de lire /proc/self/mounts",
            ))
        return summarize_module(MODULE, checks, duration_ms=int((time.monotonic() - start) * 1000))

    mounts = parse_mounts(mounts_text)
    disk_rows, inode_rows, list_trunc = _collect_statvfs_mounts(mounts)

    # storage.disk_usage
    max_disk = max((float(r["used_percent"]) for r in disk_rows), default=0.0)
    if max_disk >= 95.0:
        d_status, d_sev = CheckStatus.FAIL, Severity.CRITICAL
        d_expl = f"Au moins une partition atteint {max_disk:.1f}% d'occupation (saturation critique)."
    elif max_disk >= 80.0:
        d_status, d_sev = CheckStatus.WARNING, Severity.WARNING
        d_expl = f"Une partition atteint {max_disk:.1f}% d'occupation."
    else:
        d_status, d_sev = CheckStatus.OK, Severity.INFO
        d_expl = f"Occupation maximale observée : {max_disk:.1f}% sur {len(disk_rows)} partition(s)."
    checks.append(make_check(
        check_id="storage.disk_usage",
        module=MODULE,
        title="Occupation disque",
        description="Occupation espace disque sur les points de montage persistants.",
        status=d_status,
        severity=d_sev,
        metrics={"mounts": disk_rows, "max_used_percent": max_disk},
        explanation=d_expl,
        recommendation="Utilisez l'analyse d'espace et une simulation (dry-run) dans deb-slim avant tout nettoyage.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.DEB_SLIM_RULE, reference="caches_users"),
        source="/proc/self/mounts + statvfs",
        duration_ms=int((time.monotonic() - start) * 1000),
        truncated=mounts_trunc or list_trunc,
    ))

    # storage.inodes_usage
    max_inode = max((float(r["used_percent"]) for r in inode_rows), default=0.0)
    if max_inode >= 95.0:
        i_status, i_sev = CheckStatus.FAIL, Severity.CRITICAL
        i_expl = f"Saturation critique des inodes ({max_inode:.1f}%)."
    elif max_inode >= 80.0:
        i_status, i_sev = CheckStatus.WARNING, Severity.WARNING
        i_expl = f"Utilisation élevée des inodes ({max_inode:.1f}%)."
    else:
        i_status, i_sev = CheckStatus.OK, Severity.INFO
        i_expl = f"Utilisation maximale des inodes : {max_inode:.1f}%."
    checks.append(make_check(
        check_id="storage.inodes_usage",
        module=MODULE,
        title="Occupation des inodes",
        description="Pourcentage d'inodes consommés sur chaque partition persistante.",
        status=i_status,
        severity=i_sev,
        metrics={"mounts": inode_rows, "max_used_percent": max_inode},
        explanation=i_expl,
        recommendation="En cas de taux élevé, recherchez les répertoires contenant un grand nombre de petits fichiers (caches, journaux).",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.DEB_SLIM_RULE, reference="caches_users"),
        source="/proc/self/mounts + statvfs",
        duration_ms=int((time.monotonic() - start) * 1000),
        truncated=mounts_trunc or list_trunc,
    ))

    # storage.mount_options
    ro_critical: list[str] = []
    boot_pct: float | None = None
    for m in mounts:
        mp = m["mountpoint"]
        opts = set(m["options"].split(","))
        if mp in ("/", "/var", "/boot") and "ro" in opts:
            ro_critical.append(mp)
    for r in disk_rows:
        if r["mountpoint"] == "/boot":
            boot_pct = float(r["used_percent"])
    if "/" in ro_critical:
        m_status, m_sev = CheckStatus.FAIL, Severity.CRITICAL
        m_expl = "La partition racine '/' est montée en lecture seule."
    elif ro_critical or (boot_pct is not None and boot_pct >= 85.0):
        m_status, m_sev = CheckStatus.WARNING, Severity.WARNING
        m_expl = (
            f"Montage(s) critique(s) en lecture seule : {', '.join(ro_critical)}"
            if ro_critical else f"La partition /boot est occupée à {boot_pct:.1f}%."
        )
    else:
        m_status, m_sev = CheckStatus.OK, Severity.INFO
        m_expl = "Aucun point de montage critique en lecture seule involontaire."
    checks.append(make_check(
        check_id="storage.mount_options",
        module=MODULE,
        title="Options de montage critiques",
        description="Détection de montage lecture seule sur /, /var, /boot et remplissage de /boot.",
        status=m_status,
        severity=m_sev,
        metrics={"readonly_critical": ro_critical, "boot_used_percent": boot_pct},
        explanation=m_expl,
        recommendation="Si une partition est passée en lecture seule, vérifiez les journaux noyau et planifiez une vérification fsck.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL, reference=None),
        source="/proc/self/mounts",
        duration_ms=int((time.monotonic() - start) * 1000),
    ))

    return summarize_module(MODULE, checks, duration_ms=int((time.monotonic() - start) * 1000))
