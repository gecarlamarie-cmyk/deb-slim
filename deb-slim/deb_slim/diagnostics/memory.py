"""Sous-module diagnostic : RAM, swap, pression mémoire (PSI) et OOM récents."""

from __future__ import annotations

import re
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
from deb_slim.diagnostics.redaction import redact_text

MODULE = "memory"
_MAX_SWAPS = 16
_MAX_OOM_SAMPLES = 10
_OOM_RE = re.compile(r"(?i)(out of memory|killed process|oom-kill)")


def parse_meminfo(text: str) -> dict[str, int]:
    data: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        parts = rest.strip().split()
        if not parts or not parts[0].isdigit():
            continue
        val = int(parts[0])
        if len(parts) >= 2 and parts[1].lower() == "kb":
            val *= 1024
        data[key.strip()] = val
    return data


def parse_psi(text: str) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] not in ("some", "full"):
            continue
        bucket: dict[str, float] = {}
        for tok in parts[1:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                if k in ("avg10", "avg60", "avg300"):
                    try:
                        bucket[k] = float(v)
                    except ValueError:
                        pass
        if bucket:
            out[parts[0]] = bucket
    return out


def _check_ram_and_swap() -> list[DiagnosticCheck]:
    checks: list[DiagnosticCheck] = []
    start = time.monotonic()
    text, _, err = read_text_bounded("/proc/meminfo")
    if text is None:
        return [
            make_incomplete_check(
                check_id="memory.ram_usage", module=MODULE, title="Utilisation RAM",
                description="Mesure de la mémoire vive totale et disponible.",
                status=CheckStatus.UNAVAILABLE, source="/proc/meminfo", error_detail=err or "Indisponible",
            ),
            make_incomplete_check(
                check_id="memory.swap_usage", module=MODULE, title="Utilisation swap",
                description="Mesure de l'espace d'échange swap.",
                status=CheckStatus.UNAVAILABLE, source="/proc/meminfo", error_detail=err or "Indisponible",
            ),
        ]

    info = parse_meminfo(text)
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    buffers = info.get("Buffers", 0)
    cached = info.get("Cached", 0)
    used = max(0, total - avail)
    avail_pct = round((avail / total) * 100.0, 1) if total > 0 else 0.0
    used_pct = round((used / total) * 100.0, 1) if total > 0 else 0.0

    if total > 0 and avail_pct < 4.0:
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = f"Mémoire disponible critique : {avail_pct:.1f}% ({format_bytes_human(avail)})."
    elif total > 0 and avail_pct < 15.0:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"Mémoire disponible faible : {avail_pct:.1f}% ({format_bytes_human(avail)})."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = f"{format_bytes_human(avail)} disponibles sur {format_bytes_human(total)} ({used_pct:.1f}% utilisés)."
    checks.append(make_check(
        check_id="memory.ram_usage",
        module=MODULE,
        title="Utilisation RAM",
        description="Mesure de la mémoire vive totale, utilisée et réellement disponible (MemAvailable).",
        status=status,
        severity=sev,
        metrics={
            "total_bytes": total,
            "available_bytes": avail,
            "used_bytes": used,
            "buffers_bytes": buffers,
            "cached_bytes": cached,
            "used_percent": used_pct,
            "available_percent": avail_pct,
        },
        explanation=expl,
        recommendation="Identifiez les applications consommatrices ou augmentez la RAM si MemAvailable reste durablement bas.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="/proc/meminfo",
        duration_ms=int((time.monotonic() - start) * 1000),
    ))

    # Swap
    swap_total = info.get("SwapTotal", 0)
    swap_free = info.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)
    swap_pct = round((swap_used / swap_total) * 100.0, 1) if swap_total > 0 else 0.0
    swap_devices: list[dict[str, object]] = []
    swaps_text, swaps_trunc, _ = read_text_bounded("/proc/swaps")
    if swaps_text:
        for line in swaps_text.splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 4 and len(swap_devices) < _MAX_SWAPS:
                size_b = int(cols[2]) * 1024 if cols[2].isdigit() else 0
                used_b = int(cols[3]) * 1024 if cols[3].isdigit() else 0
                swap_devices.append({"path": cols[0], "type": cols[1], "size_bytes": size_b, "used_bytes": used_b})

    if swap_total == 0:
        sw_status, sw_sev = CheckStatus.WARNING, Severity.WARNING
        sw_expl = "Aucun espace swap actif détecté."
        sw_rec = "Configurez un fichier ou une partition swap (ou zram) pour absorber les pics mémoire."
    elif swap_pct >= 80.0:
        sw_status, sw_sev = CheckStatus.FAIL, Severity.CRITICAL
        sw_expl = f"Espace swap fortement saturé ({swap_pct:.1f}%)."
        sw_rec = "La machine subit une pression mémoire prolongée : réduisez la charge ou augmentez la RAM."
    elif swap_pct >= 50.0:
        sw_status, sw_sev = CheckStatus.WARNING, Severity.WARNING
        sw_expl = f"Utilisation modérée à élevée du swap ({swap_pct:.1f}%)."
        sw_rec = "Surveillez les processus résidents et la pression mémoire."
    else:
        sw_status, sw_sev = CheckStatus.OK, Severity.INFO
        sw_expl = f"Swap utilisé à {swap_pct:.1f}% ({format_bytes_human(swap_used)} / {format_bytes_human(swap_total)})."
        sw_rec = "Aucune action requise."
    checks.append(make_check(
        check_id="memory.swap_usage",
        module=MODULE,
        title="Utilisation swap",
        description="Présence, taille et utilisation des espaces swap.",
        status=sw_status,
        severity=sw_sev,
        metrics={
            "swap_total_bytes": swap_total,
            "swap_used_bytes": swap_used,
            "swap_free_bytes": swap_free,
            "used_percent": swap_pct,
            "devices": swap_devices,
        },
        explanation=sw_expl,
        recommendation=sw_rec,
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="/proc/meminfo + /proc/swaps",
        duration_ms=int((time.monotonic() - start) * 1000),
        truncated=bool(swaps_trunc),
    ))
    return checks


def _check_psi() -> DiagnosticCheck:
    start = time.monotonic()
    text, _, err = read_text_bounded("/proc/pressure/memory")
    if text is None:
        return make_incomplete_check(
            check_id="memory.pressure_psi",
            module=MODULE,
            title="Pression mémoire (PSI)",
            description="Lecture des indicateurs noyau PSI mémoire (some/full).",
            status=CheckStatus.UNAVAILABLE,
            source="/proc/pressure/memory",
            error_detail=err or "PSI mémoire non exposé par ce noyau",
            duration_ms=int((time.monotonic() - start) * 1000),
        )
    psi = parse_psi(text)
    full60 = psi.get("full", {}).get("avg60", 0.0)
    some60 = psi.get("some", {}).get("avg60", 0.0)
    if full60 >= 5.0:
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = f"Blocages mémoire fréquents (full avg60 = {full60:.2f}%)."
    elif some60 >= 5.0 or full60 >= 2.0:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"Pression mémoire mesurable (some avg60 = {some60:.2f}%, full avg60 = {full60:.2f}%)."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = f"Pression mémoire faible (some avg60 = {some60:.2f}%, full avg60 = {full60:.2f}%)."
    return make_check(
        check_id="memory.pressure_psi",
        module=MODULE,
        title="Pression mémoire (PSI)",
        description="Mesure du temps d'attente mémoire via /proc/pressure/memory.",
        status=status,
        severity=sev,
        metrics=psi,
        explanation=expl,
        recommendation="Si les moyennes restent élevées, examinez les services ou onglets gourmands en mémoire.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="/proc/pressure/memory",
        duration_ms=int((time.monotonic() - start) * 1000),
    )


def _check_oom(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(
        ["journalctl", "-k", "--since", "-7 days", "--no-pager", "-n", "200"],
        timeout=min(timeout, 5.0),
    )
    if not res.ok:
        st = CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else (
            CheckStatus.TIMEOUT if res.status == "TIMEOUT" else CheckStatus.ERROR
        )
        return make_incomplete_check(
            check_id="memory.oom_events",
            module=MODULE,
            title="Événements OOM récents",
            description="Détection des arrêts forcés par manque de mémoire sur 7 jours.",
            status=st,
            source="journalctl -k",
            error_detail=res.error or "journalctl indisponible",
            duration_ms=res.duration_ms,
        )
    matches = [redact_text(line) for line in res.stdout.splitlines() if _OOM_RE.search(line)]
    count = len(matches)
    samples = matches[-_MAX_OOM_SAMPLES:]
    if count > 0:
        status, sev = CheckStatus.WARNING, Severity.CRITICAL if count >= 3 else Severity.WARNING
        expl = f"{count} ligne(s) liée(s) au tueur OOM détectée(s) sur les 7 derniers jours."
        rec = "Identifiez le processus concerné et augmentez la mémoire ou ajoutez des limites cgroup."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = "Aucun événement OOM détecté sur l'échantillon noyau des 7 derniers jours."
        rec = "Aucune action requise."
    return make_check(
        check_id="memory.oom_events",
        module=MODULE,
        title="Événements OOM récents",
        description="Recherche de messages Out-Of-Memory dans le journal noyau (7 derniers jours).",
        status=status,
        severity=sev,
        metrics={"oom_lines_7d": count, "samples_redacted": samples},
        explanation=expl,
        recommendation=rec,
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="journalctl -k --since '-7 days'",
        duration_ms=res.duration_ms,
        truncated=res.truncated or count > _MAX_OOM_SAMPLES,
    )


def run_memory_diagnostics(*, timeout: float = 5.0) -> SubmoduleReport:
    start = time.monotonic()
    checks = _check_ram_and_swap()
    checks.append(_check_psi())
    checks.append(_check_oom(timeout))
    return summarize_module(MODULE, checks, duration_ms=int((time.monotonic() - start) * 1000))
