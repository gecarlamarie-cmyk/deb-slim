"""Sous-module diagnostic : processeur, charge système, pression CPU (PSI) et uptime."""

from __future__ import annotations

import os
import platform
import time

from deb_slim.diagnostics.exec_utils import read_text_bounded
from deb_slim.diagnostics.memory import parse_psi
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

MODULE = "cpu"


def _format_uptime(seconds: float) -> str:
    total = max(0, int(seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}j")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}min")
    return " ".join(parts)


def _check_cpu_info() -> DiagnosticCheck:
    start = time.monotonic()
    logical = os.cpu_count() or 1
    model_name = "inconnu"
    virt_hint = None
    core_ids: set[str] = set()
    text, truncated, err = read_text_bounded("/proc/cpuinfo")
    if text:
        for line in text.splitlines():
            if ":" not in line:
                continue
            k, v = (p.strip() for p in line.split(":", 1))
            if k in ("model name", "Hardware", "Processor") and model_name == "inconnu":
                model_name = v
            elif k == "core id":
                core_ids.add(v)
            elif k == "flags" and "hypervisor" in v.split():
                virt_hint = "virtual_machine"
    return make_check(
        check_id="cpu.info",
        module=MODULE,
        title="Informations processeur",
        description="Architecture, modèle CPU et nombre de cœurs logiques.",
        status=CheckStatus.OK,
        severity=Severity.INFO,
        metrics={
            "arch": platform.machine(),
            "model_name": model_name,
            "logical_cpus": logical,
            "physical_cores": len(core_ids) or None,
            "virtualization_hint": virt_hint,
        },
        explanation=f"{logical} vCPU/cœur(s) logique(s) ({platform.machine()}) — {model_name}.",
        recommendation="Sert de référence pour interpréter la charge système.",
        remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
        source="/proc/cpuinfo" if err is None else "os.cpu_count",
        duration_ms=int((time.monotonic() - start) * 1000),
        truncated=truncated,
    )


def _check_load_average() -> DiagnosticCheck:
    start = time.monotonic()
    logical = os.cpu_count() or 1
    load1, load5, load15 = 0.0, 0.0, 0.0
    running_procs = None
    total_procs = None
    text, _, err = read_text_bounded("/proc/loadavg")
    if text is None:
        try:
            load1, load5, load15 = os.getloadavg()
        except OSError:
            return make_incomplete_check(
                check_id="cpu.load_average", module=MODULE, title="Charge système",
                description="Charge moyenne 1/5/15 minutes rapportée aux vCPU.",
                status=CheckStatus.UNAVAILABLE, source="/proc/loadavg",
                error_detail=err or "getloadavg indisponible",
            )
    else:
        parts = text.split()
        try:
            load1, load5, load15 = float(parts[0]), float(parts[1]), float(parts[2])
            if len(parts) >= 4 and "/" in parts[3]:
                run_s, tot_s = parts[3].split("/", 1)
                running_procs = int(run_s)
                total_procs = int(tot_s)
        except (IndexError, ValueError) as exc:
            return make_incomplete_check(
                check_id="cpu.load_average", module=MODULE, title="Charge système",
                description="Charge moyenne 1/5/15 minutes rapportée aux vCPU.",
                status=CheckStatus.ERROR, source="/proc/loadavg", error_detail=f"Format invalide : {exc}",
            )

    r1 = round(load1 / logical, 2)
    r5 = round(load5 / logical, 2)
    r15 = round(load15 / logical, 2)
    if r15 >= 4.0:
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = f"Surcharge critique persistante (load15/vCPU = {r15})."
    elif r5 >= 1.0:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"Charge système élevée sur 5 min (load5/vCPU = {r5})."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = f"Charge normale ({load1:.2f}, {load5:.2f}, {load15:.2f} pour {logical} vCPU)."
    return make_check(
        check_id="cpu.load_average",
        module=MODULE,
        title="Charge système",
        description="Moyennes de charge 1/5/15 minutes normalisées par le nombre de vCPU.",
        status=status,
        severity=sev,
        metrics={
            "load1": load1,
            "load5": load5,
            "load15": load15,
            "logical_cpus": logical,
            "ratio_1m": r1,
            "ratio_5m": r5,
            "ratio_15m": r15,
            "running_procs": running_procs,
            "total_procs": total_procs,
        },
        explanation=expl,
        recommendation="Si le ratio dépasse durablement 1.0, identifiez les processus CPU ou E/S bloquants.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="/proc/loadavg",
        duration_ms=int((time.monotonic() - start) * 1000),
    )


def _check_cpu_psi() -> DiagnosticCheck:
    start = time.monotonic()
    text, _, err = read_text_bounded("/proc/pressure/cpu")
    if text is None:
        return make_incomplete_check(
            check_id="cpu.pressure_psi",
            module=MODULE,
            title="Pression CPU (PSI)",
            description="Lecture des indicateurs noyau PSI CPU (some).",
            status=CheckStatus.UNAVAILABLE,
            source="/proc/pressure/cpu",
            error_detail=err or "PSI CPU non exposé",
            duration_ms=int((time.monotonic() - start) * 1000),
        )
    psi = parse_psi(text)
    some60 = psi.get("some", {}).get("avg60", 0.0)
    if some60 >= 60.0:
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = f"Contention CPU sévère (some avg60 = {some60:.2f}%)."
    elif some60 >= 25.0:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"Contention CPU modérée (some avg60 = {some60:.2f}%)."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = f"Pression CPU faible (some avg60 = {some60:.2f}%)."
    return make_check(
        check_id="cpu.pressure_psi",
        module=MODULE,
        title="Pression CPU (PSI)",
        description="Mesure du temps d'attente CPU via /proc/pressure/cpu.",
        status=status,
        severity=sev,
        metrics=psi,
        explanation=expl,
        recommendation="Envisagez d'augmenter les vCPU si la contention persiste en charge normale.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="/proc/pressure/cpu",
        duration_ms=int((time.monotonic() - start) * 1000),
    )


def _check_uptime() -> DiagnosticCheck:
    start = time.monotonic()
    text, _, err = read_text_bounded("/proc/uptime")
    if text is None:
        return make_incomplete_check(
            check_id="cpu.uptime",
            module=MODULE,
            title="Temps de fonctionnement",
            description="Durée écoulée depuis le dernier démarrage.",
            status=CheckStatus.UNAVAILABLE,
            source="/proc/uptime",
            error_detail=err or "Indisponible",
        )
    parts = text.split()
    try:
        uptime_s = float(parts[0])
        idle_s = float(parts[1]) if len(parts) > 1 else 0.0
    except (IndexError, ValueError) as exc:
        return make_incomplete_check(
            check_id="cpu.uptime",
            module=MODULE,
            title="Temps de fonctionnement",
            description="Durée écoulée depuis le dernier démarrage.",
            status=CheckStatus.ERROR,
            source="/proc/uptime",
            error_detail=f"Format invalide : {exc}",
        )
    human = _format_uptime(uptime_s)
    return make_check(
        check_id="cpu.uptime",
        module=MODULE,
        title="Temps de fonctionnement",
        description="Durée continue d'exécution depuis le dernier boot.",
        status=CheckStatus.OK,
        severity=Severity.INFO,
        metrics={"uptime_seconds": round(uptime_s, 1), "idle_seconds": round(idle_s, 1), "uptime_human": human},
        explanation=f"Système actif depuis {human}.",
        recommendation="Un redémarrage régulier reste utile après les mises à jour noyau.",
        remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
        source="/proc/uptime",
        duration_ms=int((time.monotonic() - start) * 1000),
    )


def run_cpu_diagnostics(*, timeout: float = 5.0) -> SubmoduleReport:
    _ = timeout
    start = time.monotonic()
    checks = [_check_cpu_info(), _check_load_average(), _check_cpu_psi(), _check_uptime()]
    return summarize_module(MODULE, checks, duration_ms=int((time.monotonic() - start) * 1000))
