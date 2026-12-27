"""Sous-module diagnostic : temps de démarrage et état global systemd."""

from __future__ import annotations

import re
import time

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

MODULE = "boot"
_MAX_SLOW_UNITS = 20
_MAX_CHAIN_LINES = 30
_DURATION_RE = re.compile(r"(?:(\d+)min\s*)?(\d+(?:\.\d+)?)(ms|s)")


def _parse_duration_seconds(token: str) -> float | None:
    m = _DURATION_RE.fullmatch(token.strip())
    if not m:
        return None
    mins = float(m.group(1) or 0)
    val = float(m.group(2))
    unit = m.group(3)
    secs = val / 1000.0 if unit == "ms" else val
    return round(mins * 60.0 + secs, 3)


def _check_system_state(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(["systemctl", "is-system-running"], timeout=min(timeout, 4.0))
    state = res.stdout.strip().splitlines()[0].strip().lower() if res.stdout.strip() else ""
    known_states = {"running", "degraded", "starting", "stopping", "maintenance", "initializing"}
    if res.status in ("UNAVAILABLE", "TIMEOUT") or (not res.ok and state not in known_states):
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        return make_incomplete_check(
            check_id="boot.system_state",
            module=MODULE,
            title="État global systemd",
            description="État d'exécution général signalé par systemd.",
            status=st,
            source="systemctl is-system-running",
            error_detail=res.error or "systemd non joignable",
            duration_ms=res.duration_ms,
        )

    if state == "running":
        status, sev = CheckStatus.OK, Severity.INFO
        expl = "systemd est en fonctionnement normal (running)."
    elif state in ("degraded", "starting", "initializing"):
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"systemd est en état '{state}' : au moins une unité nécessite attention."
    else:
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = f"systemd est en état critique '{state or 'inconnu'}'."
    return make_check(
        check_id="boot.system_state",
        module=MODULE,
        title="État global systemd",
        description="Vérifie si le gestionnaire système systemd est dans l'état running.",
        status=status,
        severity=sev,
        metrics={"state": state or "unknown"},
        explanation=expl,
        recommendation="En cas d'état degraded, consultez la section services.failed pour identifier les unités en erreur.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="systemctl is-system-running",
        duration_ms=res.duration_ms,
    )


def _check_startup_time(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(["systemd-analyze", "time"], timeout=min(timeout, 5.0))
    if not res.ok:
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        return make_incomplete_check(
            check_id="boot.startup_time",
            module=MODULE,
            title="Temps de démarrage",
            description="Durée totale et répartition du démarrage (noyau / userspace).",
            status=st,
            source="systemd-analyze time",
            error_detail=res.error or "Indisponible",
            duration_ms=res.duration_ms,
        )

    text = res.stdout
    parsed: dict[str, float | None] = {
        "firmware_s": None, "loader_s": None, "kernel_s": None,
        "initrd_s": None, "userspace_s": None, "total_s": None,
    }
    for key, label in (
        ("firmware_s", "firmware"), ("loader_s", "loader"),
        ("kernel_s", "kernel"), ("initrd_s", "initrd"), ("userspace_s", "userspace"),
    ):
        m = re.search(rf"((?:\d+min\s*)?\d+(?:\.\d+)?(?:ms|s))\s*\({label}\)", text)
        if m:
            parsed[key] = _parse_duration_seconds(m.group(1))
    mtot = re.search(r"=\s*((?:\d+min\s*)?\d+(?:\.\d+)?(?:ms|s))", text)
    if mtot:
        parsed["total_s"] = _parse_duration_seconds(mtot.group(1))

    total_s = parsed["total_s"]
    if total_s is not None and total_s > 180.0:
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = f"Démarrage très lent ({total_s:.1f}s)."
    elif total_s is not None and total_s > 60.0:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"Démarrage lent ({total_s:.1f}s)."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = f"Temps de démarrage total : {total_s:.1f}s." if total_s is not None else "Temps de démarrage collecté."
    return make_check(
        check_id="boot.startup_time",
        module=MODULE,
        title="Temps de démarrage",
        description="Décomposition du temps de démarrage fournie par systemd-analyze time.",
        status=status,
        severity=sev,
        metrics=parsed,
        explanation=expl,
        recommendation="Analysez boot.slow_units si le temps de démarrage dépasse 60 secondes.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="systemd-analyze time",
        duration_ms=res.duration_ms,
        truncated=res.truncated,
    )


def _check_slow_units(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(["systemd-analyze", "blame", "--no-pager"], timeout=min(timeout, 5.0))
    if not res.ok:
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        return make_incomplete_check(
            check_id="boot.slow_units",
            module=MODULE,
            title="Unités lentes au démarrage",
            description="Classement des services les plus longs à démarrer.",
            status=st,
            source="systemd-analyze blame",
            error_detail=res.error or "Indisponible",
            duration_ms=res.duration_ms,
        )

    units: list[dict[str, object]] = []
    all_lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    for ln in all_lines:
        if len(units) >= _MAX_SLOW_UNITS:
            break
        parts = ln.rsplit(" ", 1)
        if len(parts) != 2:
            continue
        dur = _parse_duration_seconds(parts[0])
        if dur is not None:
            units.append({"unit": parts[1].strip(), "duration_s": dur})

    slowest = max((float(u["duration_s"]) for u in units), default=0.0)
    if slowest >= 45.0:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"Unité la plus lente au démarrage : {slowest:.1f}s."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = f"Aucune unité excessive détectée (max : {slowest:.1f}s)."
    return make_check(
        check_id="boot.slow_units",
        module=MODULE,
        title="Unités lentes au démarrage",
        description="Top 20 des unités systemd les plus longues à initialiser.",
        status=status,
        severity=sev,
        metrics={"units": units, "slowest_s": slowest},
        explanation=expl,
        recommendation="Vérifiez la nécessité et les dépendances des unités dépassant 15s avant toute désactivation.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="systemd-analyze blame",
        duration_ms=res.duration_ms,
        truncated=res.truncated or len(all_lines) > _MAX_SLOW_UNITS,
    )


def _check_critical_chain(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(["systemd-analyze", "critical-chain", "--no-pager"], timeout=min(timeout, 5.0))
    if not res.ok:
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        return make_incomplete_check(
            check_id="boot.critical_chain",
            module=MODULE,
            title="Chaîne critique de démarrage",
            description="Séquence des dépendances bloquantes au démarrage.",
            status=st,
            source="systemd-analyze critical-chain",
            error_detail=res.error or "Indisponible",
            duration_ms=res.duration_ms,
        )
    all_lines = [ln.rstrip() for ln in res.stdout.splitlines() if ln.strip()]
    lines = all_lines[:_MAX_CHAIN_LINES]
    return make_check(
        check_id="boot.critical_chain",
        module=MODULE,
        title="Chaîne critique de démarrage",
        description="Extrait borné de la chaîne critique de démarrage systemd.",
        status=CheckStatus.OK,
        severity=Severity.INFO,
        metrics={"lines": lines, "line_count": len(lines)},
        explanation=f"{len(lines)} ligne(s) de la chaîne critique collectée(s).",
        recommendation="Utilisez cette chaîne pour cibler la dépendance exacte ralentissant le démarrage.",
        remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
        source="systemd-analyze critical-chain",
        duration_ms=res.duration_ms,
        truncated=res.truncated or len(all_lines) > _MAX_CHAIN_LINES,
    )


def run_boot_diagnostics(*, timeout: float = 10.0) -> SubmoduleReport:
    start = time.monotonic()
    checks = [
        _check_system_state(timeout),
        _check_startup_time(timeout),
        _check_slow_units(timeout),
        _check_critical_chain(timeout),
    ]
    return summarize_module(MODULE, checks, duration_ms=int((time.monotonic() - start) * 1000))
