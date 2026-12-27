"""Sous-module diagnostic : services actifs, arrêtés, en échec et unités deb-slim."""

from __future__ import annotations

import json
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

MODULE = "services"
_MAX_UNITS = 50
_DEB_SLIM_UNITS = ("deb-slim-worker.socket", "deb-slim-worker.service", "deb-slim-web.service")
_DESKTOP_UNITS = ("gdm", "dbus", "NetworkManager")


def _check_failed(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(
        ["systemctl", "list-units", "--state=failed", "--no-legend", "--no-pager", "--output=json"],
        timeout=min(timeout, 5.0),
    )
    units: list[dict[str, object]] = []
    if res.ok:
        try:
            data = json.loads(res.stdout or "[]")
            if isinstance(data, list):
                for item in data[:_MAX_UNITS]:
                    if isinstance(item, dict):
                        units.append({
                            "unit": item.get("unit"),
                            "load": item.get("load"),
                            "active": item.get("active"),
                            "sub": item.get("sub"),
                            "description": item.get("description"),
                        })
        except ValueError:
            res = run_readonly_command(
                ["systemctl", "list-units", "--state=failed", "--no-legend", "--no-pager"],
                timeout=min(timeout, 5.0),
            )
            if not res.ok:
                return make_incomplete_check(
                    check_id="services.failed", module=MODULE, title="Unités en échec",
                    description="Liste des unités systemd actuellement en échec.",
                    status=CheckStatus.ERROR, source="systemctl list-units --state=failed",
                    error_detail=res.error or "Indisponible", duration_ms=res.duration_ms,
                )
            for line in res.stdout.splitlines()[:_MAX_UNITS]:
                cols = line.split(None, 4)
                if cols:
                    units.append({
                        "unit": cols[0],
                        "load": cols[1] if len(cols) > 1 else None,
                        "active": cols[2] if len(cols) > 2 else None,
                        "sub": cols[3] if len(cols) > 3 else None,
                        "description": cols[4] if len(cols) > 4 else None,
                    })
    else:
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        return make_incomplete_check(
            check_id="services.failed", module=MODULE, title="Unités en échec",
            description="Liste des unités systemd actuellement en échec.",
            status=st, source="systemctl list-units --state=failed",
            error_detail=res.error or "systemctl indisponible", duration_ms=res.duration_ms,
        )

    critical_hit = any(str(u.get("unit", "")).startswith("deb-slim-") for u in units)
    if critical_hit:
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = f"{len(units)} unité(s) en échec, dont un composant deb-slim."
    elif units:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"{len(units)} unité(s) systemd en échec."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = "Aucune unité systemd en échec."
    return make_check(
        check_id="services.failed",
        module=MODULE,
        title="Unités en échec",
        description="Détection des unités systemd dans l'état failed.",
        status=status,
        severity=sev,
        metrics={"failed_count": len(units), "units": units},
        explanation=expl,
        recommendation="Consultez `journalctl -u <unité>` pour diagnostiquer chaque service en échec.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="systemctl list-units --state=failed",
        duration_ms=res.duration_ms,
        truncated=res.truncated or len(units) >= _MAX_UNITS,
    )


def _check_summary(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(
        ["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager"],
        timeout=min(timeout, 6.0),
    )
    if not res.ok:
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        return make_incomplete_check(
            check_id="services.summary", module=MODULE, title="Synthèse des services",
            description="Comptage des services actifs, arrêtés et en échec.",
            status=st, source="systemctl list-units --type=service",
            error_detail=res.error or "Indisponible", duration_ms=res.duration_ms,
        )
    active = inactive = failed = other = 0
    sample_active: list[str] = []
    for line in res.stdout.splitlines():
        cols = line.split(None, 4)
        if len(cols) < 3:
            continue
        name, state = cols[0], cols[2].lower()
        if state == "active":
            active += 1
            if len(sample_active) < _MAX_UNITS:
                sample_active.append(name)
        elif state == "inactive":
            inactive += 1
        elif state == "failed":
            failed += 1
        else:
            other += 1
    return make_check(
        check_id="services.summary",
        module=MODULE,
        title="Synthèse des services",
        description="Répartition des services systemd actifs, arrêtés/inactifs et en échec.",
        status=CheckStatus.OK,
        severity=Severity.INFO,
        metrics={
            "active_count": active,
            "inactive_count": inactive,
            "failed_count": failed,
            "other_count": other,
            "sample_active": sample_active,
        },
        explanation=f"{active} actif(s), {inactive} inactif(s), {failed} en échec.",
        recommendation="Vue d'ensemble des services chargés sur la VM.",
        remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
        source="systemctl list-units --type=service --all",
        duration_ms=res.duration_ms,
        truncated=res.truncated,
    )


def _check_deb_slim_health(timeout: float) -> DiagnosticCheck:
    states: dict[str, dict[str, str]] = {}
    start = time.monotonic()
    for unit in _DEB_SLIM_UNITS:
        res = run_readonly_command(
            ["systemctl", "show", unit, "--property=LoadState,ActiveState,SubState"],
            timeout=min(timeout, 4.0),
        )
        if res.status in ("UNAVAILABLE", "TIMEOUT"):
            return make_incomplete_check(
                check_id="services.deb_slim_health", module=MODULE, title="Santé des unités deb-slim",
                description="Vérifie l'état de deb-slim-worker.socket, deb-slim-worker.service et deb-slim-web.service.",
                status=CheckStatus.TIMEOUT if res.status == "TIMEOUT" else CheckStatus.UNAVAILABLE,
                source="systemctl show deb-slim-*",
                error_detail=res.error or "systemctl indisponible",
                duration_ms=int((time.monotonic() - start) * 1000),
            )
        props: dict[str, str] = {}
        for line in res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
        states[unit] = props

    sock_exists = Path("/run/deb-slim/worker.sock").exists()
    socket_active = states.get("deb-slim-worker.socket", {}).get("ActiveState") == "active"
    web_active = states.get("deb-slim-web.service", {}).get("ActiveState") == "active"
    any_loaded = any(p.get("LoadState") == "loaded" for p in states.values())

    if not any_loaded:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = "Unités systemd deb-slim non installées (mode local/développement)."
    elif not socket_active or not web_active:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = "Au moins une unité deb-slim (socket worker ou service web) n'est pas active."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = "Architecture séparée deb-slim active (socket worker et service web opérationnels)."
    return make_check(
        check_id="services.deb_slim_health",
        module=MODULE,
        title="Santé des unités deb-slim",
        description="État des unités deb-slim-worker.socket, deb-slim-worker.service et deb-slim-web.service.",
        status=status,
        severity=sev,
        metrics={"units": states, "socket_exists": sock_exists},
        explanation=expl,
        recommendation="Vérifiez `systemctl status deb-slim-worker.socket deb-slim-web.service` si une unité est inactive.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="systemctl show deb-slim-*",
        duration_ms=int((time.monotonic() - start) * 1000),
    )


def _check_desktop_session(timeout: float) -> DiagnosticCheck:
    start = time.monotonic()
    states: dict[str, str] = {}
    for unit in _DESKTOP_UNITS:
        res = run_readonly_command(["systemctl", "is-active", unit], timeout=min(timeout, 4.0))
        if res.status in ("UNAVAILABLE", "TIMEOUT"):
            return make_incomplete_check(
                check_id="services.desktop_session", module=MODULE, title="Services de bureau GNOME",
                description="État des services essentiels GNOME/réseau (gdm, dbus, NetworkManager).",
                status=CheckStatus.TIMEOUT if res.status == "TIMEOUT" else CheckStatus.UNAVAILABLE,
                source="systemctl is-active",
                error_detail=res.error or "systemctl indisponible",
                duration_ms=int((time.monotonic() - start) * 1000),
            )
        val = res.stdout.strip().splitlines()[0].strip() if res.stdout.strip() else "unknown"
        states[unit] = val

    inactive = [k for k, v in states.items() if v != "active"]
    if "dbus" in inactive:
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = "Le service critique dbus n'est pas actif."
    elif inactive:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"Service(s) bureau/réseau non actif(s) : {', '.join(inactive)}."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = "Les services essentiels GNOME/réseau (gdm, dbus, NetworkManager) sont actifs."
    return make_check(
        check_id="services.desktop_session",
        module=MODULE,
        title="Services de bureau GNOME",
        description="Vérifie l'état actif de gdm, dbus et NetworkManager.",
        status=status,
        severity=sev,
        metrics={"states": states, "inactive": inactive},
        explanation=expl,
        recommendation="Contrôlez ces services si l'interface graphique ou le réseau présente une anomalie.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="systemctl is-active gdm dbus NetworkManager",
        duration_ms=int((time.monotonic() - start) * 1000),
    )


def run_services_diagnostics(*, timeout: float = 8.0) -> SubmoduleReport:
    start = time.monotonic()
    checks = [
        _check_failed(timeout),
        _check_summary(timeout),
        _check_deb_slim_health(timeout),
        _check_desktop_session(timeout),
    ]
    return summarize_module(MODULE, checks, duration_ms=int((time.monotonic() - start) * 1000))
