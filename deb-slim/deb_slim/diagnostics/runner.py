"""Orchestrateur commun du moteur de diagnostic Debian 13 (strictement en lecture seule)."""

from __future__ import annotations

import time
from typing import Any, Callable

from deb_slim.diagnostics.apt import run_apt_diagnostics
from deb_slim.diagnostics.boot import run_boot_diagnostics
from deb_slim.diagnostics.cpu import run_cpu_diagnostics
from deb_slim.diagnostics.kernel import run_kernel_diagnostics
from deb_slim.diagnostics.logs import run_logs_diagnostics
from deb_slim.diagnostics.memory import run_memory_diagnostics
from deb_slim.diagnostics.models import (
    CATEGORIES,
    CheckStatus,
    DiagnosticReport,
    SubmoduleReport,
    make_incomplete_check,
    summarize_module,
    summarize_report,
)
from deb_slim.diagnostics.redaction import redact_text
from deb_slim.diagnostics.security import run_security_diagnostics
from deb_slim.diagnostics.services import run_services_diagnostics
from deb_slim.diagnostics.storage import run_storage_diagnostics
from deb_slim.os_check import is_debian_trixie

_MODULE_TIMEOUTS: dict[str, float] = {
    "storage": 10.0,
    "memory": 5.0,
    "cpu": 5.0,
    "boot": 10.0,
    "apt": 15.0,
    "kernel": 5.0,
    "services": 8.0,
    "logs": 15.0,
    "security": 10.0,
}

_ModuleCallable = Callable[..., SubmoduleReport]

_MODULE_RUNNERS: dict[str, _ModuleCallable] = {
    "storage": run_storage_diagnostics,
    "memory": run_memory_diagnostics,
    "cpu": run_cpu_diagnostics,
    "boot": run_boot_diagnostics,
    "apt": run_apt_diagnostics,
    "kernel": run_kernel_diagnostics,
    "services": run_services_diagnostics,
    "logs": run_logs_diagnostics,
    "security": run_security_diagnostics,
}


def list_categories() -> tuple[str, ...]:
    """Retourne la liste canonique des catégories de diagnostic disponibles."""
    return CATEGORIES


def _validate_category(category: str) -> str:
    cleaned = str(category).strip().lower()
    if cleaned not in _MODULE_RUNNERS:
        valid = ", ".join(CATEGORIES)
        raise ValueError(f"Catégorie de diagnostic inconnue : '{category}'. Valides : {valid}.")
    return cleaned


def _normalize_categories(categories: list[str] | tuple[str, ...] | None) -> list[str]:
    if categories is None:
        return list(CATEGORIES)
    selected: list[str] = []
    seen: set[str] = set()
    for raw in categories:
        cat = _validate_category(raw)
        if cat not in seen:
            seen.add(cat)
            selected.append(cat)
    if not selected:
        raise ValueError("Au moins une catégorie de diagnostic doit être spécifiée.")
    return selected


def _make_module_failure(
    category: str,
    status: CheckStatus,
    error_detail: str,
    *,
    duration_ms: int = 0,
) -> SubmoduleReport:
    check = make_incomplete_check(
        check_id=f"{category}.module_status",
        module=category,
        title=f"Module {category}",
        description=f"Exécution du sous-module de diagnostic '{category}'.",
        status=status,
        source=f"deb_slim.diagnostics.{category}",
        error_detail=error_detail,
        duration_ms=duration_ms,
    )
    return summarize_module(category, [check], duration_ms=duration_ms)


def run_diagnostic(
    category: str,
    *,
    timeout: float | None = None,
    apt_pending_metrics: dict[str, object] | None = None,
) -> SubmoduleReport:
    """Exécute un unique sous-module de diagnostic et retourne son SubmoduleReport."""
    cat = _validate_category(category)
    effective_timeout = _MODULE_TIMEOUTS[cat] if timeout is None else max(0.5, float(timeout))
    runner = _MODULE_RUNNERS[cat]
    start = time.monotonic()
    try:
        if cat == "security":
            return runner(timeout=effective_timeout, apt_pending_metrics=apt_pending_metrics)
        return runner(timeout=effective_timeout)
    except Exception as exc:
        dur_ms = int((time.monotonic() - start) * 1000)
        return _make_module_failure(
            cat,
            CheckStatus.ERROR,
            redact_text(f"{type(exc).__name__}: {exc}"),
            duration_ms=dur_ms,
        )


def _extract_apt_pending_metrics(apt_report: SubmoduleReport | None) -> dict[str, object] | None:
    if apt_report is None:
        return None
    for check in apt_report.checks:
        if check.id == "apt.pending_updates" and not check.is_incomplete:
            return dict(check.metrics)
    return None


def run_all_diagnostics(
    categories: list[str] | tuple[str, ...] | None = None,
    *,
    global_timeout: float = 60.0,
) -> DiagnosticReport:
    """Exécute tout ou partie des 9 sous-modules de diagnostic en respectant un budget global."""
    selected = _normalize_categories(categories)
    budget = max(1.0, float(global_timeout))
    start = time.monotonic()

    try:
        os_supported, os_detail = is_debian_trixie()
    except Exception as exc:
        os_supported, os_detail = False, redact_text(f"Détection OS impossible : {exc}")

    reports: list[SubmoduleReport] = []
    apt_report: SubmoduleReport | None = None

    for cat in selected:
        elapsed = time.monotonic() - start
        remaining = budget - elapsed
        if remaining <= 0.0:
            reports.append(
                _make_module_failure(
                    cat,
                    CheckStatus.TIMEOUT,
                    f"Délai global dépassé ({budget:.1f}s) avant exécution de '{cat}'.",
                    duration_ms=0,
                )
            )
            continue

        mod_timeout = min(_MODULE_TIMEOUTS[cat], remaining)
        apt_metrics = _extract_apt_pending_metrics(apt_report) if cat == "security" else None
        mod_report = run_diagnostic(cat, timeout=mod_timeout, apt_pending_metrics=apt_metrics)
        if cat == "apt":
            apt_report = mod_report
        reports.append(mod_report)

    total_ms = int((time.monotonic() - start) * 1000)
    return summarize_report(
        reports,
        os_supported=os_supported,
        os_detail=os_detail,
        duration_ms=total_ms,
    )


def get_diagnostic_report(
    categories: list[str] | tuple[str, ...] | None = None,
    *,
    global_timeout: float = 60.0,
    report: DiagnosticReport | None = None,
) -> dict[str, Any]:
    """Retourne un rapport de diagnostic sérialisable en JSON strict."""
    target = report if report is not None else run_all_diagnostics(categories=categories, global_timeout=global_timeout)
    return target.to_dict()
