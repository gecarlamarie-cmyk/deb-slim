"""Modèle de données commun pour tous les sous-modules deb_slim/diagnostics/."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

SCHEMA_VERSION = "1.0"

CATEGORIES: tuple[str, ...] = (
    "storage",
    "memory",
    "cpu",
    "boot",
    "apt",
    "kernel",
    "services",
    "logs",
    "security",
)


class Severity(str, Enum):
    """Niveaux de gravité homogènes demandés pour L2.2."""

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class CheckStatus(str, Enum):
    """Statut d'exécution d'un contrôle individuel."""

    OK = "OK"
    WARNING = "WARNING"
    FAIL = "FAIL"
    UNAVAILABLE = "UNAVAILABLE"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"


class RemediationKind(str, Enum):
    """Nature de l'action corrective éventuelle (jamais automatique en diagnostic)."""

    NONE = "NONE"
    MANUAL = "MANUAL"
    DEB_SLIM_RULE = "DEB_SLIM_RULE"
    FUTURE_ACTION = "FUTURE_ACTION"


_INCOMPLETE_STATUSES: frozenset[CheckStatus] = frozenset({
    CheckStatus.UNAVAILABLE,
    CheckStatus.TIMEOUT,
    CheckStatus.ERROR,
})

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.WARNING: 1,
    Severity.CRITICAL: 2,
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def format_bytes_human(num_bytes: int | float) -> str:
    value = max(0.0, float(num_bytes))
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    idx = 0
    while value >= 1024.0 and idx < len(units) - 1:
        value /= 1024.0
        idx += 1
    return f"{int(value)} B" if idx == 0 else f"{value:.2f} {units[idx]}"


@dataclass(frozen=True)
class RemediationInfo:
    possible: bool
    kind: RemediationKind
    reference: str | None = None
    requires_reboot: bool = False
    requires_root: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "possible": self.possible,
            "kind": self.kind.value,
            "reference": self.reference,
            "requires_reboot": self.requires_reboot,
            "requires_root": self.requires_root,
        }


@dataclass(frozen=True)
class DiagnosticCheck:
    id: str
    module: str
    title: str
    description: str
    status: CheckStatus
    severity: Severity
    metrics: dict[str, Any]
    explanation: str
    recommendation: str
    remediation: RemediationInfo
    source: str
    collected_at: str
    duration_ms: int
    truncated: bool = False
    error_detail: str | None = None

    @property
    def is_incomplete(self) -> bool:
        return self.status in _INCOMPLETE_STATUSES

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "module": self.module,
            "title": self.title,
            "description": self.description,
            "status": self.status.value,
            "severity": self.severity.value,
            "metrics": self.metrics,
            "explanation": self.explanation,
            "recommendation": self.recommendation,
            "remediation": self.remediation.to_dict(),
            "source": self.source,
            "collected_at": self.collected_at,
            "duration_ms": max(0, int(self.duration_ms)),
            "incomplete": self.is_incomplete,
            "truncated": self.truncated,
            "error_detail": self.error_detail,
        }


@dataclass(frozen=True)
class SubmoduleReport:
    module: str
    status: CheckStatus
    highest_severity: Severity
    collected_at: str
    duration_ms: int
    checks: list[DiagnosticCheck]
    incomplete: bool
    incomplete_checks: list[str] = field(default_factory=list)
    skipped_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "status": self.status.value,
            "highest_severity": self.highest_severity.value,
            "collected_at": self.collected_at,
            "duration_ms": max(0, int(self.duration_ms)),
            "incomplete": self.incomplete,
            "incomplete_checks": list(self.incomplete_checks),
            "skipped_count": self.skipped_count,
            "checks": [c.to_dict() for c in self.checks],
        }


@dataclass(frozen=True)
class DiagnosticReport:
    schema_version: str
    generated_at: str
    os_supported: bool
    os_detail: str
    read_only: bool
    duration_ms: int
    overall_status: CheckStatus
    highest_severity: Severity
    incomplete: bool
    incomplete_checks: list[str]
    summary: dict[str, int]
    modules: list[SubmoduleReport]
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "os_supported": self.os_supported,
            "os_detail": self.os_detail,
            "read_only": self.read_only,
            "duration_ms": max(0, int(self.duration_ms)),
            "overall_status": self.overall_status.value,
            "highest_severity": self.highest_severity.value,
            "incomplete": self.incomplete,
            "incomplete_checks": list(self.incomplete_checks),
            "summary": dict(self.summary),
            "truncated": self.truncated,
            "modules": [m.to_dict() for m in self.modules],
        }


def make_check(
    *,
    check_id: str,
    module: str,
    title: str,
    description: str,
    status: CheckStatus,
    severity: Severity,
    metrics: dict[str, Any],
    explanation: str,
    recommendation: str,
    remediation: RemediationInfo,
    source: str,
    duration_ms: int = 0,
    truncated: bool = False,
    error_detail: str | None = None,
    collected_at: str | None = None,
) -> DiagnosticCheck:
    return DiagnosticCheck(
        id=check_id,
        module=module,
        title=title,
        description=description,
        status=status,
        severity=severity,
        metrics=metrics,
        explanation=explanation,
        recommendation=recommendation,
        remediation=remediation,
        source=source,
        collected_at=collected_at or utc_now_iso(),
        duration_ms=max(0, int(duration_ms)),
        truncated=truncated,
        error_detail=error_detail,
    )


def make_incomplete_check(
    *,
    check_id: str,
    module: str,
    title: str,
    description: str,
    status: CheckStatus,
    source: str,
    error_detail: str,
    duration_ms: int = 0,
    recommendation: str = "Vérifiez la disponibilité de l'outil ou les droits en lecture, puis relancez le diagnostic.",
) -> DiagnosticCheck:
    """Construit un contrôle explicitement marqué incomplet (jamais OK)."""
    if status not in _INCOMPLETE_STATUSES:
        status = CheckStatus.ERROR
    return make_check(
        check_id=check_id,
        module=module,
        title=title,
        description=description,
        status=status,
        severity=Severity.WARNING if status == CheckStatus.TIMEOUT else Severity.INFO,
        metrics={},
        explanation=f"Collecte incomplète ({status.value}) : {error_detail}",
        recommendation=recommendation,
        remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
        source=source,
        duration_ms=duration_ms,
        error_detail=error_detail,
    )


def _worst_severity(checks: list[DiagnosticCheck]) -> Severity:
    worst = Severity.INFO
    for c in checks:
        if _SEVERITY_RANK[c.severity] > _SEVERITY_RANK[worst]:
            worst = c.severity
    return worst


def summarize_module(
    module: str,
    checks: list[DiagnosticCheck],
    *,
    duration_ms: int,
    collected_at: str | None = None,
) -> SubmoduleReport:
    incomplete_ids = [c.id for c in checks if c.is_incomplete]
    statuses = {c.status for c in checks}
    if CheckStatus.FAIL in statuses:
        overall = CheckStatus.FAIL
    elif CheckStatus.WARNING in statuses:
        overall = CheckStatus.WARNING
    elif CheckStatus.TIMEOUT in statuses:
        overall = CheckStatus.TIMEOUT
    elif CheckStatus.ERROR in statuses:
        overall = CheckStatus.ERROR
    elif CheckStatus.UNAVAILABLE in statuses and CheckStatus.OK not in statuses:
        overall = CheckStatus.UNAVAILABLE
    else:
        overall = CheckStatus.OK

    return SubmoduleReport(
        module=module,
        status=overall,
        highest_severity=_worst_severity(checks) if checks else Severity.INFO,
        collected_at=collected_at or utc_now_iso(),
        duration_ms=max(0, int(duration_ms)),
        checks=checks,
        incomplete=bool(incomplete_ids),
        incomplete_checks=incomplete_ids,
        skipped_count=len(incomplete_ids),
    )


def summarize_report(
    modules: list[SubmoduleReport],
    *,
    os_supported: bool,
    os_detail: str,
    duration_ms: int,
    generated_at: str | None = None,
) -> DiagnosticReport:
    all_checks = [c for m in modules for c in m.checks]
    incomplete_ids = [c.id for c in all_checks if c.is_incomplete]
    truncated = any(c.truncated for c in all_checks)

    counts = {
        "total_checks": len(all_checks),
        "ok": sum(1 for c in all_checks if c.status == CheckStatus.OK),
        "warning": sum(1 for c in all_checks if c.status == CheckStatus.WARNING),
        "fail": sum(1 for c in all_checks if c.status == CheckStatus.FAIL),
        "unavailable": sum(1 for c in all_checks if c.status == CheckStatus.UNAVAILABLE),
        "timeout": sum(1 for c in all_checks if c.status == CheckStatus.TIMEOUT),
        "error": sum(1 for c in all_checks if c.status == CheckStatus.ERROR),
        "incomplete": len(incomplete_ids),
        "info": sum(1 for c in all_checks if c.severity == Severity.INFO),
        "warning_severity": sum(1 for c in all_checks if c.severity == Severity.WARNING),
        "critical": sum(1 for c in all_checks if c.severity == Severity.CRITICAL),
    }

    mod_statuses = {m.status for m in modules}
    if CheckStatus.FAIL in mod_statuses:
        overall = CheckStatus.FAIL
    elif CheckStatus.WARNING in mod_statuses:
        overall = CheckStatus.WARNING
    elif CheckStatus.TIMEOUT in mod_statuses:
        overall = CheckStatus.TIMEOUT
    elif CheckStatus.ERROR in mod_statuses:
        overall = CheckStatus.ERROR
    elif CheckStatus.UNAVAILABLE in mod_statuses and CheckStatus.OK not in mod_statuses:
        overall = CheckStatus.UNAVAILABLE
    else:
        overall = CheckStatus.OK

    worst = Severity.INFO
    for c in all_checks:
        if _SEVERITY_RANK[c.severity] > _SEVERITY_RANK[worst]:
            worst = c.severity

    return DiagnosticReport(
        schema_version=SCHEMA_VERSION,
        generated_at=generated_at or utc_now_iso(),
        os_supported=os_supported,
        os_detail=os_detail,
        read_only=True,
        duration_ms=max(0, int(duration_ms)),
        overall_status=overall,
        highest_severity=worst,
        incomplete=bool(incomplete_ids),
        incomplete_checks=incomplete_ids,
        summary=counts,
        modules=modules,
        truncated=truncated,
    )


def build_dashboard_summary(report_dict: dict[str, Any]) -> dict[str, Any]:
    """Construit un résumé compact prêt pour le futur Dashboard (lecture seule, sans secrets)."""
    modules_raw = report_dict.get("modules") if isinstance(report_dict.get("modules"), list) else []
    summary_raw = report_dict.get("summary") if isinstance(report_dict.get("summary"), dict) else {}

    ok_count = int(summary_raw.get("ok", 0) or 0)
    warn_count = int(summary_raw.get("warning", 0) or 0)
    fail_count = int(summary_raw.get("fail", 0) or 0)
    incomplete_count = int(summary_raw.get("incomplete", 0) or 0)
    critical_count = int(summary_raw.get("critical", 0) or 0)
    total_count = int(summary_raw.get("total_checks", 0) or 0)

    # Score informatif transparent : -20 par FAIL, -5 par WARNING (borné 0..100).
    health_score = max(0, min(100, 100 - (fail_count * 20) - (warn_count * 5)))

    module_cards: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    reboot_required: bool | None = None
    pending_updates: dict[str, int] | None = None
    disk_max_used_percent: float | None = None
    ram_available_percent: float | None = None

    sev_rank = {"INFO": 0, "WARNING": 1, "CRITICAL": 2}

    for mod in modules_raw:
        if not isinstance(mod, dict):
            continue
        checks = mod.get("checks") if isinstance(mod.get("checks"), list) else []
        m_warn = sum(1 for c in checks if isinstance(c, dict) and c.get("status") == "WARNING")
        m_fail = sum(1 for c in checks if isinstance(c, dict) and c.get("status") == "FAIL")
        m_inc = sum(1 for c in checks if isinstance(c, dict) and c.get("incomplete") is True)
        module_cards.append({
            "module": mod.get("module"),
            "status": mod.get("status"),
            "highest_severity": mod.get("highest_severity"),
            "check_count": len(checks),
            "warning_count": m_warn,
            "fail_count": m_fail,
            "incomplete_count": m_inc,
        })
        for chk in checks:
            if not isinstance(chk, dict):
                continue
            cid = str(chk.get("id") or "")
            metrics = chk.get("metrics") if isinstance(chk.get("metrics"), dict) else {}
            if cid == "kernel.reboot_required" and isinstance(metrics.get("reboot_required"), bool):
                reboot_required = bool(metrics["reboot_required"])
            elif cid == "apt.pending_updates" and not chk.get("incomplete"):
                pending_updates = {
                    "upgradable_count": int(metrics.get("upgradable_count", 0) or 0),
                    "security_count": int(metrics.get("security_count", 0) or 0),
                }
            elif cid == "storage.disk_usage" and isinstance(metrics.get("max_used_percent"), (int, float)):
                disk_max_used_percent = float(metrics["max_used_percent"])
            elif cid == "memory.ram_usage" and isinstance(metrics.get("available_percent"), (int, float)):
                ram_available_percent = float(metrics["available_percent"])

            status = str(chk.get("status") or "")
            if status in ("FAIL", "WARNING"):
                alerts.append({
                    "id": cid,
                    "module": chk.get("module"),
                    "title": chk.get("title"),
                    "status": status,
                    "severity": chk.get("severity"),
                    "explanation": chk.get("explanation"),
                    "recommendation": chk.get("recommendation"),
                })

    alerts.sort(
        key=lambda a: (
            0 if a["status"] == "FAIL" else 1,
            -sev_rank.get(str(a.get("severity", "INFO")), 0),
            str(a.get("id", "")),
        )
    )

    return {
        "generated_at": report_dict.get("generated_at"),
        "os_supported": bool(report_dict.get("os_supported", False)),
        "overall_status": report_dict.get("overall_status"),
        "highest_severity": report_dict.get("highest_severity"),
        "health_score": health_score,
        "incomplete": bool(report_dict.get("incomplete", False)),
        "counts": {
            "total": total_count,
            "ok": ok_count,
            "warning": warn_count,
            "fail": fail_count,
            "incomplete": incomplete_count,
            "critical": critical_count,
        },
        "highlights": {
            "reboot_required": reboot_required,
            "pending_updates": pending_updates,
            "disk_max_used_percent": disk_max_used_percent,
            "ram_available_percent": ram_available_percent,
        },
        "modules": module_cards,
        "alerts": alerts[:5],
    }

