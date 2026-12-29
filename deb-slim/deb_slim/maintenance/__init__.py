"""Moteur de maintenance programmée L5.2/L5.3 (timers systemd, alertes et rapports)."""

from deb_slim.maintenance.alerts import (
    ALERT_TRIGGERS,
    AlertEvent,
    AlertManager,
    AlertThresholds,
    redact_private_text,
)
from deb_slim.maintenance.engine import MaintenanceEngine
from deb_slim.maintenance.reports import (
    build_maintenance_report,
    export_report_html,
    export_report_json,
    render_report_html,
)
from deb_slim.maintenance.locks import (
    APT_CONFLICT_UNITS,
    APT_LOCK_FILES,
    DEFAULT_SCHEDULER_LOCK_PATH,
    ConflictReport,
    MaintenanceLock,
    MaintenanceLockError,
    check_apt_conflicts,
    check_external_deb_slim_locks,
)
from deb_slim.maintenance.models import (
    ALLOWED_CLEANUP_RULES,
    EXIT_BLOCKED,
    EXIT_CONFIG_ERROR,
    EXIT_DEFERRED,
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_PARTIAL,
    EXIT_TIMEOUT,
    FORBIDDEN_CLEANUP_ACTIONS,
    KIND_CLEANUP,
    KIND_READ_ONLY,
    ScheduledTaskSpec,
    build_default_tasks,
    is_rule_allowed_for_scheduled_cleanup,
)
from deb_slim.maintenance.store import MaintenanceStore
from deb_slim.maintenance.systemd_units import (
    SystemdManager,
    render_service_unit,
    render_timer_unit,
)

__all__ = [
    "ALERT_TRIGGERS",
    "ALLOWED_CLEANUP_RULES",
    "APT_CONFLICT_UNITS",
    "APT_LOCK_FILES",
    "AlertEvent",
    "AlertManager",
    "AlertThresholds",
    "ConflictReport",
    "DEFAULT_SCHEDULER_LOCK_PATH",
    "EXIT_BLOCKED",
    "EXIT_CONFIG_ERROR",
    "EXIT_DEFERRED",
    "EXIT_ERROR",
    "EXIT_INTERRUPTED",
    "EXIT_OK",
    "EXIT_PARTIAL",
    "EXIT_TIMEOUT",
    "FORBIDDEN_CLEANUP_ACTIONS",
    "KIND_CLEANUP",
    "KIND_READ_ONLY",
    "MaintenanceEngine",
    "MaintenanceLock",
    "MaintenanceLockError",
    "MaintenanceStore",
    "ScheduledTaskSpec",
    "SystemdManager",
    "build_default_tasks",
    "build_maintenance_report",
    "check_apt_conflicts",
    "check_external_deb_slim_locks",
    "export_report_html",
    "export_report_json",
    "is_rule_allowed_for_scheduled_cleanup",
    "redact_private_text",
    "render_report_html",
    "render_service_unit",
    "render_timer_unit",
]
