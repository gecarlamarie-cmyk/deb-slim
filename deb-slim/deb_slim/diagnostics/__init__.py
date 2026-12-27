"""Moteur de diagnostic système Debian 13 (strictement en lecture seule)."""

from deb_slim.diagnostics.models import (
    CATEGORIES,
    SCHEMA_VERSION,
    CheckStatus,
    DiagnosticCheck,
    DiagnosticReport,
    RemediationInfo,
    RemediationKind,
    Severity,
    SubmoduleReport,
)
from deb_slim.diagnostics.runner import (
    get_diagnostic_report,
    list_categories,
    run_all_diagnostics,
    run_diagnostic,
)

__all__ = [
    "CATEGORIES",
    "SCHEMA_VERSION",
    "CheckStatus",
    "DiagnosticCheck",
    "DiagnosticReport",
    "RemediationInfo",
    "RemediationKind",
    "Severity",
    "SubmoduleReport",
    "get_diagnostic_report",
    "list_categories",
    "run_all_diagnostics",
    "run_diagnostic",
]
