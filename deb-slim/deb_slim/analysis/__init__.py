"""Package d'analyse et de recommandations intelligentes deb-slim L3.2 (lecture seule)."""

from deb_slim.analysis.apt_analyzer import (
    analyze_orphan_packages,
    extract_apt_diagnostics_flags,
    query_installed_sizes_bytes,
    query_reverse_depends,
    simulate_apt_package_removal,
)
from deb_slim.analysis.detectors import (
    detect_app_caches,
    detect_duplicate_installers,
    detect_large_directories,
    detect_old_kernels,
    detect_running_process_names,
)
from deb_slim.analysis.execution import (
    ExecutionLock,
    ExecutionLockError,
    PreExecutionReport,
    build_pre_execution_report,
    execute_recommendations,
    validate_final_execution_guard,
)
from deb_slim.analysis.models import (
    SCHEMA_VERSION,
    DetectorResult,
    EstimationConfidence,
    EstimationDetail,
    RecommendationItem,
    RecommendationReport,
    format_bytes_binary,
)
from deb_slim.analysis.recommender import (
    build_recommendations,
    explain_recommendation,
    summarize_profiles,
)
from deb_slim.analysis.size_estimator import (
    InodeTracker,
    estimate_apt_archive_cache,
    estimate_apt_lists_cache,
    estimate_journal_vacuum,
    measure_paths_disk_usage,
)

__all__ = [
    "SCHEMA_VERSION",
    "DetectorResult",
    "EstimationConfidence",
    "EstimationDetail",
    "ExecutionLock",
    "ExecutionLockError",
    "InodeTracker",
    "PreExecutionReport",
    "RecommendationItem",
    "RecommendationReport",
    "analyze_orphan_packages",
    "build_pre_execution_report",
    "build_recommendations",
    "detect_app_caches",
    "detect_duplicate_installers",
    "detect_large_directories",
    "detect_old_kernels",
    "detect_running_process_names",
    "estimate_apt_archive_cache",
    "estimate_apt_lists_cache",
    "estimate_journal_vacuum",
    "execute_recommendations",
    "explain_recommendation",
    "extract_apt_diagnostics_flags",
    "format_bytes_binary",
    "measure_paths_disk_usage",
    "query_installed_sizes_bytes",
    "query_reverse_depends",
    "simulate_apt_package_removal",
    "summarize_profiles",
    "validate_final_execution_guard",
]
