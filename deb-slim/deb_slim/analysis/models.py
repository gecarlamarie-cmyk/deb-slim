"""Modèles de données pour le moteur de recommandations et d'analyse L3.2."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

SCHEMA_VERSION = "1.0"


class EstimationConfidence(str, Enum):
    """Niveau de fiabilité d'une estimation d'espace récupérable."""

    EXACT = "EXACT"          # Blocs disque réels (st_blocks * 512) dédupliqués
    SIMULATED = "SIMULATED"  # Simulation APT / dpkg Installed-Size
    ESTIMATED = "ESTIMATED"  # Heuristique bornée (ex: journald --disk-usage)
    STATIC = "STATIC"        # Valeur statique de repli rules.yaml
    UNKNOWN = "UNKNOWN"      # Collecte échouée ou non mesurable


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def format_bytes_binary(num_bytes: int | float) -> str:
    """Formate une taille en unités binaires lisibles (B, KiB, MiB, GiB, TiB)."""
    value = max(0.0, float(num_bytes))
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    idx = 0
    while value >= 1024.0 and idx < len(units) - 1:
        value /= 1024.0
        idx += 1
    return f"{int(value)} B" if idx == 0 else f"{value:.2f} {units[idx]}"


@dataclass
class EstimationDetail:
    """Mesure structurée distinguant taille logique, usage disque et gain récupérable."""

    reclaimable_bytes: int
    disk_usage_bytes: int
    apparent_bytes: int
    min_bytes: int
    max_bytes: int
    size_human: str
    confidence: EstimationConfidence
    source: str
    measured_at: str = field(default_factory=utc_now_iso)
    item_count: int = 0
    deduplicated_bytes: int = 0
    truncated: bool = False
    mount_breakdown: dict[str, int] = field(default_factory=dict)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "reclaimable_bytes": self.reclaimable_bytes,
            "disk_usage_bytes": self.disk_usage_bytes,
            "apparent_bytes": self.apparent_bytes,
            "min_bytes": self.min_bytes,
            "max_bytes": self.max_bytes,
            "size_human": self.size_human,
            "confidence": self.confidence.value,
            "source": self.source,
            "measured_at": self.measured_at,
            "item_count": self.item_count,
            "deduplicated_bytes": self.deduplicated_bytes,
            "truncated": self.truncated,
            "mount_breakdown": dict(self.mount_breakdown),
            "note": self.note,
        }


@dataclass
class DetectorResult:
    """Enveloppe homogène retournée par chaque détecteur en lecture seule."""

    detector_id: str
    status: str  # OK | PARTIAL | FAILED | SKIPPED
    collected_at: str
    duration_ms: int
    findings: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "detector_id": self.detector_id,
            "status": self.status,
            "collected_at": self.collected_at,
            "duration_ms": max(0, int(self.duration_ms)),
            "findings": list(self.findings),
            "warnings": list(self.warnings),
            "metadata": dict(self.metadata),
            "truncated": self.truncated,
        }


@dataclass
class RecommendationItem:
    """Recommandation individuelle explicable produite pour un profil donné."""

    rule_id: str
    category: str
    action: str
    target: str
    risk: str
    profiles: list[str]
    eligible: bool
    proposed: bool
    auto_executable: bool  # TOUJOURS False (simulation + validation explicite obligatoires)
    requires_simulation: bool
    requires_explicit_opt_in: bool
    requires_reboot: bool
    blocked_reason: str | None
    selection_reason: str
    justification: str
    consequences: str
    explanation: str
    protection_conditions: list[str]
    conditions_met: dict[str, bool]
    risk_factors: list[str]
    warnings: list[str]
    estimation: EstimationDetail
    deduplicated_reclaimable_bytes: int
    apt_simulation: dict[str, Any] | None = None
    findings: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["estimation"] = self.estimation.to_dict()
        return data


@dataclass
class RecommendationReport:
    """Rapport complet produit par le moteur de recommandations L3.2."""

    schema_version: str
    generated_at: str
    profile: str
    default_profile: str
    read_only: bool
    auto_execution_allowed: bool  # TOUJOURS False
    total_rules: int
    proposed_count: int
    blocked_count: int
    skipped_count: int
    total_reclaimable_bytes: int
    total_reclaimable_min_bytes: int
    total_reclaimable_max_bytes: int
    total_reclaimable_human: str
    total_deduplicated_bytes: int
    total_folder_disk_bytes: int
    mount_totals: dict[str, int]
    has_unreliable_simulations: bool
    requires_reboot: bool
    recommendations: list[RecommendationItem]
    manual_items: list[dict[str, Any]]
    scanner_summary: dict[str, Any] | None
    detectors: dict[str, dict[str, Any]]
    warnings: list[str]
    profile_comparison: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "profile": self.profile,
            "default_profile": self.default_profile,
            "read_only": self.read_only,
            "auto_execution_allowed": self.auto_execution_allowed,
            "total_rules": self.total_rules,
            "proposed_count": self.proposed_count,
            "blocked_count": self.blocked_count,
            "skipped_count": self.skipped_count,
            "total_reclaimable_bytes": self.total_reclaimable_bytes,
            "total_reclaimable_min_bytes": self.total_reclaimable_min_bytes,
            "total_reclaimable_max_bytes": self.total_reclaimable_max_bytes,
            "total_reclaimable_human": self.total_reclaimable_human,
            "total_deduplicated_bytes": self.total_deduplicated_bytes,
            "total_folder_disk_bytes": self.total_folder_disk_bytes,
            "mount_totals": dict(self.mount_totals),
            "has_unreliable_simulations": self.has_unreliable_simulations,
            "requires_reboot": self.requires_reboot,
            "recommendations": [r.to_dict() for r in self.recommendations],
            "manual_items": list(self.manual_items),
            "scanner_summary": self.scanner_summary,
            "detectors": dict(self.detectors),
            "warnings": list(self.warnings),
            "profile_comparison": dict(self.profile_comparison),
        }
