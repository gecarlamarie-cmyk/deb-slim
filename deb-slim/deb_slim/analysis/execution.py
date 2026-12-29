"""Parcours d'exécution intelligent L3.3 avec rapport préalable, contrôle final,
verrou exclusif, snapshot conditionnel, journalisation et vérification post-exécution.

Garanties strictes :
- Aucun profil ne peut contourner les protections (règles BLOQUÉ ou opt-in refusées).
- Aucune suppression automatique sans autorisation explicite (`confirm_execution=True`
  et `confirm_sensitive=True` si des opérations sensibles sont sélectionnées).
- Simulation systématique et revalidation fraîche immédiatement avant exécution.
- Verrou exclusif `fcntl.flock` empêchant deux exécutions simultanées.
- Gestion honnête des échecs partiels (`PARTIAL_ERROR`) et interruptions (`INTERRUPTED`).
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from deb_slim.analysis.models import (
    RecommendationItem,
    RecommendationReport,
    format_bytes_binary,
    utc_now_iso,
)
from deb_slim.analysis.recommender import build_recommendations
from deb_slim.analysis.size_estimator import detect_mount_point, expand_glob_safe
from deb_slim.executor import run_rules
from deb_slim.logger import get_logger, record_run
from deb_slim.meta_detector import GNOME_CRITICAL_PACKAGES
from deb_slim.rules_engine import (
    DEFAULT_PROFILE,
    DEFAULT_PROTECTED_PACKAGES,
    DEFAULT_PROTECTED_PATHS,
    RISK_BLOCKED,
    RISK_WARN,
    CleaningProfile,
    RuleItem,
    build_rules_list,
    is_path_protected,
    load_rules_config,
    normalize_profile,
)
from deb_slim.snapshot import create_snapshot, rotate_snapshots

DEFAULT_EXECUTION_LOCK_PATH = Path("/run/deb-slim/execution.lock")
FALLBACK_EXECUTION_LOCK_PATH = Path.home() / ".local" / "share" / "deb-slim" / "execution.lock"

_SENSITIVE_ACTIONS: frozenset[str] = frozenset({"apt", "kernel", "gnome_minimal"})
_SENSITIVE_RISK_FACTORS: frozenset[str] = frozenset({
    "IRREVERSIBLE",
    "USER_HISTORY",
    "REBOOT_REQUIRED",
    "APT_CASCADE",
    "OFFLINE_IMPACT",
    "FUNCTIONAL_IMPACT",
    "UNEXPECTED_APT_CHANGES",
})
_SNAPSHOT_REQUIRED_ACTIONS: frozenset[str] = frozenset({"apt", "kernel", "gnome_minimal", "system"})


def _merge_protections(defaults: tuple[str, ...], configured: Any) -> list[str]:
    merged = list(defaults)
    if isinstance(configured, (list, tuple)):
        for entry in configured:
            text = str(entry).strip()
            if text and text not in merged:
                merged.append(text)
    return merged


def _select_lock_path(explicit: Path | str | None = None) -> Path:
    if explicit is not None:
        return Path(explicit)
    for candidate in (
        DEFAULT_EXECUTION_LOCK_PATH,
        FALLBACK_EXECUTION_LOCK_PATH,
        Path(tempfile.gettempdir()) / "deb-slim-execution.lock",
    ):
        try:
            candidate.parent.mkdir(parents=True, exist_ok=True)
            with candidate.open("a", encoding="utf-8"):
                pass
            return candidate
        except OSError:
            continue
    return Path(tempfile.gettempdir()) / "deb-slim-execution.lock"


class ExecutionLockError(RuntimeError):
    """Levée lorsqu'une autre exécution deb-slim détient déjà le verrou."""


class ExecutionLock:
    """Verrou exclusif non bloquant empêchant les exécutions simultanées."""

    def __init__(self, lock_path: Path | str | None = None) -> None:
        self.lock_path = _select_lock_path(lock_path)
        self._fd: int | None = None

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise ExecutionLockError(
                f"Une autre exécution deb-slim est déjà en cours (verrou : {self.lock_path})."
            ) from exc
        except OSError as exc:
            os.close(fd)
            raise ExecutionLockError(
                f"Impossible d'acquérir le verrou d'exécution {self.lock_path} : {exc}"
            ) from exc
        self._fd = fd
        try:
            os.ftruncate(fd, 0)
            os.write(fd, f"{os.getpid()}\n{utc_now_iso()}\n".encode("utf-8"))
        except OSError:
            pass

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass

    def __enter__(self) -> ExecutionLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def _is_sensitive_item(item: RecommendationItem) -> bool:
    """Détermine si une recommandation exige une confirmation explicite dédiée."""
    if item.risk == RISK_WARN:
        return True
    if item.action in _SENSITIVE_ACTIONS:
        return True
    if item.requires_explicit_opt_in or item.requires_reboot:
        return True
    if any(factor in _SENSITIVE_RISK_FACTORS for factor in item.risk_factors):
        return True
    return False


def _snapshot_needed_for_items(items: list[RecommendationItem]) -> bool:
    """Indique si un snapshot dpkg préalable est requis pour les actions retenues."""
    for item in items:
        if item.action in _SNAPSHOT_REQUIRED_ACTIONS:
            return True
    return False


def _collect_affected_packages(item: RecommendationItem) -> list[str]:
    packages: list[str] = []
    if item.apt_simulation and isinstance(item.apt_simulation, dict):
        for pkg in item.apt_simulation.get("removed") or []:
            if pkg and pkg not in packages:
                packages.append(str(pkg))
        for pkg in item.apt_simulation.get("unexpected_installs") or []:
            if pkg and pkg not in packages:
                packages.append(str(pkg))
    if item.action == "apt" and item.target and item.target not in packages:
        packages.append(item.target)
    if item.action == "kernel":
        for f in item.findings:
            for pkg in f.get("packages") or []:
                if pkg and pkg not in packages:
                    packages.append(str(pkg))
    return packages


def _collect_affected_files(
    item: RecommendationItem,
    protected_paths: list[str],
) -> list[str]:
    files: list[str] = []
    if item.category == "duplicate_apps":
        for f in item.findings:
            if f.get("confirmed") and f.get("path"):
                p = str(f["path"])
                if not is_path_protected(p, protected_paths)[0] and p not in files:
                    files.append(p)
    elif item.action in ("file", "dir"):
        for match in expand_glob_safe(item.target):
            if not is_path_protected(match, protected_paths)[0] and match not in files:
                files.append(match)
    elif item.rule_id == "apt-clean":
        files.append("/var/cache/apt/archives/*")
    elif item.rule_id == "apt-lists":
        files.append("/var/lib/apt/lists/*")
    return files


def _compact_action(item: RecommendationItem) -> dict[str, Any]:
    return {
        "rule_id": item.rule_id,
        "category": item.category,
        "action": item.action,
        "target": item.target,
        "risk": item.risk,
        "sensitive": _is_sensitive_item(item),
        "requires_simulation": item.requires_simulation,
        "requires_reboot": item.requires_reboot,
        "requires_explicit_opt_in": item.requires_explicit_opt_in,
        "estimated_bytes": item.deduplicated_reclaimable_bytes,
        "estimated_human": item.estimation.size_human,
        "confidence": item.estimation.confidence.value,
        "risk_factors": list(item.risk_factors),
        "warnings": list(item.warnings),
        "explanation": item.explanation,
        "justification": item.justification,
        "consequences": item.consequences,
    }


@dataclass
class PreExecutionReport:
    """Rapport complet produit AVANT toute exécution (lecture seule)."""

    generated_at: str
    profile: str
    read_only: bool
    report_digest: str
    proposed_actions: list[dict[str, Any]]
    selected_actions: list[dict[str, Any]]
    estimated_reclaim_bytes: int
    estimated_reclaim_min_bytes: int
    estimated_reclaim_max_bytes: int
    estimated_reclaim_human: str
    deduplicated_bytes: int
    folder_disk_bytes: int
    mount_totals: dict[str, int]
    risks: dict[str, Any]
    affected_packages: list[str]
    affected_files: list[str]
    simulation_results: dict[str, dict[str, Any]]
    all_simulations_reliable: bool
    all_simulations_safe: bool
    protected_elements: dict[str, list[str]]
    blocking_reasons: list[dict[str, str]]
    sensitive_rule_ids: list[str]
    requires_sensitive_confirmation: bool
    snapshot_required: bool
    requires_reboot: bool
    warnings: list[str]
    profile_comparison: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_pre_execution_report(
    config: dict[str, Any] | None = None,
    *,
    profile: str | CleaningProfile | None = DEFAULT_PROFILE,
    selected_ids: set[str] | list[str] | None = None,
    scan_result: dict[str, Any] | list[dict[str, Any]] | None = None,
    diagnostic_report: dict[str, Any] | None = None,
    rules: list[RuleItem] | None = None,
    recommendation_report: RecommendationReport | None = None,
    run_apt_simulations: bool = True,
    run_detectors: bool = True,
    min_duplicate_age_seconds: float = 86_400.0,
) -> PreExecutionReport:
    """Construit le rapport avant exécution complet à partir des recommandations L3.2.

    Aucun profil ni aucune liste `selected_ids` ne peut inclure une règle bloquée,
    dangereuse ou nécessitant un opt-in manuel non validé.
    """
    chosen_profile = normalize_profile(profile)
    cfg = config if config is not None else load_rules_config()
    protected_paths = _merge_protections(DEFAULT_PROTECTED_PATHS, cfg.get("protected_paths"))
    protected_packages = _merge_protections(
        (*DEFAULT_PROTECTED_PACKAGES, *GNOME_CRITICAL_PACKAGES),
        cfg.get("protected_packages"),
    )

    rec_report = (
        recommendation_report
        if recommendation_report is not None
        else build_recommendations(
            cfg,
            profile=chosen_profile,
            scan_result=scan_result,
            diagnostic_report=diagnostic_report,
            rules=rules,
            run_apt_simulations=run_apt_simulations,
            run_detectors=run_detectors,
            min_duplicate_age_seconds=min_duplicate_age_seconds,
        )
    )

    by_id = {item.rule_id: item for item in rec_report.recommendations}
    proposed_items = [item for item in rec_report.recommendations if item.proposed]
    proposed_actions = [_compact_action(item) for item in proposed_items]

    # Déterminer la sélection demandée : si None, reflète les propositions du profil.
    requested_ids = (
        [item.rule_id for item in proposed_items]
        if selected_ids is None
        else list(dict.fromkeys(str(rid).strip() for rid in selected_ids if str(rid).strip()))
    )

    selected_items: list[RecommendationItem] = []
    blocking_reasons: list[dict[str, str]] = []
    protected_matched_paths: list[str] = []
    protected_matched_packages: list[str] = []

    for rid in requested_ids:
        item = by_id.get(rid)
        if item is None:
            blocking_reasons.append({
                "rule_id": rid,
                "reason": f"Règle inconnue : '{rid}'.",
            })
            continue
        if item.risk == RISK_BLOCKED or item.blocked_reason:
            reason = item.blocked_reason or "Règle bloquée par les protections."
            blocking_reasons.append({"rule_id": rid, "reason": reason})
            if item.action in ("file", "dir"):
                protected_matched_paths.append(item.target)
            elif item.action in ("apt", "gnome_minimal"):
                protected_matched_packages.append(item.target)
            continue
        if item.requires_explicit_opt_in:
            blocking_reasons.append({
                "rule_id": rid,
                "reason": "Action manuelle explicite requise (jamais sélectionnée par un profil).",
            })
            continue
        if not item.eligible:
            blocking_reasons.append({
                "rule_id": rid,
                "reason": item.selection_reason or "Règle non éligible.",
            })
            continue
        if selected_ids is not None and item.rule_id not in selected_ids:
            continue
        # Contrôle explicite si la simulation APT est absente/non fiable/non sûre.
        if item.apt_simulation is not None:
            if not item.apt_simulation.get("reliable"):
                blocking_reasons.append({
                    "rule_id": rid,
                    "reason": f"Simulation APT non fiable : {item.apt_simulation.get('reason')}",
                })
                continue
            if not item.apt_simulation.get("safe"):
                blocking_reasons.append({
                    "rule_id": rid,
                    "reason": f"Simulation APT refusée : {item.apt_simulation.get('reason')}",
                })
                continue
        selected_items.append(item)

    # Recenser également les éléments protégés détectés sur tout le périmètre.
    for item in rec_report.recommendations:
        if item.risk == RISK_BLOCKED:
            if item.action in ("file", "dir") and item.target not in protected_matched_paths:
                protected_matched_paths.append(item.target)
            elif item.action in ("apt", "gnome_minimal") and item.target not in protected_matched_packages:
                protected_matched_packages.append(item.target)
            if not any(b["rule_id"] == item.rule_id for b in blocking_reasons):
                blocking_reasons.append({
                    "rule_id": item.rule_id,
                    "reason": item.blocked_reason or "Protégé.",
                })

    large_dir_det = rec_report.detectors.get("large_dir_detector") or {}
    scanner_protected: list[str] = [
        str(f["path"])
        for f in (large_dir_det.get("findings") or [])
        if isinstance(f, dict) and f.get("classification") == "PROTÉGÉ" and f.get("path")
    ]

    affected_packages: list[str] = []
    affected_files: list[str] = []
    simulation_results: dict[str, dict[str, Any]] = {}
    all_reliable = True
    all_safe = True
    est_bytes = 0
    est_min = 0
    est_max = 0
    dedup_bytes = 0
    folder_disk = 0
    mount_totals: dict[str, int] = {}
    risk_counts: dict[str, int] = {"SÛR": 0, "ATTENTION": 0, "BLOQUÉ": 0}
    risk_factors: set[str] = set()
    sensitive_ids: list[str] = []
    requires_reboot = False
    warnings: list[str] = list(rec_report.warnings)

    for item in selected_items:
        est_bytes += item.deduplicated_reclaimable_bytes
        est_min += item.estimation.min_bytes
        est_max += item.estimation.max_bytes
        dedup_bytes += item.estimation.deduplicated_bytes
        folder_disk += item.estimation.disk_usage_bytes
        for mp, val in item.estimation.mount_breakdown.items():
            mount_totals[mp] = mount_totals.get(mp, 0) + val

        risk_counts[item.risk] = risk_counts.get(item.risk, 0) + 1
        risk_factors.update(item.risk_factors)
        if _is_sensitive_item(item):
            sensitive_ids.append(item.rule_id)
        if item.requires_reboot:
            requires_reboot = True
        warnings.extend(item.warnings)

        for pkg in _collect_affected_packages(item):
            if pkg not in affected_packages:
                affected_packages.append(pkg)
        for path_str in _collect_affected_files(item, protected_paths):
            if path_str not in affected_files:
                affected_files.append(path_str)

        if item.apt_simulation is not None:
            rel = bool(item.apt_simulation.get("reliable", False))
            safe = bool(item.apt_simulation.get("safe", False))
            simulation_results[item.rule_id] = {
                "kind": "apt",
                "status": item.apt_simulation.get("status"),
                "reliable": rel,
                "safe": safe,
                "removed": list(item.apt_simulation.get("removed") or []),
                "unexpected_removals": list(item.apt_simulation.get("unexpected_removals") or []),
                "unexpected_installs": list(item.apt_simulation.get("unexpected_installs") or []),
                "conflicts": list(item.apt_simulation.get("conflicts") or []),
                "reason": item.apt_simulation.get("reason"),
            }
            if not rel:
                all_reliable = False
            if not safe:
                all_safe = False
        else:
            sim_ok = item.estimation.confidence.value != "UNKNOWN"
            simulation_results[item.rule_id] = {
                "kind": item.action,
                "status": "SIMULATED_OK" if sim_ok else "ESTIMATION_UNAVAILABLE",
                "reliable": sim_ok or not item.requires_simulation,
                "safe": True,
                "estimated_bytes": item.deduplicated_reclaimable_bytes,
                "confidence": item.estimation.confidence.value,
                "reason": item.estimation.note or item.selection_reason,
            }
            if item.requires_simulation and not sim_ok:
                all_reliable = False

    # Empreinte canonique du rapport pour vérifier qu'il n'a pas changé entre aperçu et exécution.
    digest_payload = {
        "profile": chosen_profile,
        "selected_ids": [i.rule_id for i in selected_items],
        "affected_packages": affected_packages,
        "affected_files": affected_files,
        "estimated_reclaim_bytes": est_bytes,
    }
    digest = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    return PreExecutionReport(
        generated_at=utc_now_iso(),
        profile=chosen_profile,
        read_only=True,
        report_digest=digest,
        proposed_actions=proposed_actions,
        selected_actions=[_compact_action(i) for i in selected_items],
        estimated_reclaim_bytes=est_bytes,
        estimated_reclaim_min_bytes=est_min,
        estimated_reclaim_max_bytes=est_max,
        estimated_reclaim_human=format_bytes_binary(est_bytes),
        deduplicated_bytes=dedup_bytes,
        folder_disk_bytes=folder_disk,
        mount_totals=mount_totals,
        risks={
            "counts": risk_counts,
            "factors": sorted(risk_factors),
            "requires_reboot": requires_reboot,
            "has_sensitive_operations": bool(sensitive_ids),
            "sensitive_count": len(sensitive_ids),
        },
        affected_packages=affected_packages,
        affected_files=affected_files,
        simulation_results=simulation_results,
        all_simulations_reliable=all_reliable,
        all_simulations_safe=all_safe,
        protected_elements={
            "configured_paths": protected_paths,
            "configured_packages": protected_packages,
            "blocked_rule_paths": protected_matched_paths,
            "blocked_rule_packages": protected_matched_packages,
            "scanner_protected_paths": scanner_protected,
        },
        blocking_reasons=blocking_reasons,
        sensitive_rule_ids=sensitive_ids,
        requires_sensitive_confirmation=bool(sensitive_ids),
        snapshot_required=_snapshot_needed_for_items(selected_items),
        requires_reboot=requires_reboot,
        warnings=list(dict.fromkeys(w for w in warnings if w)),
        profile_comparison=dict(rec_report.profile_comparison),
    )


def validate_final_execution_guard(
    report: PreExecutionReport,
    *,
    requested_ids: set[str] | list[str] | None = None,
    confirm_execution: bool = False,
    confirm_sensitive: bool = False,
    expected_digest: str | None = None,
) -> dict[str, Any]:
    """Contrôle final fail-closed immédiatement avant toute exécution réelle."""
    errors: list[str] = []

    if not confirm_execution:
        errors.append("Autorisation explicite manquante (confirm_execution=True requis).")

    if not report.selected_actions:
        errors.append("Aucune action éligible sélectionnée pour l'exécution.")

    if requested_ids is not None:
        req_set = {str(r).strip() for r in requested_ids if str(r).strip()}
        selected_set = {str(a["rule_id"]) for a in report.selected_actions}
        refused = sorted(req_set - selected_set)
        if refused:
            errors.append(
                "Certaines règles demandées sont bloquées, inconnues ou non éligibles : "
                + ", ".join(refused)
            )

    if not report.all_simulations_reliable:
        errors.append("Au moins une simulation préalable est incomplète ou non fiable.")

    if not report.all_simulations_safe:
        errors.append("Au moins une simulation préalable signale un risque critique ou bloqué.")

    if report.requires_sensitive_confirmation and not confirm_sensitive:
        errors.append(
            "Confirmation explicite requise pour les opérations sensibles : "
            + ", ".join(report.sensitive_rule_ids)
        )

    if expected_digest is not None and expected_digest != report.report_digest:
        errors.append(
            "Le rapport revalidé diffère de l'aperçu initial (report_digest modifié) : "
            "relancez une simulation."
        )

    return {
        "allowed": len(errors) == 0,
        "errors": errors,
        "checked_at": utc_now_iso(),
        "report_digest": report.report_digest,
    }


def _snapshot_mount_free_bytes(mounts: list[str]) -> dict[str, int]:
    free_map: dict[str, int] = {}
    unique = sorted(set(mounts) | {"/"})
    for mp in unique:
        try:
            if Path(mp).exists():
                free_map[mp] = int(shutil.disk_usage(mp).free)
        except OSError:
            continue
    return free_map


def _is_pkg_still_installed(pkg: str) -> bool | None:
    try:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Status}", pkg],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return False
    return "install ok installed" in proc.stdout


def _check_apt_health_after() -> tuple[bool | None, str]:
    try:
        proc = subprocess.run(
            ["apt-get", "check", "-s"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        return None, str(exc)
    if proc.returncode == 0:
        return True, "Dépendances APT cohérentes."
    return False, (proc.stderr.strip() or proc.stdout.strip() or f"code {proc.returncode}")


def _verify_post_execution(
    *,
    executed_items: list[dict[str, Any]],
    affected_files_before: list[str],
    affected_packages_executed: list[str],
    protected_existing_before: list[str],
    free_before: dict[str, int],
    ran_apt_actions: bool,
) -> dict[str, Any]:
    """Vérifications post-exécution honnêtes (fichiers, paquets, santé APT, espace réel)."""
    free_after = _snapshot_mount_free_bytes(list(free_before.keys()))
    mount_deltas: dict[str, int] = {}
    actual_reclaimed = 0
    for mp, before_val in free_before.items():
        if mp in free_after:
            delta = free_after[mp] - before_val
            mount_deltas[mp] = delta
            if delta > 0:
                actual_reclaimed += delta

    remaining_files: list[str] = []
    for raw_path in affected_files_before:
        if raw_path.endswith("/*"):
            continue
        if Path(raw_path).exists() or Path(raw_path).is_symlink():
            remaining_files.append(raw_path)

    remaining_packages: list[str] = []
    for pkg in affected_packages_executed:
        still = _is_pkg_still_installed(pkg)
        if still is True:
            remaining_packages.append(pkg)

    missing_protected: list[str] = []
    for p_path in protected_existing_before:
        if not Path(p_path).exists() and not Path(p_path).is_symlink():
            missing_protected.append(p_path)

    apt_health_ok: bool | None = None
    apt_health_detail = "Non requis (aucune action APT exécutée)."
    if ran_apt_actions:
        apt_health_ok, apt_health_detail = _check_apt_health_after()

    verified_ok = (
        not remaining_files
        and not remaining_packages
        and not missing_protected
        and (apt_health_ok is not False)
    )
    return {
        "verified": verified_ok,
        "free_before_bytes": free_before,
        "free_after_bytes": free_after,
        "mount_deltas_bytes": mount_deltas,
        "actual_reclaimed_bytes": actual_reclaimed,
        "actual_reclaimed_human": format_bytes_binary(actual_reclaimed),
        "remaining_files": remaining_files,
        "remaining_packages": remaining_packages,
        "missing_protected_paths": missing_protected,
        "apt_health_ok": apt_health_ok,
        "apt_health_detail": apt_health_detail,
        "executed_items_count": len(executed_items),
        "checked_at": utc_now_iso(),
    }


def execute_recommendations(
    config: dict[str, Any] | None = None,
    *,
    profile: str | CleaningProfile | None = DEFAULT_PROFILE,
    selected_ids: set[str] | list[str] | None = None,
    scan_result: dict[str, Any] | list[dict[str, Any]] | None = None,
    diagnostic_report: dict[str, Any] | None = None,
    rules: list[RuleItem] | None = None,
    dry_run: bool = True,
    confirm_execution: bool = False,
    confirm_sensitive: bool = False,
    expected_digest: str | None = None,
    run_apt_simulations: bool = True,
    run_detectors: bool = True,
    lock_path: Path | str | None = None,
    min_duplicate_age_seconds: float = 86_400.0,
) -> dict[str, Any]:
    """Orchestre le parcours complet L3.3 :
    1. Rapport avant exécution (revalidation fraîche si `dry_run=False`).
    2. Contrôle final fail-closed (autorisations, simulations, blocages, empreinte).
    3. Acquisition du verrou exclusif (empêche toute exécution simultanée).
    4. Snapshot dpkg bloquant lorsque nécessaire.
    5. Exécution règle par règle (avec gestion des échecs partiels et interruptions).
    6. Vérification post-exécution (espace réel statvfs, fichiers/paquets, santé APT).
    7. Journalisation complète dans les logs et l'historique JSONL.
    """
    logger = get_logger()
    chosen_profile = normalize_profile(profile)
    cfg = config if config is not None else load_rules_config()
    protected_paths = _merge_protections(DEFAULT_PROTECTED_PATHS, cfg.get("protected_paths"))
    protected_packages = _merge_protections(
        (*DEFAULT_PROTECTED_PACKAGES, *GNOME_CRITICAL_PACKAGES),
        cfg.get("protected_packages"),
    )
    rule_list = list(rules) if rules is not None else build_rules_list(cfg)
    rule_by_id = {r.id: r for r in rule_list}

    # Étape 1 : génération / revalidation immédiate du rapport avant exécution.
    pre_report = build_pre_execution_report(
        cfg,
        profile=chosen_profile,
        selected_ids=selected_ids,
        scan_result=scan_result,
        diagnostic_report=diagnostic_report,
        rules=rule_list,
        run_apt_simulations=run_apt_simulations,
        run_detectors=run_detectors,
        min_duplicate_age_seconds=min_duplicate_age_seconds,
    )

    if dry_run:
        logger.info(
            "SIMULATION L3.3 profil=%s — %d proposée(s), %d sélectionnée(s), gain estimé=%s",
            chosen_profile,
            len(pre_report.proposed_actions),
            len(pre_report.selected_actions),
            pre_report.estimated_reclaim_human,
        )
        return {
            "mode": "DRY-RUN",
            "status": "SIMULATED",
            "dry_run": True,
            "profile": chosen_profile,
            "pre_execution_report": pre_report.to_dict(),
            "final_guard": None,
            "snapshot_path": None,
            "lock_acquired": False,
            "completed_ids": [],
            "failed_ids": [],
            "skipped_ids": [],
            "interrupted_ids": [],
            "not_executed_ids": [a["rule_id"] for a in pre_report.selected_actions],
            "items": [],
            "verification": None,
            "error": None,
        }

    # Étape 2 : contrôle final avant toute modification réelle.
    guard = validate_final_execution_guard(
        pre_report,
        requested_ids=selected_ids,
        confirm_execution=confirm_execution,
        confirm_sensitive=confirm_sensitive,
        expected_digest=expected_digest,
    )
    if not guard["allowed"]:
        msg = "Contrôle final refusé : " + " | ".join(guard["errors"])
        logger.warning("REFUS EXÉCUTION L3.3 profil=%s — %s", chosen_profile, msg)
        record_run({
            "mode": "APPLY",
            "engine": "smart-l3.3",
            "profile": chosen_profile,
            "status": "REFUSED",
            "report_digest": pre_report.report_digest,
            "errors": guard["errors"],
            "selected_ids": [a["rule_id"] for a in pre_report.selected_actions],
            "estimated_bytes": pre_report.estimated_reclaim_bytes,
            "actual_reclaimed_bytes": 0,
            "snapshot_path": None,
        })
        return {
            "mode": "APPLY",
            "status": "REFUSED",
            "dry_run": False,
            "profile": chosen_profile,
            "pre_execution_report": pre_report.to_dict(),
            "final_guard": guard,
            "snapshot_path": None,
            "lock_acquired": False,
            "completed_ids": [],
            "failed_ids": [],
            "skipped_ids": [],
            "interrupted_ids": [],
            "not_executed_ids": [a["rule_id"] for a in pre_report.selected_actions],
            "items": [],
            "verification": None,
            "error": msg,
        }

    # Étape 3 : acquisition du verrou exclusif.
    lock = ExecutionLock(lock_path=lock_path)
    try:
        lock.acquire()
    except ExecutionLockError as exc:
        logger.warning("VERROU ACTIF L3.3 : %s", exc)
        record_run({
            "mode": "APPLY",
            "engine": "smart-l3.3",
            "profile": chosen_profile,
            "status": "LOCKED",
            "report_digest": pre_report.report_digest,
            "error": str(exc),
            "selected_ids": [a["rule_id"] for a in pre_report.selected_actions],
            "estimated_bytes": pre_report.estimated_reclaim_bytes,
            "actual_reclaimed_bytes": 0,
            "snapshot_path": None,
        })
        return {
            "mode": "APPLY",
            "status": "LOCKED",
            "dry_run": False,
            "profile": chosen_profile,
            "pre_execution_report": pre_report.to_dict(),
            "final_guard": guard,
            "snapshot_path": None,
            "lock_acquired": False,
            "completed_ids": [],
            "failed_ids": [],
            "skipped_ids": [],
            "interrupted_ids": [],
            "not_executed_ids": [a["rule_id"] for a in pre_report.selected_actions],
            "items": [],
            "verification": None,
            "error": str(exc),
        }

    snapshot_path: str | None = None
    completed_ids: list[str] = []
    failed_ids: list[str] = []
    skipped_ids: list[str] = []
    interrupted_ids: list[str] = []
    not_executed_ids: list[str] = []
    items: list[dict[str, Any]] = []
    status = "OK"
    error_msg: str | None = None
    verification: dict[str, Any] | None = None
    executed_packages: list[str] = []
    ran_apt_actions = False

    ordered_ids = [a["rule_id"] for a in pre_report.selected_actions]
    free_before = _snapshot_mount_free_bytes(list(pre_report.mount_totals.keys()))
    files_before = [p for p in pre_report.affected_files if not p.endswith("/*") and (Path(p).exists() or Path(p).is_symlink())]
    protected_existing_before = [
        p
        for p in pre_report.protected_elements.get("scanner_protected_paths", [])
        if Path(p).exists() or Path(p).is_symlink()
    ]

    try:
        # Étape 4 : snapshot dpkg v2 préalable lorsque nécessaire (échec bloquant), puis rotation post-commit.
        if pre_report.snapshot_required:
            try:
                enabled_rules_payload = [
                    rule_by_id[rid].to_dict() for rid in ordered_ids if rid in rule_by_id
                ]
                meta_path = create_snapshot(
                    enabled_rules=enabled_rules_payload,
                    trigger_type="pre_apply",
                    profile=chosen_profile,
                    pre_execution_digest=pre_report.report_digest,
                )
                snapshot_path = str(meta_path)
                logger.info("Snapshot préalable L3.3 créé : %s", snapshot_path)
            except Exception as exc:
                error_msg = f"Échec création snapshot préalable (application annulée) : {exc}"
                logger.error(error_msg)
                status = "ERROR"
                not_executed_ids = list(ordered_ids)
                return {
                    "mode": "APPLY",
                    "status": status,
                    "dry_run": False,
                    "profile": chosen_profile,
                    "pre_execution_report": pre_report.to_dict(),
                    "final_guard": guard,
                    "snapshot_path": None,
                    "lock_acquired": True,
                    "completed_ids": completed_ids,
                    "failed_ids": failed_ids,
                    "skipped_ids": skipped_ids,
                    "interrupted_ids": interrupted_ids,
                    "not_executed_ids": not_executed_ids,
                    "items": items,
                    "verification": None,
                    "error": error_msg,
                }
            try:
                rotate_snapshots()
            except Exception as exc:
                logger.warning("Erreur rotation snapshots : %s", exc)

        # Étape 5 : exécution règle par règle avec isolation des erreurs et interruptions.
        logger.info(
            "Démarrage EXÉCUTION L3.3 profil=%s — %d action(s), digest=%s, snapshot=%s",
            chosen_profile,
            len(ordered_ids),
            pre_report.report_digest[:12],
            snapshot_path or "non requis",
        )
        for idx, rid in enumerate(ordered_ids):
            rule = rule_by_id.get(rid)
            if rule is None:
                skipped_ids.append(rid)
                continue
            try:
                sub = run_rules(
                    rules=[rule],
                    selected_ids={rid},
                    dry_run=False,
                    protected_paths=protected_paths,
                    protected_packages=protected_packages,
                    create_snapshot_before_apply=False,
                    write_history=False,
                )
            except KeyboardInterrupt:
                interrupted_ids.append(rid)
                not_executed_ids = ordered_ids[idx + 1 :]
                status = "INTERRUPTED"
                error_msg = f"Exécution interrompue par l'utilisateur sur '{rid}'."
                logger.warning(
                    "INTERRUPTION L3.3 sur %s — %d terminée(s), %d non exécutée(s)",
                    rid,
                    len(completed_ids),
                    len(not_executed_ids),
                )
                break
            except Exception as exc:
                failed_ids.append(rid)
                logger.error("Erreur inattendue sur %s : %s", rid, exc)
                items.append({
                    "id": rid,
                    "category": rule.category,
                    "target": rule.target,
                    "decision": "ERREUR",
                    "status": "Exception pendant exécution",
                    "bytes": 0,
                    "size_human": "0 B",
                    "detail": str(exc),
                })
                continue

            sub_items = sub.get("items") or []
            items.extend(sub_items)
            err_cnt = int(sub.get("error_count", 0) or 0)
            rem_cnt = int(sub.get("removed_count", 0) or 0)
            if err_cnt > 0:
                failed_ids.append(rid)
                if rule.action in ("apt", "kernel", "gnome_minimal"):
                    ran_apt_actions = True
            elif rem_cnt > 0:
                completed_ids.append(rid)
                if rule.action in ("apt", "kernel", "gnome_minimal"):
                    ran_apt_actions = True
                    sim_info = pre_report.simulation_results.get(rid) or {}
                    for pkg in sim_info.get("removed") or []:
                        if pkg not in executed_packages:
                            executed_packages.append(str(pkg))
                    if rule.action == "apt" and rule.target not in executed_packages:
                        executed_packages.append(rule.target)
            else:
                skipped_ids.append(rid)

        if status != "INTERRUPTED":
            if failed_ids and completed_ids:
                status = "PARTIAL_ERROR"
                error_msg = f"{len(failed_ids)} échec(s) sur {len(ordered_ids)} action(s)."
            elif failed_ids:
                status = "ERROR"
                error_msg = f"Toutes les actions en échec ({len(failed_ids)})."
            else:
                status = "OK"

        # Étape 6 : vérification post-exécution.
        verification = _verify_post_execution(
            executed_items=items,
            affected_files_before=files_before,
            affected_packages_executed=executed_packages,
            protected_existing_before=protected_existing_before,
            free_before=free_before,
            ran_apt_actions=ran_apt_actions,
        )
        if not verification["verified"] and status == "OK":
            status = "PARTIAL_ERROR"
            error_msg = "Vérification post-exécution incomplète (fichiers, paquets ou état APT restants)."
            logger.warning("ALERTE VÉRIFICATION POST-EXÉCUTION L3.3 : %s", error_msg)

        logger.info(
            "Fin EXÉCUTION L3.3 profil=%s statut=%s — %d OK, %d échec(s), %d ignorée(s), %d interrompue(s), réel=%s (estimé=%s)",
            chosen_profile,
            status,
            len(completed_ids),
            len(failed_ids),
            len(skipped_ids),
            len(interrupted_ids),
            verification["actual_reclaimed_human"],
            pre_report.estimated_reclaim_human,
        )
        return {
            "mode": "APPLY",
            "status": status,
            "dry_run": False,
            "profile": chosen_profile,
            "pre_execution_report": pre_report.to_dict(),
            "final_guard": guard,
            "snapshot_path": snapshot_path,
            "lock_acquired": True,
            "completed_ids": completed_ids,
            "failed_ids": failed_ids,
            "skipped_ids": skipped_ids,
            "interrupted_ids": interrupted_ids,
            "not_executed_ids": not_executed_ids,
            "items": items,
            "verification": verification,
            "error": error_msg,
        }
    finally:
        # Étape 7 : journalisation consolidée et libération garantie du verrou.
        try:
            record_run({
                "mode": "APPLY",
                "engine": "smart-l3.3",
                "profile": chosen_profile,
                "status": status,
                "report_digest": pre_report.report_digest,
                "selected_ids": ordered_ids,
                "completed_ids": completed_ids,
                "failed_ids": failed_ids,
                "skipped_ids": skipped_ids,
                "interrupted_ids": interrupted_ids,
                "not_executed_ids": not_executed_ids,
                "estimated_bytes": pre_report.estimated_reclaim_bytes,
                "actual_reclaimed_bytes": (
                    verification["actual_reclaimed_bytes"] if verification else 0
                ),
                "verified": verification["verified"] if verification else False,
                "snapshot_path": snapshot_path,
                "error": error_msg,
            })
        except Exception as log_exc:
            logger.error("Échec journalisation consolidée L3.3 : %s", log_exc)
        lock.release()
