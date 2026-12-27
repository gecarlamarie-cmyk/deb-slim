"""Moteur de recommandations intelligent L3.2.

Assemble les résultats du scanner, les protections existantes, les règles YAML
(v1 ou v2), les détecteurs en lecture seule et les simulations APT strictes afin
de proposer — sans jamais rien exécuter — les opérations adaptées au profil choisi.

Garanties incontournables :
- Le profil initial par défaut est `PRUDENT`.
- `auto_executable` et `auto_execution_allowed` valent TOUJOURS `False`.
- Aucune règle `BLOQUÉ`, dangereuse, opt-in manuel (`gnome-minimal`), ou dont la
  simulation APT est incomplète/non fiable n'est jamais proposée.
- Aucun double comptage entre règles se chevauchant ou partageant des liens durs.
- Distinction stricte entre taille d'un dossier (`disk_usage_bytes` / `apparent_bytes`)
  et espace réellement récupérable (`reclaimable_bytes`).
"""

from __future__ import annotations

from typing import Any

from deb_slim.analysis.apt_analyzer import (
    analyze_orphan_packages,
    extract_apt_diagnostics_flags,
    simulate_apt_package_removal,
)
from deb_slim.analysis.detectors import (
    detect_app_caches,
    detect_duplicate_installers,
    detect_large_directories,
    detect_old_kernels,
)
from deb_slim.analysis.models import (
    SCHEMA_VERSION,
    EstimationConfidence,
    EstimationDetail,
    RecommendationItem,
    RecommendationReport,
    format_bytes_binary,
    utc_now_iso,
)
from deb_slim.analysis.size_estimator import (
    InodeTracker,
    estimate_apt_archive_cache,
    estimate_apt_lists_cache,
    estimate_journal_vacuum,
    expand_glob_safe,
    measure_paths_disk_usage,
    static_fallback_estimate,
    zero_exact_estimate,
)
from deb_slim.meta_detector import GNOME_CRITICAL_PACKAGES
from deb_slim.rules_engine import (
    DEFAULT_PROFILE,
    DEFAULT_PROTECTED_PACKAGES,
    DEFAULT_PROTECTED_PATHS,
    RISK_BLOCKED,
    RISK_SAFE,
    RISK_WARN,
    VALID_PROFILES,
    CleaningProfile,
    RuleItem,
    build_rules_list,
    get_cleanable_patterns,
    is_path_protected,
    load_rules_config,
    normalize_profile,
)


def _merge_protections(defaults: tuple[str, ...], configured: Any) -> list[str]:
    merged = list(defaults)
    if isinstance(configured, (list, tuple)):
        for entry in configured:
            text = str(entry).strip()
            if text and text not in merged:
                merged.append(text)
    return merged


def explain_recommendation(item: RecommendationItem) -> str:
    """Produit une explication claire en français pour une recommandation."""
    parts: list[str] = []
    if item.proposed:
        parts.append(f"Proposé ({item.risk}) : {item.selection_reason}")
    elif item.risk == RISK_BLOCKED:
        parts.append(f"Bloqué : {item.blocked_reason or item.selection_reason}")
    else:
        parts.append(f"Non proposé : {item.selection_reason}")

    if item.justification:
        parts.append(f"Justification : {item.justification}")

    est = item.estimation
    if est.confidence == EstimationConfidence.EXACT:
        if est.disk_usage_bytes != item.deduplicated_reclaimable_bytes and est.disk_usage_bytes > 0:
            parts.append(
                f"Gain net estimé : {format_bytes_binary(item.deduplicated_reclaimable_bytes)} "
                f"(taille disque brute : {format_bytes_binary(est.disk_usage_bytes)}, "
                f"taille apparente : {format_bytes_binary(est.apparent_bytes)} — mesure exacte dédupliquée)."
            )
        else:
            parts.append(
                f"Gain estimé : {format_bytes_binary(item.deduplicated_reclaimable_bytes)} (mesure disque exacte)."
            )
    elif est.confidence == EstimationConfidence.SIMULATED:
        parts.append(
            f"Gain simulé : {format_bytes_binary(item.deduplicated_reclaimable_bytes)} (simulation APT/dpkg)."
        )
    elif est.confidence == EstimationConfidence.ESTIMATED:
        parts.append(
            f"Gain estimé : {est.size_human} (fourchette prudente, non garantie à 100 %)."
        )
    elif est.confidence == EstimationConfidence.STATIC:
        parts.append(
            f"Estimation non vérifiée en direct (valeur indicative YAML : {est.size_human})."
        )
    else:
        parts.append("Gain inconnu (mesure ou simulation indisponible).")

    if item.consequences:
        parts.append(f"Conséquences : {item.consequences}")
    if item.warnings:
        parts.append("Alertes : " + " | ".join(item.warnings))
    return " ".join(parts)


def _extract_scanner_summary(
    scan_result: dict[str, Any] | list[dict[str, Any]] | None,
    large_dir_res: dict[str, Any],
) -> dict[str, Any] | None:
    if scan_result is None:
        return None
    meta = large_dir_res.get("metadata") or {}
    summary: dict[str, Any] = {
        "scanned_count": int(meta.get("scanned_count", 0)),
        "protected_count": int(meta.get("protected_count", 0)),
        "cleanable_count": int(meta.get("cleanable_count", 0)),
        "neutral_count": int(meta.get("neutral_count", 0)),
        "large_neutral_count": int(meta.get("large_neutral_count", 0)),
    }
    if isinstance(scan_result, dict):
        for key in (
            "total_bytes",
            "cleanable_bytes",
            "protected_bytes",
            "neutral_bytes",
            "total_human",
            "cleanable_human",
            "protected_human",
            "neutral_human",
        ):
            if key in scan_result:
                summary[key] = scan_result[key]
    return summary


def _dedup_rule_order_key(rule: RuleItem) -> tuple[int, str]:
    """Mesure d'abord les cibles fines (sous-dossiers) avant les dossiers parents."""
    depth = len([p for p in rule.target.split("/") if p]) if rule.action in ("file", "dir") else 0
    return (0 if rule.category == "caches_users" else 1, -depth, rule.id)


def _measure_rule(
    rule: RuleItem,
    *,
    inode_tracker: InodeTracker,
    protected_paths: list[str],
    protected_packages: list[str],
    apt_flags: dict[str, Any],
    run_apt_simulations: bool,
    kernel_meta: dict[str, Any] | None,
    orphan_result: tuple[dict[str, Any], EstimationDetail] | None,
    duplicate_findings_by_rule: dict[str, list[dict[str, Any]]],
    cache_findings_by_rule: dict[str, dict[str, Any]],
) -> tuple[EstimationDetail, dict[str, Any] | None, dict[str, bool], list[str], list[str], list[dict[str, Any]]]:
    """Évalue estimation, simulation APT, conditions et risques d'une règle."""
    conditions_met: dict[str, bool] = {}
    risk_factors: list[str] = []
    warnings: list[str] = []
    apt_sim: dict[str, Any] | None = None
    rule_findings: list[dict[str, Any]] = []

    if rule.risk == RISK_BLOCKED or rule.blocked_reason:
        conditions_met["not_blocked"] = False
        risk_factors.append("PROTECTED_TARGET")
        if "méta-paquet" in (rule.blocked_reason or "").lower():
            risk_factors.append("GNOME_META_DEPENDENCY")
        return (
            EstimationDetail(
                reclaimable_bytes=0,
                disk_usage_bytes=0,
                apparent_bytes=0,
                min_bytes=0,
                max_bytes=0,
                size_human="0 B",
                confidence=EstimationConfidence.EXACT,
                source="protection-policy",
                note=rule.blocked_reason or "Règle bloquée : 0 octet récupérable.",
            ),
            None,
            conditions_met,
            risk_factors,
            warnings,
            rule_findings,
        )

    conditions_met["not_blocked"] = True
    if rule.requires_reboot:
        risk_factors.append("REBOOT_REQUIRED")

    # 1. Doublons AppImage / .deb : exige une confirmation réelle !
    if rule.category == "duplicate_apps":
        dup_items = duplicate_findings_by_rule.get(rule.id, [])
        rule_findings = dup_items
        confirmed_paths = [str(f["path"]) for f in dup_items if f.get("confirmed") and f.get("path")]
        all_paths = [str(f["path"]) for f in dup_items if f.get("path")]
        conditions_met["not_in_protected_paths"] = True
        conditions_met["duplicate_verified"] = bool(confirmed_paths)

        if not all_paths:
            return (
                zero_exact_estimate("duplicate_detector", "Aucun installateur correspondant trouvé."),
                None,
                conditions_met,
                risk_factors,
                warnings,
                rule_findings,
            )
        if not confirmed_paths:
            raw_est = measure_paths_disk_usage(all_paths)
            risk_factors.append("UNVERIFIED_DUPLICATE")
            warnings.append(
                "Installateur présent mais non confirmé comme doublon (cible /opt ou version dpkg non vérifiée)."
            )
            est = EstimationDetail(
                reclaimable_bytes=0,
                disk_usage_bytes=raw_est.disk_usage_bytes,
                apparent_bytes=raw_est.apparent_bytes,
                min_bytes=0,
                max_bytes=0,
                size_human="0 B",
                confidence=EstimationConfidence.EXACT,
                source="duplicate_detector",
                item_count=raw_est.item_count,
                note=(
                    f"Taille du fichier présent : {format_bytes_binary(raw_est.disk_usage_bytes)}, "
                    "mais espace récupérable maintenu à 0 B tant que le doublon n'est pas vérifié."
                ),
            )
            return est, None, conditions_met, risk_factors, warnings, rule_findings

        est = measure_paths_disk_usage(confirmed_paths, inode_tracker=inode_tracker)
        est.source = "duplicate_detector + lstat(st_blocks*512)"
        if len(confirmed_paths) < len(all_paths):
            warnings.append(
                f"{len(all_paths) - len(confirmed_paths)} fichier(s) exclu(s) car non confirmé(s) ou trop récent(s)."
            )
        return est, None, conditions_met, risk_factors, warnings, rule_findings

    # 2. Caches / fichiers utilisateurs
    if rule.action in ("file", "dir"):
        prot, prot_reason = is_path_protected(rule.target, protected_paths)
        conditions_met["not_in_protected_paths"] = not prot
        if prot:
            risk_factors.append("PROTECTED_TARGET")
            return (
                zero_exact_estimate("protection-policy", prot_reason or "Chemin protégé."),
                None,
                conditions_met,
                risk_factors,
                warnings,
                rule_findings,
            )

        matches = [m for m in expand_glob_safe(rule.target) if not is_path_protected(m, protected_paths)[0]]
        if not matches:
            return (
                zero_exact_estimate("lstat(st_blocks*512)", "Aucune cible présente sur disque."),
                None,
                conditions_met,
                risk_factors,
                warnings,
                rule_findings,
            )
        est = measure_paths_disk_usage(matches, inode_tracker=inode_tracker)
        cache_info = cache_findings_by_rule.get(rule.id)
        if cache_info:
            rule_findings = [cache_info]
            kind = str(cache_info.get("kind") or "")
            if kind == "IRREVERSIBLE_TRASH":
                risk_factors.append("IRREVERSIBLE")
            elif kind == "USER_HISTORY":
                risk_factors.append("USER_HISTORY")
                risk_factors.append("IRREVERSIBLE")
            if cache_info.get("process_running"):
                risk_factors.append("PROCESS_RUNNING")
                warnings.append(
                    f"Processus actif détecté ({cache_info.get('process_name')}) : "
                    "fermez l'application avant nettoyage."
                )
        elif "trash" in rule.id.lower():
            risk_factors.append("IRREVERSIBLE")
        elif "history" in rule.id.lower():
            risk_factors.append("USER_HISTORY")
            risk_factors.append("IRREVERSIBLE")
        return est, None, conditions_met, risk_factors, warnings, rule_findings

    # 3. Paquets APT individuels
    if rule.action == "apt":
        broken = bool(apt_flags.get("broken_count", 0) > 0)
        if broken:
            risk_factors.append("BROKEN_APT_STATE")
        if not run_apt_simulations:
            conditions_met["apt_simulation_reliable"] = False
            risk_factors.append("SIMULATION_UNRELIABLE")
            warnings.append("Simulation APT désactivée : règle non proposée automatiquement.")
            return (
                static_fallback_estimate(
                    rule.reclaim_estimate,
                    reason="Simulation APT non exécutée : gain réel non vérifié.",
                ),
                None,
                conditions_met,
                risk_factors,
                warnings,
                rule_findings,
            )
        replace_with = rule.extra.get("replace_with") if isinstance(rule.extra, dict) else None
        apt_sim, est = simulate_apt_package_removal(
            rule.target,
            protected_packages=protected_packages,
            replace_with=str(replace_with) if replace_with else None,
            broken_apt_state=broken,
        )
        conditions_met["apt_simulation_reliable"] = bool(apt_sim.get("reliable", False))
        conditions_met["no_protected_rdepends"] = not bool(apt_sim.get("conflicts"))
        conditions_met["no_unexpected_installs"] = not bool(apt_sim.get("unexpected_installs"))
        conditions_met["apt_safe"] = bool(apt_sim.get("safe", False))

        if apt_sim.get("conflicts"):
            risk_factors.append("PROTECTED_TARGET")
        if apt_sim.get("unexpected_removals"):
            risk_factors.append("APT_CASCADE")
            warnings.append(
                "Suppression en cascade détectée : "
                + ", ".join(apt_sim["unexpected_removals"][:8])
            )
        if apt_sim.get("unexpected_installs"):
            risk_factors.append("UNEXPECTED_APT_CHANGES")
            warnings.append(
                "Changements inattendus refusés : "
                + ", ".join(apt_sim["unexpected_installs"][:8])
            )
        if not apt_sim.get("reliable"):
            risk_factors.append("SIMULATION_UNRELIABLE")
            warnings.append(str(apt_sim.get("reason") or "Simulation APT non fiable."))
        if apt_sim.get("status") == "CONDITION_NON_SATISFAITE":
            risk_factors.append("OFFLINE_IMPACT")
            warnings.append(str(apt_sim.get("reason") or "Condition de remplacement non satisfaite."))
        if rule.category == "apt":
            risk_factors.append("FUNCTIONAL_IMPACT")
        return est, apt_sim, conditions_met, risk_factors, warnings, rule_findings

    # 4. Mode GNOME minimal (opt-in strict manuel uniquement)
    if rule.action == "gnome_minimal":
        conditions_met["explicit_opt_in"] = False
        risk_factors.extend(["REBOOT_REQUIRED", "APT_CASCADE", "FUNCTIONAL_IMPACT"])
        warnings.append(
            "Le mode GNOME minimal ne peut jamais être proposé automatiquement par un profil."
        )
        return (
            static_fallback_estimate(
                rule.reclaim_estimate,
                reason="Nécessite une activation explicite et une simulation dédiée.",
            ),
            None,
            conditions_met,
            risk_factors,
            warnings,
            rule_findings,
        )

    # 5. Anciens noyaux
    if rule.action == "kernel":
        if kernel_meta is None:
            conditions_met["kernel_analysis_ok"] = False
            risk_factors.append("SIMULATION_UNRELIABLE")
            return (
                static_fallback_estimate(
                    rule.reclaim_estimate,
                    reason="Analyse des noyaux non exécutée : gain réel non vérifié.",
                ),
                None,
                conditions_met,
                risk_factors,
                warnings,
                rule_findings,
            )
        safe_prune = bool(kernel_meta.get("safe_to_prune", False))
        conditions_met["keep_running_kernel"] = True
        conditions_met["keep_one_backup_kernel"] = True
        conditions_met["has_removable_kernels"] = safe_prune
        if kernel_meta.get("reboot_required"):
            risk_factors.append("REBOOT_REQUIRED")
            warnings.append("Un noyau plus récent est installé : pensez à redémarrer.")
        rm_bytes = int(kernel_meta.get("reclaimable_bytes", 0) or 0)
        rm_pkgs = list(kernel_meta.get("removable_packages") or [])
        est = EstimationDetail(
            reclaimable_bytes=rm_bytes if safe_prune else 0,
            disk_usage_bytes=rm_bytes if safe_prune else 0,
            apparent_bytes=rm_bytes if safe_prune else 0,
            min_bytes=rm_bytes if safe_prune else 0,
            max_bytes=rm_bytes if safe_prune else 0,
            size_human=format_bytes_binary(rm_bytes if safe_prune else 0),
            confidence=EstimationConfidence.SIMULATED,
            source="dpkg-query(linux-image/headers/modules)",
            item_count=len(rm_pkgs),
            mount_breakdown={"/": rm_bytes} if (safe_prune and rm_bytes > 0) else {},
            note=(
                f"{len(rm_pkgs)} paquet(s) ancien(s) noyau supprimable(s) ; "
                f"noyau actif ({kernel_meta.get('running_kernel')}) et secours conservés."
                if safe_prune
                else "Aucun ancien noyau supprimable (conservation actif + secours)."
            ),
        )
        return est, None, conditions_met, risk_factors, warnings, rule_findings

    # 6. Étapes système & journaux
    if rule.id == "apt-clean":
        est = estimate_apt_archive_cache(inode_tracker=inode_tracker)
        conditions_met["not_in_protected_paths"] = True
        return est, None, conditions_met, risk_factors, warnings, rule_findings

    if rule.id == "apt-lists":
        est = estimate_apt_lists_cache(inode_tracker=inode_tracker)
        conditions_met["not_in_protected_paths"] = True
        risk_factors.append("OFFLINE_IMPACT")
        warnings.append("Exigera `apt update` ultérieur ; impacte les diagnostics hors ligne.")
        return est, None, conditions_met, risk_factors, warnings, rule_findings

    if rule.id == "apt-autoremove":
        if apt_flags.get("broken_count", 0) > 0:
            risk_factors.append("BROKEN_APT_STATE")
        if orphan_result is None:
            conditions_met["apt_simulation_reliable"] = False
            risk_factors.append("SIMULATION_UNRELIABLE")
            return (
                static_fallback_estimate(
                    rule.reclaim_estimate,
                    reason="Simulation autoremove non exécutée.",
                ),
                None,
                conditions_met,
                risk_factors,
                warnings,
                rule_findings,
            )
        apt_sim, est = orphan_result
        conditions_met["apt_simulation_reliable"] = bool(apt_sim.get("reliable", False))
        conditions_met["no_protected_rdepends"] = not bool(apt_sim.get("conflicts"))
        conditions_met["no_unexpected_installs"] = not bool(apt_sim.get("unexpected_installs"))
        conditions_met["apt_safe"] = bool(apt_sim.get("safe", False))
        if apt_sim.get("conflicts"):
            risk_factors.append("PROTECTED_TARGET")
        if apt_sim.get("unexpected_installs"):
            risk_factors.append("UNEXPECTED_APT_CHANGES")
        if not apt_sim.get("reliable"):
            risk_factors.append("SIMULATION_UNRELIABLE")
        return est, apt_sim, conditions_met, risk_factors, warnings, rule_findings

    if rule.action == "journal":
        est = estimate_journal_vacuum()
        conditions_met["keep_recent_logs_7d"] = True
        return est, None, conditions_met, risk_factors, warnings, rule_findings

    if rule.action == "desktop" or rule.id == "desktop-db":
        est = zero_exact_estimate("non-destructive", "Opération utilitaire sans suppression.")
        return est, None, conditions_met, risk_factors, warnings, rule_findings

    return (
        static_fallback_estimate(rule.reclaim_estimate),
        None,
        conditions_met,
        risk_factors,
        warnings,
        rule_findings,
    )


def _evaluate_eligibility(
    rule: RuleItem,
    *,
    profile: str,
    effective_risk: str,
    conditions_met: dict[str, bool],
    estimation: EstimationDetail,
    apt_sim: dict[str, Any] | None,
) -> tuple[bool, bool, str]:
    """Détermine `(eligible, proposed, selection_reason)` pour un profil donné."""
    if effective_risk == RISK_BLOCKED or rule.blocked_reason:
        return False, False, f"Bloqué par les protections ({rule.blocked_reason or 'cible protégée'})."

    if rule.requires_explicit_opt_in:
        return False, False, "Action manuelle explicite requise (jamais incluse dans un profil)."

    if not rule.safe:
        return False, False, "Règle marquée non sûre : proposition automatique interdite."

    if apt_sim is not None:
        if not apt_sim.get("reliable"):
            return False, False, f"Refusée : simulation APT incomplète ou non fiable ({apt_sim.get('status')})."
        if not apt_sim.get("safe"):
            return False, False, f"Refusée par l'analyse APT ({apt_sim.get('reason')})."
        if apt_sim.get("status") == "ABSENT":
            return False, False, "Aucun paquet concerné n'est installé."

    for cond_key, met in conditions_met.items():
        if not met:
            return False, False, f"Condition de protection non satisfaite ({cond_key})."

    if not rule.profiles:
        return False, False, "Hors profil automatique (règle utilitaire ou personnalisée à valider manuellement)."

    in_profile = profile in rule.profiles
    if not in_profile:
        min_prof = rule.profiles[0]
        return False, False, f"Réservé au profil {min_prof} (profil actif : {profile})."

    # Si l'action est de type cache/dup/kernel et que la cible est absente (0 B EXACT), inutile de la cocher.
    if (
        rule.id not in ("desktop-db",)
        and rule.action not in ("desktop",)
        and estimation.confidence in (EstimationConfidence.EXACT, EstimationConfidence.SIMULATED)
        and estimation.reclaimable_bytes == 0
    ):
        return False, False, "Rien à libérer actuellement (0 B détecté)."

    return True, True, f"Adapté au profil {profile} ; simulation obligatoire avant exécution."


def _compute_profile_comparison(
    rules: list[RuleItem],
    measured_by_id: dict[str, tuple[EstimationDetail, dict[str, Any] | None, dict[str, bool], list[str], list[str], list[dict[str, Any]]]],
    effective_risk_by_id: dict[str, str],
) -> dict[str, dict[str, Any]]:
    """Construit la synthèse comparative des 3 profils sans refaire de mesures disque/APT."""
    comparison: dict[str, dict[str, Any]] = {}
    for prof in VALID_PROFILES:
        proposed = 0
        total_bytes = 0
        min_bytes = 0
        max_bytes = 0
        for rule in rules:
            est, apt_sim, conds, _, _, _ = measured_by_id[rule.id]
            eff_risk = effective_risk_by_id[rule.id]
            _, is_prop, _ = _evaluate_eligibility(
                rule,
                profile=prof,
                effective_risk=eff_risk,
                conditions_met=conds,
                estimation=est,
                apt_sim=apt_sim,
            )
            if is_prop:
                proposed += 1
                total_bytes += est.reclaimable_bytes
                min_bytes += est.min_bytes
                max_bytes += est.max_bytes
        comparison[prof] = {
            "profile": prof,
            "proposed_count": proposed,
            "reclaimable_bytes": total_bytes,
            "reclaimable_min_bytes": min_bytes,
            "reclaimable_max_bytes": max_bytes,
            "reclaimable_human": format_bytes_binary(total_bytes),
        }
    return comparison


def build_recommendations(
    config: dict[str, Any] | None = None,
    *,
    profile: str | CleaningProfile | None = DEFAULT_PROFILE,
    scan_result: dict[str, Any] | list[dict[str, Any]] | None = None,
    diagnostic_report: dict[str, Any] | None = None,
    rules: list[RuleItem] | None = None,
    run_apt_simulations: bool = True,
    run_detectors: bool = True,
    min_duplicate_age_seconds: float = 86_400.0,
) -> RecommendationReport:
    """Service principal L3.2 : analyse et recommande sans jamais rien exécuter."""
    chosen_profile = normalize_profile(profile)
    cfg = config if config is not None else load_rules_config()
    protected_paths = _merge_protections(DEFAULT_PROTECTED_PATHS, cfg.get("protected_paths"))
    protected_packages = _merge_protections(
        (*DEFAULT_PROTECTED_PACKAGES, *GNOME_CRITICAL_PACKAGES),
        cfg.get("protected_packages"),
    )
    cleanable_patterns = get_cleanable_patterns(cfg)
    rule_list = list(rules) if rules is not None else build_rules_list(cfg)
    apt_flags = extract_apt_diagnostics_flags(diagnostic_report)

    report_warnings: list[str] = []
    if apt_flags.get("broken_count", 0) > 0:
        report_warnings.append(
            f"{apt_flags['broken_count']} paquet(s) dpkg cassé(s) détecté(s) : "
            "toutes les recommandations APT sont gelées par sécurité."
        )

    detectors_out: dict[str, dict[str, Any]] = {}
    cache_findings_by_rule: dict[str, dict[str, Any]] = {}
    duplicate_findings_by_rule: dict[str, list[dict[str, Any]]] = {}
    kernel_meta: dict[str, Any] | None = None
    orphan_result: tuple[dict[str, Any], EstimationDetail] | None = None
    manual_items: list[dict[str, Any]] = []

    if run_detectors:
        cache_rule_dicts = [
            {
                "id": r.id,
                "target": r.target,
                "protection_conditions": r.protection_conditions,
            }
            for r in rule_list
            if r.category == "caches_users"
        ]
        cache_res = detect_app_caches(cache_rule_dicts, protected_paths=protected_paths)
        detectors_out["cache_detector"] = cache_res.to_dict()
        report_warnings.extend(cache_res.warnings)
        for f in cache_res.findings:
            if f.get("rule_id"):
                cache_findings_by_rule[str(f["rule_id"])] = f

        dup_rule_dicts = [
            {
                "id": r.id,
                "target": r.target,
                "protection_conditions": r.protection_conditions,
            }
            for r in rule_list
            if r.category == "duplicate_apps"
        ]
        dup_res = detect_duplicate_installers(
            dup_rule_dicts,
            protected_paths=protected_paths,
            min_age_seconds=min_duplicate_age_seconds,
        )
        detectors_out["duplicate_detector"] = dup_res.to_dict()
        report_warnings.extend(dup_res.warnings)
        for f in dup_res.findings:
            duplicate_findings_by_rule.setdefault(str(f.get("rule_id") or ""), []).append(f)

        has_kernel_rule = any(r.action == "kernel" for r in rule_list)
        if has_kernel_rule:
            kernels_cfg = cfg.get("kernels") or {}
            k_res = detect_old_kernels(
                keep_current=bool(kernels_cfg.get("keep_current", True)),
                keep_one_backup=bool(kernels_cfg.get("keep_one_backup", True)),
                diagnostic_report=diagnostic_report,
            )
            detectors_out["kernel_detector"] = k_res.to_dict()
            report_warnings.extend(k_res.warnings)
            kernel_meta = k_res.metadata

        if any(r.id == "apt-autoremove" for r in rule_list) and run_apt_simulations:
            o_res, o_sim, o_est = analyze_orphan_packages(
                protected_packages=protected_packages,
                residual_configs=apt_flags.get("residual_configs"),
                broken_apt_state=bool(apt_flags.get("broken_count", 0) > 0),
            )
            detectors_out["orphan_detector"] = o_res.to_dict()
            report_warnings.extend(o_res.warnings)
            orphan_result = (o_sim, o_est)

    # Analyse des résultats du scanner (dossiers PROTÉGÉ / NETTOYABLE / NEUTRE)
    large_res = detect_large_directories(
        scan_result,
        protected_paths=protected_paths,
        cleanable_patterns=cleanable_patterns,
    )
    detectors_out["large_dir_detector"] = large_res.to_dict()
    report_warnings.extend(large_res.warnings)
    for finding in large_res.findings:
        if finding.get("classification") == "NEUTRE" and finding.get("is_large"):
            manual_items.append({
                "kind": "large_neutral_directory",
                "path": finding["path"],
                "size_bytes": finding["disk_usage_bytes"],
                "size_human": finding["size_human"],
                "reason": "Dossier volumineux hors règles de nettoyage : inspection manuelle uniquement.",
                "auto_selectable": False,
            })

    # Configurations résiduelles APT (rc) : affichées en manuel uniquement
    for rc_pkg in apt_flags.get("residual_configs") or []:
        manual_items.append({
            "kind": "residual_config",
            "package": rc_pkg,
            "reason": "Fichiers de configuration résiduels (état rc) : non purgés automatiquement.",
            "auto_selectable": False,
        })

    # Mesure ordonnée avec déduplication globale par inode (aucun double comptage)
    inode_tracker = InodeTracker()
    measured_by_id: dict[
        str,
        tuple[
            EstimationDetail,
            dict[str, Any] | None,
            dict[str, bool],
            list[str],
            list[str],
            list[dict[str, Any]],
        ],
    ] = {}
    effective_risk_by_id: dict[str, str] = {}

    for rule in sorted(rule_list, key=_dedup_rule_order_key):
        measured = _measure_rule(
            rule,
            inode_tracker=inode_tracker,
            protected_paths=protected_paths,
            protected_packages=protected_packages,
            apt_flags=apt_flags,
            run_apt_simulations=run_apt_simulations,
            kernel_meta=kernel_meta,
            orphan_result=orphan_result,
            duplicate_findings_by_rule=duplicate_findings_by_rule,
            cache_findings_by_rule=cache_findings_by_rule,
        )
        measured_by_id[rule.id] = measured
        est, apt_sim, conds, risk_factors, _, _ = measured

        eff_risk = rule.risk
        if (
            rule.risk != RISK_BLOCKED
            and (
                "PROTECTED_TARGET" in risk_factors
                or "BROKEN_APT_STATE" in risk_factors
                or (apt_sim is not None and (apt_sim.get("conflicts") or apt_sim.get("unexpected_installs")))
            )
        ):
            eff_risk = RISK_BLOCKED
        elif (
            rule.risk == RISK_SAFE
            and (
                "IRREVERSIBLE" in risk_factors
                or "USER_HISTORY" in risk_factors
                or "PROCESS_RUNNING" in risk_factors
                or "SIMULATION_UNRELIABLE" in risk_factors
            )
        ):
            eff_risk = RISK_WARN
        effective_risk_by_id[rule.id] = eff_risk

    recommendations: list[RecommendationItem] = []
    proposed_count = 0
    blocked_count = 0
    skipped_count = 0
    total_reclaimable = 0
    total_min = 0
    total_max = 0
    total_dedup = 0
    total_folder_disk = 0
    mount_totals: dict[str, int] = {}
    has_unreliable_sim = False
    requires_reboot = False

    for rule in rule_list:
        est, apt_sim, conds, risk_factors, r_warnings, r_findings = measured_by_id[rule.id]
        eff_risk = effective_risk_by_id[rule.id]
        eligible, proposed, sel_reason = _evaluate_eligibility(
            rule,
            profile=chosen_profile,
            effective_risk=eff_risk,
            conditions_met=conds,
            estimation=est,
            apt_sim=apt_sim,
        )
        blocked_reason = rule.blocked_reason
        if eff_risk == RISK_BLOCKED and not blocked_reason:
            blocked_reason = (
                str(apt_sim.get("reason")) if apt_sim and apt_sim.get("reason") else "Cible protégée ou état APT bloqué."
            )

        if apt_sim is not None and not apt_sim.get("reliable"):
            has_unreliable_sim = True

        item = RecommendationItem(
            rule_id=rule.id,
            category=rule.category,
            action=rule.action,
            target=rule.target,
            risk=eff_risk,
            profiles=list(rule.profiles),
            eligible=eligible,
            proposed=proposed,
            auto_executable=False,  # INVARIANT ABSOLU : jamais d'exécution automatique
            requires_simulation=rule.requires_simulation,
            requires_explicit_opt_in=rule.requires_explicit_opt_in,
            requires_reboot=bool(rule.requires_reboot or "REBOOT_REQUIRED" in risk_factors),
            blocked_reason=blocked_reason,
            selection_reason=sel_reason,
            justification=rule.justification or rule.description,
            consequences=rule.consequences,
            explanation="",
            protection_conditions=list(rule.protection_conditions),
            conditions_met=conds,
            risk_factors=sorted(set(risk_factors)),
            warnings=r_warnings,
            estimation=est,
            deduplicated_reclaimable_bytes=est.reclaimable_bytes,
            apt_simulation=apt_sim,
            findings=r_findings,
        )
        item.explanation = explain_recommendation(item)
        recommendations.append(item)

        if eff_risk == RISK_BLOCKED:
            blocked_count += 1
        elif proposed:
            proposed_count += 1
            total_reclaimable += est.reclaimable_bytes
            total_min += est.min_bytes
            total_max += est.max_bytes
            total_dedup += est.deduplicated_bytes
            total_folder_disk += est.disk_usage_bytes
            for mp, val in est.mount_breakdown.items():
                mount_totals[mp] = mount_totals.get(mp, 0) + val
            if item.requires_reboot:
                requires_reboot = True
        else:
            skipped_count += 1

    profile_comparison = _compute_profile_comparison(rule_list, measured_by_id, effective_risk_by_id)
    scanner_summary = _extract_scanner_summary(scan_result, detectors_out["large_dir_detector"])

    # Dédupliquer les avertissements globaux en conservant l'ordre.
    unique_warnings = list(dict.fromkeys(w for w in report_warnings if w))

    return RecommendationReport(
        schema_version=SCHEMA_VERSION,
        generated_at=utc_now_iso(),
        profile=chosen_profile,
        default_profile=DEFAULT_PROFILE,
        read_only=True,
        auto_execution_allowed=False,
        total_rules=len(recommendations),
        proposed_count=proposed_count,
        blocked_count=blocked_count,
        skipped_count=skipped_count,
        total_reclaimable_bytes=total_reclaimable,
        total_reclaimable_min_bytes=total_min,
        total_reclaimable_max_bytes=total_max,
        total_reclaimable_human=format_bytes_binary(total_reclaimable),
        total_deduplicated_bytes=total_dedup,
        total_folder_disk_bytes=total_folder_disk,
        mount_totals=mount_totals,
        has_unreliable_simulations=has_unreliable_sim,
        requires_reboot=requires_reboot,
        recommendations=recommendations,
        manual_items=manual_items,
        scanner_summary=scanner_summary,
        detectors=detectors_out,
        warnings=unique_warnings,
        profile_comparison=profile_comparison,
    )


def summarize_profiles(
    config: dict[str, Any] | None = None,
    *,
    scan_result: dict[str, Any] | list[dict[str, Any]] | None = None,
    diagnostic_report: dict[str, Any] | None = None,
    rules: list[RuleItem] | None = None,
    run_apt_simulations: bool = True,
    run_detectors: bool = True,
) -> dict[str, dict[str, Any]]:
    """Retourne la synthèse comparative des 3 profils (PRUDENT, ÉQUILIBRÉ, AVANCÉ)."""
    report = build_recommendations(
        config,
        profile=DEFAULT_PROFILE,
        scan_result=scan_result,
        diagnostic_report=diagnostic_report,
        rules=rules,
        run_apt_simulations=run_apt_simulations,
        run_detectors=run_detectors,
    )
    return dict(report.profile_comparison)
