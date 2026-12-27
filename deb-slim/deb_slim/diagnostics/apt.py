"""Sous-module diagnostic : paquets cassés, mises à jour locales et dépendances APT."""

from __future__ import annotations

import os
import re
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
from deb_slim.diagnostics.redaction import redact_text
from deb_slim.meta_detector import detect_meta_packages_with_versions

MODULE = "apt"
_MAX_ITEMS = 100
_INST_LINE_RE = re.compile(r"^Inst\s+(\S+)\s+(?:\[[^\]]*\]\s+)?\(([^)]*)\)")


def _apt_cache_age_days() -> float | None:
    candidates: list[float] = []
    lists_dir = Path("/var/lib/apt/lists")
    try:
        if lists_dir.is_dir():
            for p in lists_dir.iterdir():
                if p.is_file() and p.name != "lock":
                    try:
                        candidates.append(p.stat().st_mtime)
                    except OSError:
                        pass
    except OSError:
        return None
    if not candidates:
        return None
    newest = max(candidates)
    return round(max(0.0, (time.time() - newest) / 86400.0), 1)


def _query_dpkg_statuses(timeout: float) -> tuple[list[tuple[str, str]] | None, str | None, CheckStatus, int, bool]:
    res = run_readonly_command(
        ["dpkg-query", "-W", "-f=${Package}\t${Status}\n"],
        timeout=min(timeout, 8.0),
        max_bytes=524_288,
    )
    if not res.ok:
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        return None, res.error or "dpkg-query indisponible", st, res.duration_ms, res.truncated
    rows: list[tuple[str, str]] = []
    for line in res.stdout.splitlines():
        if "\t" not in line:
            continue
        pkg, status = line.split("\t", 1)
        rows.append((pkg.strip(), status.strip()))
    return rows, None, CheckStatus.OK, res.duration_ms, res.truncated


def run_apt_diagnostics(*, timeout: float = 15.0) -> SubmoduleReport:
    start = time.monotonic()
    checks: list[DiagnosticCheck] = []

    rows, err, st, dur_ms, trunc = _query_dpkg_statuses(timeout)
    if rows is None:
        checks.append(make_incomplete_check(
            check_id="apt.broken_packages", module=MODULE, title="Paquets cassés",
            description="Détection des paquets dpkg dans un état incohérent.",
            status=st, source="dpkg-query", error_detail=err or "Indisponible", duration_ms=dur_ms,
        ))
        checks.append(make_incomplete_check(
            check_id="apt.residual_configs", module=MODULE, title="Configurations résiduelles",
            description="Liste des paquets supprimés avec fichiers de configuration restants (rc).",
            status=st, source="dpkg-query", error_detail=err or "Indisponible", duration_ms=dur_ms,
        ))
    else:
        broken = [
            {"name": pkg, "status": status}
            for pkg, status in rows
            if status not in ("install ok installed", "deinstall ok config-files", "unknown ok not-installed", "purge ok not-installed")
        ]
        if broken:
            b_status, b_sev = CheckStatus.FAIL, Severity.CRITICAL
            b_expl = f"{len(broken)} paquet(s) dans un état dpkg anormal."
            b_rec = "Exécutez manuellement `sudo dpkg --configure -a` puis `sudo apt-get install -f` après vérification."
        else:
            b_status, b_sev = CheckStatus.OK, Severity.INFO
            b_expl = "Aucun paquet cassé détecté dans la base dpkg."
            b_rec = "Aucune action requise."
        checks.append(make_check(
            check_id="apt.broken_packages",
            module=MODULE,
            title="Paquets cassés",
            description="Recherche d'états dpkg intermédiaires (half-installed, half-configured, unpacked).",
            status=b_status,
            severity=b_sev,
            metrics={"broken_count": len(broken), "packages": broken[:_MAX_ITEMS]},
            explanation=b_expl,
            recommendation=b_rec,
            remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
            source="dpkg-query",
            duration_ms=dur_ms,
            truncated=trunc or len(broken) > _MAX_ITEMS,
        ))

        residual = [pkg for pkg, status in rows if status == "deinstall ok config-files"]
        r_status = CheckStatus.WARNING if len(residual) >= 10 else CheckStatus.OK
        r_sev = Severity.WARNING if len(residual) >= 10 else Severity.INFO
        checks.append(make_check(
            check_id="apt.residual_configs",
            module=MODULE,
            title="Configurations résiduelles (rc)",
            description="Paquets désinstallés ayant conservé leurs fichiers de configuration.",
            status=r_status,
            severity=r_sev,
            metrics={"count": len(residual), "packages": residual[:_MAX_ITEMS]},
            explanation=f"{len(residual)} paquet(s) avec configuration résiduelle (état rc).",
            recommendation="Examinez cette liste avant toute purge manuelle ; aucun fichier n'est supprimé automatiquement.",
            remediation=RemediationInfo(possible=True, kind=RemediationKind.FUTURE_ACTION),
            source="dpkg-query",
            duration_ms=dur_ms,
            truncated=trunc or len(residual) > _MAX_ITEMS,
        ))

    # apt.dependency_health (simulation seule, sans réseau ni verrou)
    dep_res = run_readonly_command(["apt-get", "check", "-s"], timeout=min(timeout, 10.0))
    if dep_res.status in ("UNAVAILABLE", "TIMEOUT"):
        checks.append(make_incomplete_check(
            check_id="apt.dependency_health", module=MODULE, title="Cohérence des dépendances",
            description="Vérification non destructive des dépendances APT.",
            status=CheckStatus.TIMEOUT if dep_res.status == "TIMEOUT" else CheckStatus.UNAVAILABLE,
            source="apt-get check -s", error_detail=dep_res.error or "Indisponible", duration_ms=dep_res.duration_ms,
        ))
    elif dep_res.ok:
        checks.append(make_check(
            check_id="apt.dependency_health",
            module=MODULE,
            title="Cohérence des dépendances",
            description="Vérification locale en lecture seule via apt-get check -s.",
            status=CheckStatus.OK,
            severity=Severity.INFO,
            metrics={"ok": True, "issue_summary": None},
            explanation="Les dépendances locales sont cohérentes.",
            recommendation="Aucune action requise.",
            remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
            source="apt-get check -s",
            duration_ms=dep_res.duration_ms,
        ))
    else:
        summary_msg = redact_text(dep_res.stderr or dep_res.stdout or dep_res.error or "Incohérence détectée")
        checks.append(make_check(
            check_id="apt.dependency_health",
            module=MODULE,
            title="Cohérence des dépendances",
            description="Vérification locale en lecture seule via apt-get check -s.",
            status=CheckStatus.FAIL,
            severity=Severity.CRITICAL,
            metrics={"ok": False, "issue_summary": summary_msg},
            explanation=f"Problème de dépendances signalé : {summary_msg}",
            recommendation="Corrigez les dépendances manuellement (`sudo apt-get install -f`) avant tout nettoyage.",
            remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
            source="apt-get check -s",
            duration_ms=dep_res.duration_ms,
        ))

    # apt.pending_updates (cache local uniquement, jamais apt-get update)
    upd_res = run_readonly_command(
        ["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"],
        timeout=min(timeout, 10.0),
    )
    cache_age = _apt_cache_age_days()
    if not upd_res.ok:
        checks.append(make_incomplete_check(
            check_id="apt.pending_updates", module=MODULE, title="Mises à jour en attente",
            description="Estimation locale des paquets pouvant être mis à jour (sans accès réseau).",
            status=CheckStatus.TIMEOUT if upd_res.status == "TIMEOUT" else (
                CheckStatus.UNAVAILABLE if upd_res.status == "UNAVAILABLE" else CheckStatus.ERROR
            ),
            source="apt-get -s upgrade", error_detail=upd_res.error or "Indisponible", duration_ms=upd_res.duration_ms,
        ))
    else:
        pkgs: list[dict[str, object]] = []
        sec_count = 0
        for line in upd_res.stdout.splitlines():
            m = _INST_LINE_RE.match(line.strip())
            if not m:
                continue
            name, detail = m.group(1), m.group(2)
            is_sec = "security" in detail.lower()
            if is_sec:
                sec_count += 1
            pkgs.append({"name": name, "detail": redact_text(detail, max_len=80), "is_security": is_sec})
        if sec_count > 0:
            u_status, u_sev = CheckStatus.WARNING, Severity.CRITICAL
            u_expl = f"{len(pkgs)} mise(s) à jour disponible(s) localement, dont {sec_count} de sécurité."
        elif len(pkgs) > 0 or (cache_age is not None and cache_age > 14.0):
            u_status, u_sev = CheckStatus.WARNING, Severity.WARNING
            u_expl = (
                f"{len(pkgs)} mise(s) à jour en attente (âge du cache APT : {cache_age}j)."
                if cache_age is not None else f"{len(pkgs)} mise(s) à jour en attente d'après le cache local."
            )
        else:
            u_status, u_sev = CheckStatus.OK, Severity.INFO
            u_expl = "Aucune mise à jour en attente selon le cache APT local."
        checks.append(make_check(
            check_id="apt.pending_updates",
            module=MODULE,
            title="Mises à jour en attente",
            description="Lecture du cache APT local uniquement (aucun apt-get update exécuté).",
            status=u_status,
            severity=u_sev,
            metrics={
                "upgradable_count": len(pkgs),
                "security_count": sec_count,
                "cache_age_days": cache_age,
                "packages": pkgs[:_MAX_ITEMS],
            },
            explanation=u_expl,
            recommendation="Rafraîchissez manuellement les listes et mettez à jour avec `sudo apt update && sudo apt upgrade`.",
            remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
            source="apt-get -s -o Debug::NoLocking=1 upgrade",
            duration_ms=upd_res.duration_ms,
            truncated=upd_res.truncated or len(pkgs) > _MAX_ITEMS,
        ))

    # apt.held_packages
    hold_res = run_readonly_command(["apt-mark", "showhold"], timeout=min(timeout, 5.0))
    if not hold_res.ok:
        checks.append(make_incomplete_check(
            check_id="apt.held_packages", module=MODULE, title="Paquets figés (hold)",
            description="Liste des paquets maintenus à leur version actuelle.",
            status=CheckStatus.TIMEOUT if hold_res.status == "TIMEOUT" else (
                CheckStatus.UNAVAILABLE if hold_res.status == "UNAVAILABLE" else CheckStatus.ERROR
            ),
            source="apt-mark showhold", error_detail=hold_res.error or "Indisponible", duration_ms=hold_res.duration_ms,
        ))
    else:
        held = [ln.strip() for ln in hold_res.stdout.splitlines() if ln.strip()]
        checks.append(make_check(
            check_id="apt.held_packages",
            module=MODULE,
            title="Paquets figés (hold)",
            description="Paquets bloqués contre les mises à jour automatiques via apt-mark hold.",
            status=CheckStatus.OK,
            severity=Severity.INFO,
            metrics={"count": len(held), "packages": held[:_MAX_ITEMS]},
            explanation=f"{len(held)} paquet(s) actuellement figé(s).",
            recommendation="Conservez les blocages volontaires ; vérifiez leur justification s'ils bloquent des correctifs.",
            remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
            source="apt-mark showhold",
            duration_ms=hold_res.duration_ms,
            truncated=hold_res.truncated or len(held) > _MAX_ITEMS,
        ))

    # apt.meta_packages (réutilise meta_detector en lecture seule)
    try:
        meta_list = detect_meta_packages_with_versions()
        names = {m["name"] for m in meta_list}
        has_gnome = bool(names & {"gnome", "gnome-core", "task-gnome-desktop", "task-desktop"})
        checks.append(make_check(
            check_id="apt.meta_packages",
            module=MODULE,
            title="Méta-paquets GNOME",
            description="Détection des méta-paquets GNOME protégeant l'environnement de bureau.",
            status=CheckStatus.OK,
            severity=Severity.INFO,
            metrics={"installed": meta_list, "has_gnome_meta": has_gnome},
            explanation=(
                f"{len(meta_list)} méta-paquet(s) détecté(s) : {', '.join(sorted(names))}."
                if meta_list else "Aucun méta-paquet GNOME/KDE détecté."
            ),
            recommendation="Les règles APT touchant des dépendances de ces méta-paquets restent bloquées par défaut.",
            remediation=RemediationInfo(possible=False, kind=RemediationKind.DEB_SLIM_RULE, reference="gnome_minimal"),
            source="deb_slim.meta_detector",
            duration_ms=0,
        ))
    except Exception as exc:
        checks.append(make_incomplete_check(
            check_id="apt.meta_packages", module=MODULE, title="Méta-paquets GNOME",
            description="Détection des méta-paquets GNOME.",
            status=CheckStatus.ERROR, source="deb_slim.meta_detector",
            error_detail=redact_text(str(exc)),
        ))

    return summarize_module(MODULE, checks, duration_ms=int((time.monotonic() - start) * 1000))
