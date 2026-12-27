"""Sous-module diagnostic : volume des journaux, erreurs récentes et santé audit."""

from __future__ import annotations

import json
import os
import re
import stat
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
    format_bytes_human,
    make_check,
    make_incomplete_check,
    summarize_module,
)
from deb_slim.diagnostics.redaction import redact_text

MODULE = "logs"
_MAX_FILES_WALKED = 2000
_MAX_LARGEST = 20
_MAX_TOP_UNITS = 20
_SIZE_RE = re.compile(r"(\d+(?:\.\d+)?)\s*([KMGTP])?B?", re.IGNORECASE)
_UNIT_MULT = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4, "P": 1024**5}


def _parse_human_size(text: str) -> int | None:
    m = _SIZE_RE.search(text)
    if not m:
        return None
    val = float(m.group(1))
    unit = (m.group(2) or "").upper()
    return int(val * _UNIT_MULT.get(unit, 1))


def _check_journal_usage(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(["journalctl", "--disk-usage"], timeout=min(timeout, 5.0))
    if not res.ok:
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        return make_incomplete_check(
            check_id="logs.journal_usage", module=MODULE, title="Volume systemd-journald",
            description="Espace disque occupé par les journaux systemd.",
            status=st, source="journalctl --disk-usage",
            error_detail=res.error or "journalctl indisponible", duration_ms=res.duration_ms,
        )
    size_bytes = _parse_human_size(res.stdout) or 0
    if size_bytes >= 2 * 1024**3:
        status, sev = CheckStatus.WARNING, Severity.CRITICAL
        expl = f"Journaux systemd volumineux : {format_bytes_human(size_bytes)}."
    elif size_bytes >= 500 * 1024**2:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"Volume journald modéré à élevé : {format_bytes_human(size_bytes)}."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = f"Volume journald raisonnable : {format_bytes_human(size_bytes)}."
    return make_check(
        check_id="logs.journal_usage",
        module=MODULE,
        title="Volume systemd-journald",
        description="Mesure l'espace disque consommé par systemd-journald.",
        status=status,
        severity=sev,
        metrics={"journal_bytes": size_bytes, "journal_human": format_bytes_human(size_bytes)},
        explanation=expl,
        recommendation="Utilisez la règle deb-slim de rotation/vacuum journald (via dry-run) si le volume devient excessif.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.DEB_SLIM_RULE, reference="journal_vacuum"),
        source="journalctl --disk-usage",
        duration_ms=res.duration_ms,
    )


def _check_recent_errors(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(
        ["journalctl", "-p", "err..emerg", "--since", "-24 hours", "--no-pager", "-n", "200", "-o", "json"],
        timeout=min(timeout, 8.0),
        max_bytes=524_288,
    )
    if not res.ok:
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        return make_incomplete_check(
            check_id="logs.recent_errors", module=MODULE, title="Erreurs récentes (24h)",
            description="Regroupement des entrées err..emerg des 24 dernières heures (extraits masqués).",
            status=st, source="journalctl -p err..emerg",
            error_detail=res.error or "journalctl indisponible", duration_ms=res.duration_ms,
        )

    total = 0
    by_prio: dict[str, int] = {}
    unit_info: dict[str, dict[str, object]] = {}
    has_crit = False
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        total += 1
        prio = str(entry.get("PRIORITY", "3"))
        by_prio[prio] = by_prio.get(prio, 0) + 1
        if prio in ("0", "1", "2"):
            has_crit = True
        unit = str(entry.get("_SYSTEMD_UNIT") or entry.get("SYSLOG_IDENTIFIER") or "unknown")
        bucket = unit_info.setdefault(unit, {"unit": unit, "count": 0, "sample_redacted": ""})
        bucket["count"] = int(bucket["count"]) + 1
        if not bucket["sample_redacted"]:
            bucket["sample_redacted"] = redact_text(str(entry.get("MESSAGE", "")), max_len=160)

    top_units = sorted(unit_info.values(), key=lambda x: int(x["count"]), reverse=True)[:_MAX_TOP_UNITS]
    if has_crit or total >= 50:
        status, sev = CheckStatus.WARNING, Severity.CRITICAL
        expl = f"{total} erreur(s) échantillonnée(s) sur 24h (dont priorité critique/alerte)."
    elif total > 0:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"{total} erreur(s) échantillonnée(s) sur 24h."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = "Aucune erreur de priorité err..emerg sur les 24 dernières heures."
    return make_check(
        check_id="logs.recent_errors",
        module=MODULE,
        title="Erreurs récentes (24h)",
        description="Comptage et regroupement des erreurs journald récentes avec masquage des secrets.",
        status=status,
        severity=sev,
        metrics={
            "total_sampled": total,
            "sampled_limit_reached": total >= 200 or res.truncated,
            "by_priority": by_prio,
            "top_units": top_units,
        },
        explanation=expl,
        recommendation="Examinez les unités les plus fréquentes avec `journalctl -u <unité> -p err`.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="journalctl -p err..emerg --since '-24 hours'",
        duration_ms=res.duration_ms,
        truncated=res.truncated or len(unit_info) > _MAX_TOP_UNITS,
    )


def _check_var_log_files() -> DiagnosticCheck:
    start = time.monotonic()
    root = Path("/var/log")
    if not root.is_dir():
        return make_incomplete_check(
            check_id="logs.var_log_files", module=MODULE, title="Fichiers /var/log",
            description="Recherche des fichiers de journaux volumineux sous /var/log.",
            status=CheckStatus.UNAVAILABLE, source="/var/log", error_detail="Dossier /var/log absent",
        )
    files: list[dict[str, object]] = []
    total_bytes = 0
    walked = 0
    truncated = False
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            walked += 1
            if walked > _MAX_FILES_WALKED:
                truncated = True
                break
            p = Path(dirpath) / name
            try:
                st = p.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            total_bytes += st.st_size
            files.append({"path": str(p), "size_bytes": st.st_size, "size_human": format_bytes_human(st.st_size)})
        if truncated:
            break
    files.sort(key=lambda x: int(x["size_bytes"]), reverse=True)
    largest = files[:_MAX_LARGEST]
    max_file = int(largest[0]["size_bytes"]) if largest else 0
    if max_file >= 500 * 1024**2:
        status, sev = CheckStatus.WARNING, Severity.CRITICAL
        expl = f"Fichier journal très volumineux détecté ({format_bytes_human(max_file)})."
    elif max_file >= 100 * 1024**2:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"Un fichier de /var/log dépasse 100 MiB ({format_bytes_human(max_file)})."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = f"Volume total parcouru sous /var/log : {format_bytes_human(total_bytes)}."
    return make_check(
        check_id="logs.var_log_files",
        module=MODULE,
        title="Fichiers /var/log",
        description="Inventaire borné des fichiers les plus volumineux sous /var/log (sans suivre les liens).",
        status=status,
        severity=sev,
        metrics={"total_bytes": total_bytes, "largest_files": largest, "files_scanned": min(walked, _MAX_FILES_WALKED)},
        explanation=expl,
        recommendation="Vérifiez la rotation logrotate si un fichier texte dépasse 100 MiB.",
        remediation=RemediationInfo(possible=True, kind=RemediationKind.MANUAL),
        source="/var/log (lstat)",
        duration_ms=int((time.monotonic() - start) * 1000),
        truncated=truncated,
    )


def _check_audit_health() -> DiagnosticCheck:
    audit_path = Path("/var/log/deb-slim-audit.jsonl")
    try:
        st = audit_path.lstat()
    except FileNotFoundError:
        return make_check(
            check_id="logs.audit_health",
            module=MODULE,
            title="Journal d'audit deb-slim",
            description="Présence et permissions de /var/log/deb-slim-audit.jsonl.",
            status=CheckStatus.OK,
            severity=Severity.INFO,
            metrics={"exists": False, "mode_octal": None, "size_bytes": 0, "is_symlink": False},
            explanation="Le journal d'audit n'existe pas encore (worker non exécuté sur cet hôte).",
            recommendation="Il sera créé automatiquement en 0640 root:adm par deb-slim-worker.",
            remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
            source="/var/log/deb-slim-audit.jsonl (lstat)",
            duration_ms=0,
        )
    except OSError as exc:
        return make_incomplete_check(
            check_id="logs.audit_health", module=MODULE, title="Journal d'audit deb-slim",
            description="Présence et permissions de /var/log/deb-slim-audit.jsonl.",
            status=CheckStatus.UNAVAILABLE, source="/var/log/deb-slim-audit.jsonl",
            error_detail=str(exc.strerror or type(exc).__name__),
        )

    is_sym = stat.S_ISLNK(st.st_mode)
    mode = stat.S_IMODE(st.st_mode)
    too_open = bool(mode & 0o037)  # écriture groupe/autre ou lecture autre
    if is_sym or too_open:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"Permissions du journal d'audit à resserrer (mode {oct(mode)}, symlink={is_sym})."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = f"Journal d'audit présent et protégé (mode {oct(mode)}, {format_bytes_human(st.st_size)})."
    return make_check(
        check_id="logs.audit_health",
        module=MODULE,
        title="Journal d'audit deb-slim",
        description="Vérifie les métadonnées de /var/log/deb-slim-audit.jsonl sans lire son contenu.",
        status=status,
        severity=sev,
        metrics={"exists": True, "mode_octal": oct(mode), "size_bytes": st.st_size, "is_symlink": is_sym},
        explanation=expl,
        recommendation="Conservez /var/log/deb-slim-audit.jsonl en 0640 root:adm." if too_open or is_sym else "Aucune action requise.",
        remediation=RemediationInfo(possible=too_open or is_sym, kind=RemediationKind.MANUAL if too_open or is_sym else RemediationKind.NONE),
        source="/var/log/deb-slim-audit.jsonl (lstat)",
        duration_ms=0,
    )


def run_logs_diagnostics(*, timeout: float = 15.0) -> SubmoduleReport:
    start = time.monotonic()
    checks = [
        _check_journal_usage(timeout),
        _check_recent_errors(timeout),
        _check_var_log_files(),
        _check_audit_health(),
    ]
    return summarize_module(MODULE, checks, duration_ms=int((time.monotonic() - start) * 1000))
