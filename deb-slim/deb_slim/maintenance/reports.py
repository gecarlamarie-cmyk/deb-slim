"""Génération et export JSON / HTML des rapports de maintenance (L5.3).

Tous les rapports sont strictement expurgés (zéro secret, donnée personnelle
ou contenu de fichier). L'export HTML est autonome, sans ressource externe,
doté d'une politique CSP stricte et intégralement échappé via ``html.escape``.
"""

from __future__ import annotations

import html
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from deb_slim.diagnostics.redaction import sanitize_diagnostic_payload
from deb_slim.maintenance.alerts import redact_private_text, utc_now_iso
from scanner.disk_scanner import format_bytes


def _atomic_write_text(path: Path, text: str, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(tmp_name, mode)
        except OSError:
            pass
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _sanitize_recursive(value: Any) -> Any:
    if isinstance(value, str):
        return redact_private_text(value)
    if isinstance(value, list):
        return [_sanitize_recursive(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _sanitize_recursive(v) for k, v in value.items()}
    return value


def _compute_overall_status(alerts: Sequence[dict[str, Any]], errors: Sequence[dict[str, Any]]) -> tuple[str, str]:
    severities = [str(a.get("severity") or "info").lower() for a in alerts]
    if any(s == "critical" for s in severities):
        return "CRITICAL", "critical"
    if any(s == "error" for s in severities) or errors:
        return "ERROR", "error"
    if any(s == "warning" for s in severities):
        return "WARNING", "warning"
    return "OK", "info"


def build_maintenance_report(
    *,
    period_label: str | None = None,
    duration_ms: int = 0,
    diagnostic_payload: dict[str, Any] | None = None,
    alerts: Sequence[dict[str, Any]] | None = None,
    recommendations: Sequence[dict[str, Any] | str] | None = None,
    scheduled_runs: Sequence[dict[str, Any]] | None = None,
    execution_history: Sequence[dict[str, Any]] | None = None,
    snapshots: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Construit un rapport structuré, expurgé et prêt à exporter en JSON / HTML."""
    now = datetime.now(timezone.utc)
    label = period_label or now.strftime("%Y-%m")
    alert_list = [dict(a) for a in (alerts or [])]
    runs_list = list(scheduled_runs or [])
    exec_list = list(execution_history or [])
    snap_list = list(snapshots or [])

    # Diagnostics effectués
    diag_summary: dict[str, Any] = {
        "performed": diagnostic_payload is not None,
        "overall_status": (diagnostic_payload or {}).get("overall_status", "UNAVAILABLE"),
        "highest_severity": (diagnostic_payload or {}).get("highest_severity", "info"),
        "incomplete": bool((diagnostic_payload or {}).get("incomplete", False)),
        "counts": (diagnostic_payload or {}).get("summary") or {},
    }

    # Anomalies : alertes actives + contrôles FAIL/WARNING + snapshots invalides
    anomalies: list[dict[str, Any]] = []
    for a in alert_list:
        anomalies.append({
            "source": str(a.get("trigger") or "alert"),
            "severity": str(a.get("severity") or "warning"),
            "title": str(a.get("title") or "Anomalie"),
            "detail": str(a.get("message") or ""),
        })
    for mod in (diagnostic_payload or {}).get("modules") or []:
        if not isinstance(mod, dict):
            continue
        for chk in mod.get("checks") or []:
            if isinstance(chk, dict) and str(chk.get("status")) in ("FAIL", "ERROR", "WARNING"):
                anomalies.append({
                    "source": str(chk.get("id") or "diagnostic"),
                    "severity": str(chk.get("severity") or "warning").lower(),
                    "title": str(chk.get("title") or "Contrôle en anomalie"),
                    "detail": str(chk.get("explanation") or ""),
                })

    # Recommandations (aucune exécution destructive implicite)
    recs: list[dict[str, str]] = []
    for r in recommendations or []:
        if isinstance(r, dict):
            recs.append({
                "title": str(r.get("title") or r.get("rule_id") or "Recommandation"),
                "detail": str(r.get("detail") or r.get("explanation") or ""),
            })
        else:
            recs.append({"title": "Recommandation", "detail": str(r)})
    for a in alert_list:
        rec_txt = str(a.get("recommendation") or "").strip()
        if rec_txt:
            recs.append({"title": str(a.get("trigger") or "Alerte"), "detail": rec_txt})

    # Actions réalisées & espace réellement libéré mesuré (jamais simulé !)
    actions_performed: list[dict[str, Any]] = []
    reclaimed_bytes = 0
    errors: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}

    for run in runs_list:
        st = str(run.get("status") or "UNKNOWN")
        status_counts[st] = status_counts.get(st, 0) + 1
        actions_performed.append({
            "timestamp": run.get("timestamp") or run.get("started_at") or "",
            "source": "scheduler",
            "name": str(run.get("task_id") or ""),
            "status": st,
            "exit_code": run.get("exit_code"),
            "duration_ms": int(run.get("duration_ms") or 0),
        })
        if st in ("ERROR", "TIMEOUT", "PARTIAL", "BLOCKED", "PAUSED_AFTER_FAILURES"):
            errors.append({
                "source": str(run.get("task_id") or "scheduler"),
                "status": st,
                "message": str(run.get("error") or run.get("skipped_reason") or "Erreur d'exécution"),
            })

    for entry in exec_list:
        mode = str(entry.get("mode") or "")
        st = str(entry.get("status") or "")
        measured = 0
        if mode.upper() == "APPLY":
            measured = int(entry.get("reclaimed_bytes") or 0)
            if measured > 0:
                reclaimed_bytes += measured
        actions_performed.append({
            "timestamp": entry.get("timestamp") or "",
            "source": "executor",
            "name": str(entry.get("profile") or entry.get("operation") or "apply"),
            "status": st or mode,
            "mode": mode,
            "reclaimed_bytes": measured,
        })
        if st in ("ERROR", "PARTIAL", "FAILED") and entry.get("error"):
            errors.append({
                "source": "executor",
                "status": st,
                "message": str(entry.get("error")),
            })

    overall_status, highest_severity = _compute_overall_status(alert_list, errors)

    raw_report: dict[str, Any] = {
        "schema_version": "1.0",
        "period": label,
        "date": utc_now_iso(),
        "duration_ms": max(0, int(duration_ms)),
        "overall_status": overall_status,
        "highest_severity": highest_severity,
        "full_system_restore_capable": False,
        "diagnostics": diag_summary,
        "anomalies": anomalies,
        "recommendations": recs,
        "actions_performed": actions_performed,
        "reclaimed_bytes": reclaimed_bytes,
        "reclaimed_human": format_bytes(reclaimed_bytes),
        "snapshots_summary": {
            "count": len(snap_list),
            "invalid_count": sum(
                1 for s in snap_list if str(s.get("status") or "") in ("INCOMPLETE", "CORRUPTED")
            ),
        },
        "results_and_errors": {
            "status_counts": status_counts,
            "errors_count": len(errors),
            "errors": errors,
        },
    }
    sanitized = sanitize_diagnostic_payload(raw_report)
    return _sanitize_recursive(sanitized)


def render_report_html(report: dict[str, Any]) -> str:
    """Génère un rapport HTML autonome, sécurisé (CSP + échappement strict)."""
    esc = html.escape
    status = str(report.get("overall_status") or "OK")
    badge_color = {
        "OK": "#1b7f4b",
        "WARNING": "#a16207",
        "ERROR": "#b45309",
        "CRITICAL": "#b91c1c",
    }.get(status, "#374151")

    def _rows_anomalies() -> str:
        items = report.get("anomalies") or []
        if not items:
            return "<tr><td colspan='4'>Aucune anomalie détectée.</td></tr>"
        return "\n".join(
            f"<tr><td>{esc(str(a.get('severity', '')))}</td>"
            f"<td>{esc(str(a.get('source', '')))}</td>"
            f"<td>{esc(str(a.get('title', '')))}</td>"
            f"<td>{esc(str(a.get('detail', '')))}</td></tr>"
            for a in items
        )

    def _rows_recs() -> str:
        items = report.get("recommendations") or []
        if not items:
            return "<li>Aucune recommandation en attente.</li>"
        return "\n".join(
            f"<li><strong>{esc(str(r.get('title', '')))}</strong> : {esc(str(r.get('detail', '')))}</li>"
            for r in items
        )

    def _rows_actions() -> str:
        items = report.get("actions_performed") or []
        if not items:
            return "<tr><td colspan='5'>Aucune action enregistrée sur la période.</td></tr>"
        return "\n".join(
            f"<tr><td>{esc(str(a.get('timestamp', '')))}</td>"
            f"<td>{esc(str(a.get('source', '')))}</td>"
            f"<td>{esc(str(a.get('name', '')))}</td>"
            f"<td>{esc(str(a.get('status', '')))}</td>"
            f"<td>{esc(str(a.get('exit_code', a.get('mode', ''))))}</td></tr>"
            for a in items
        )

    def _rows_errors() -> str:
        items = (report.get("results_and_errors") or {}).get("errors") or []
        if not items:
            return "<li>Aucune erreur enregistrée.</li>"
        return "\n".join(
            f"<li><strong>{esc(str(e.get('source', '')))}</strong> [{esc(str(e.get('status', '')))}] : {esc(str(e.get('message', '')))}</li>"
            for e in items
        )

    diag = report.get("diagnostics") or {}
    snaps = report.get("snapshots_summary") or {}

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Rapport de maintenance deb-slim — {esc(str(report.get("period", "")))}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; color: #1f2937; margin: 2rem auto; max-width: 960px; padding: 0 1rem; line-height: 1.5; }}
    h1, h2 {{ color: #111827; }}
    .badge {{ display: inline-block; background: {badge_color}; color: #fff; padding: 0.2rem 0.65rem; border-radius: 4px; font-weight: 600; font-size: 0.9rem; }}
    .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 0.75rem; margin: 1.25rem 0; }}
    .card {{ border: 1px solid #d1d5db; border-radius: 6px; padding: 0.75rem 1rem; background: #f9fafb; }}
    .card strong {{ display: block; font-size: 0.85rem; color: #4b5563; }}
    table {{ width: 100%; border-collapse: collapse; margin: 0.75rem 0 1.5rem; font-size: 0.92rem; }}
    th, td {{ border: 1px solid #d1d5db; padding: 0.5rem 0.6rem; text-align: left; vertical-align: top; }}
    th {{ background: #f3f4f6; }}
    .note {{ font-size: 0.85rem; color: #4b5563; border-left: 3px solid #6b7280; padding-left: 0.75rem; margin-top: 1.5rem; }}
  </style>
</head>
<body>
  <h1>Rapport de maintenance deb-slim <span class="badge">{esc(status)}</span></h1>
  <div class="meta">
    <div class="card"><strong>Période</strong>{esc(str(report.get("period", "")))}</div>
    <div class="card"><strong>Date</strong>{esc(str(report.get("date", "")))}</div>
    <div class="card"><strong>Durée</strong>{esc(str(report.get("duration_ms", 0)))} ms</div>
    <div class="card"><strong>Espace libéré mesuré</strong>{esc(str(report.get("reclaimed_human", "0 B")))}</div>
    <div class="card"><strong>Diagnostic</strong>{esc(str(diag.get("overall_status", "UNAVAILABLE")))}</div>
    <div class="card"><strong>Snapshots logiques</strong>{esc(str(snaps.get("count", 0)))} (invalides : {esc(str(snaps.get("invalid_count", 0)))})</div>
  </div>

  <h2>Anomalies ({len(report.get("anomalies") or [])})</h2>
  <table>
    <thead><tr><th>Gravité</th><th>Source</th><th>Titre</th><th>Détail</th></tr></thead>
    <tbody>{_rows_anomalies()}</tbody>
  </table>

  <h2>Recommandations</h2>
  <ul>{_rows_recs()}</ul>

  <h2>Actions réalisées ({len(report.get("actions_performed") or [])})</h2>
  <table>
    <thead><tr><th>Horodatage</th><th>Origine</th><th>Tâche / Profil</th><th>Statut</th><th>Code / Mode</th></tr></thead>
    <tbody>{_rows_actions()}</tbody>
  </table>

  <h2>Résultats et erreurs ({esc(str((report.get("results_and_errors") or {}).get("errors_count", 0)))})</h2>
  <ul>{_rows_errors()}</ul>

  <p class="note">Confidentialité : ce rapport exclut les secrets, jetons, variables d'environnement, données personnelles et contenus de fichiers. Un snapshot logique dpkg ne permet pas une restauration intégrale du système.</p>
</body>
</html>
"""


def export_report_json(report: dict[str, Any], output_path: Path | str) -> Path:
    path = Path(output_path)
    clean = _sanitize_recursive(sanitize_diagnostic_payload(report))
    _atomic_write_text(path, json.dumps(clean, indent=2, ensure_ascii=False, allow_nan=False) + "\n", mode=0o640)
    return path


def export_report_html(report: dict[str, Any], output_path: Path | str) -> Path:
    path = Path(output_path)
    _atomic_write_text(path, render_report_html(report), mode=0o640)
    return path
