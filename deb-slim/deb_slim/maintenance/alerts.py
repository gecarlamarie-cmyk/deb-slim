"""Système local d'alertes, seuils et politique anti-répétition (L5.3).

Déclencheurs pris en charge :
- Espace disque inférieur à un seuil (``disk_low``).
- Inodes presque épuisés (``inodes_low``).
- Service systemd en échec (``systemd_failed``).
- Paquets cassés (``broken_packages``).
- Erreurs système importantes (``system_errors``).
- Échec d'une tâche planifiée (``task_failed``).
- Snapshot absent ou invalide (``snapshot_invalid``).

Respecte strictement la confidentialité : aucune variable d'environnement,
clé, jeton, mot de passe, chemin personnel privé ni contenu de fichier.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from deb_slim.diagnostics.redaction import sanitize_diagnostic_payload
from deb_slim.logger import get_logger

ALERT_TRIGGERS: tuple[str, ...] = (
    "disk_low",
    "inodes_low",
    "systemd_failed",
    "broken_packages",
    "system_errors",
    "task_failed",
    "snapshot_invalid",
)

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "warning": 1,
    "critical": 2,
    "error": 3,
}

DEFAULT_COOLDOWN_SECONDS = 86_400  # 24 h
DEFAULT_DISK_FREE_WARN_PERCENT = 20.0
DEFAULT_DISK_FREE_CRIT_PERCENT = 10.0
DEFAULT_INODES_USED_WARN_PERCENT = 85.0
DEFAULT_INODES_USED_CRIT_PERCENT = 95.0
DEFAULT_HYSTERESIS_PERCENT = 5.0

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|cookie)\s*([:=])\s*([^\s,;'\"]+)"
)
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")
_APT_CRED_RE = re.compile(r"(https?://)[^/@\s]+:[^/@\s]+@")
_HOME_FILE_RE = re.compile(r"/home/[^/\s'\"]+/[^\s'\"]+")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def redact_private_text(text: Any) -> str:
    """Expurge les secrets, jetons, identifiants et chemins personnels détaillés."""
    raw = str(text or "")
    if not raw:
        return ""
    cleaned = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", raw)
    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _APT_CRED_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _SECRET_ASSIGN_RE.sub(r"\1\2[REDACTED]", cleaned)
    cleaned = _HOME_FILE_RE.sub("/home/[REDACTED]", cleaned)
    return cleaned


@dataclass(frozen=True)
class AlertThresholds:
    """Seuils configurables avec hystérésis anti-battement."""

    disk_free_warn_percent: float = DEFAULT_DISK_FREE_WARN_PERCENT
    disk_free_crit_percent: float = DEFAULT_DISK_FREE_CRIT_PERCENT
    inodes_used_warn_percent: float = DEFAULT_INODES_USED_WARN_PERCENT
    inodes_used_crit_percent: float = DEFAULT_INODES_USED_CRIT_PERCENT
    hysteresis_percent: float = DEFAULT_HYSTERESIS_PERCENT
    cooldown_seconds: int = DEFAULT_COOLDOWN_SECONDS


@dataclass
class AlertEvent:
    """Représentation structurée et expurgée d'une alerte locale."""

    trigger: str
    alert_key: str
    severity: str
    title: str
    message: str
    recommendation: str = ""
    notified: bool = False
    suppressed_by_cooldown: bool = False
    detected_at: str = field(default_factory=utc_now_iso)
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["title"] = redact_private_text(payload["title"])
        payload["message"] = redact_private_text(payload["message"])
        payload["recommendation"] = redact_private_text(payload["recommendation"])
        payload["metrics"] = sanitize_diagnostic_payload(payload["metrics"])
        return payload


def _atomic_write_json(path: Path, data: Any, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n")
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


def _append_jsonl(path: Path, entry: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    clean = sanitize_diagnostic_payload(entry)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(clean, ensure_ascii=False, allow_nan=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chmod(path, 0o640)
    except OSError:
        pass


def _extract_checks(diagnostic_payload: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(diagnostic_payload, dict):
        return []
    checks: list[dict[str, Any]] = []
    for mod in diagnostic_payload.get("modules") or []:
        if not isinstance(mod, dict):
            continue
        for chk in mod.get("checks") or []:
            if isinstance(chk, dict):
                checks.append(chk)
    return checks


class AlertManager:
    """Évalue les 7 déclencheurs d'alerte avec hystérésis et anti-répétition."""

    def __init__(
        self,
        *,
        state_dir: Path | str,
        thresholds: AlertThresholds | None = None,
        clock_fn: Callable[[], float] = time.time,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.alerts_state_path = self.state_dir / "alerts_state.json"
        self.notifications_path = self.state_dir / "notifications.jsonl"
        self.thresholds = thresholds or AlertThresholds()
        self._clock = clock_fn
        self._logger = get_logger("deb-slim-alerts")

    def _load_alert_state(self) -> dict[str, Any]:
        if not self.alerts_state_path.is_file():
            return {"active": {}, "last_sent": {}}
        try:
            data = json.loads(self.alerts_state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("active", {})
                data.setdefault("last_sent", {})
                return data
        except (json.JSONDecodeError, OSError):
            pass
        return {"active": {}, "last_sent": {}}

    def _save_alert_state(self, state: dict[str, Any]) -> None:
        _atomic_write_json(self.alerts_state_path, state, mode=0o640)

    def load_active_alerts(self) -> dict[str, Any]:
        return dict(self._load_alert_state().get("active") or {})

    def _apply_notification_policy(
        self,
        events: list[AlertEvent],
        *,
        resolved_keys: Sequence[str] = (),
        emit: bool = True,
    ) -> list[AlertEvent]:
        state = self._load_alert_state()
        active_map: dict[str, Any] = state.setdefault("active", {})
        last_sent_map: dict[str, Any] = state.setdefault("last_sent", {})
        now_ts = self._clock()
        cooldown = max(0, int(self.thresholds.cooldown_seconds))

        # Nettoyage des alertes résolues hors bande d'hystérésis
        for key in list(active_map.keys()):
            if key in resolved_keys:
                active_map.pop(key, None)

        for event in events:
            event.title = redact_private_text(event.title)
            event.message = redact_private_text(event.message)
            event.recommendation = redact_private_text(event.recommendation)

            sev_rank = SEVERITY_RANK.get(event.severity, 1)
            prev = last_sent_map.get(event.alert_key)
            suppressed = False
            if isinstance(prev, dict):
                prev_ts = float(prev.get("ts", 0.0))
                prev_rank = SEVERITY_RANK.get(str(prev.get("severity", "info")), 0)
                # Une aggravation (warning -> critical) contourne le cooldown.
                if sev_rank <= prev_rank and (now_ts - prev_ts) < cooldown:
                    suppressed = True

            active_map[event.alert_key] = {
                "trigger": event.trigger,
                "severity": event.severity,
                "title": event.title,
                "message": event.message,
                "updated_at": event.detected_at,
                "metrics": sanitize_diagnostic_payload(event.metrics),
            }

            if suppressed:
                event.suppressed_by_cooldown = True
                event.notified = False
                continue

            if emit:
                last_sent_map[event.alert_key] = {
                    "ts": now_ts,
                    "severity": event.severity,
                    "at": event.detected_at,
                }
                event.notified = True
                record = event.to_dict()
                _append_jsonl(self.notifications_path, record)
                log_line = (
                    f"ALERT [{event.severity.upper()}] {event.trigger} "
                    f"({event.alert_key}) : {event.message}"
                )
                if event.severity in ("critical", "error"):
                    self._logger.error(log_line)
                else:
                    self._logger.warning(log_line)

        self._save_alert_state(state)
        return events

    def evaluate(
        self,
        *,
        mounts: Sequence[dict[str, Any]] | None = None,
        diagnostic_payload: dict[str, Any] | None = None,
        failed_units: Sequence[str] | None = None,
        broken_packages: Sequence[str] | None = None,
        scheduled_runs: Sequence[dict[str, Any]] | None = None,
        snapshots: Sequence[dict[str, Any]] | None = None,
        emit_notifications: bool = True,
    ) -> dict[str, Any]:
        """Évalue les 7 déclencheurs d'alerte et applique l'anti-répétition."""
        th = self.thresholds
        prev_active = self._load_alert_state().get("active") or {}
        events: list[AlertEvent] = []
        current_keys: set[str] = set()
        resolved_keys: list[str] = []

        # 1. Espace disque inférieur à un seuil + 2. Inodes presque épuisés
        evaluated_mount_keys: set[str] = set()
        for item in mounts or []:
            mp = str(item.get("mountpoint") or "")
            if not mp:
                continue
            free_pct = item.get("free_percent")
            if free_pct is None and item.get("used_percent") is not None:
                free_pct = max(0.0, 100.0 - float(item["used_percent"]))
            inode_used = item.get("inode_percent")

            if free_pct is not None:
                free_pct_f = round(float(free_pct), 2)
                disk_key = f"disk:{mp}"
                evaluated_mount_keys.add(disk_key)
                prev_lvl = str((prev_active.get(disk_key) or {}).get("severity") or "")
                level = ""
                if free_pct_f <= th.disk_free_crit_percent:
                    level = "critical"
                elif prev_lvl == "critical" and free_pct_f < (th.disk_free_crit_percent + th.hysteresis_percent):
                    level = "critical"
                elif free_pct_f <= th.disk_free_warn_percent:
                    level = "warning"
                elif prev_lvl == "warning" and free_pct_f < (th.disk_free_warn_percent + th.hysteresis_percent):
                    level = "warning"

                if level:
                    current_keys.add(disk_key)
                    events.append(AlertEvent(
                        trigger="disk_low",
                        alert_key=disk_key,
                        severity=level,
                        title=f"Espace disque faible sur {mp}",
                        message=f"Il reste {free_pct_f:.1f} % d'espace libre sur {mp}.",
                        recommendation="Exécutez `deb-slim recommend --profile prudent` pour simuler les gains sûrs.",
                        metrics={"mountpoint": mp, "free_percent": free_pct_f},
                    ))
                elif disk_key in prev_active:
                    resolved_keys.append(disk_key)

            if inode_used is not None:
                inode_f = round(float(inode_used), 2)
                inode_key = f"inodes:{mp}"
                evaluated_mount_keys.add(inode_key)
                prev_lvl = str((prev_active.get(inode_key) or {}).get("severity") or "")
                level = ""
                if inode_f >= th.inodes_used_crit_percent:
                    level = "critical"
                elif prev_lvl == "critical" and inode_f > (th.inodes_used_crit_percent - th.hysteresis_percent):
                    level = "critical"
                elif inode_f >= th.inodes_used_warn_percent:
                    level = "warning"
                elif prev_lvl == "warning" and inode_f > (th.inodes_used_warn_percent - th.hysteresis_percent):
                    level = "warning"

                if level:
                    current_keys.add(inode_key)
                    events.append(AlertEvent(
                        trigger="inodes_low",
                        alert_key=inode_key,
                        severity=level,
                        title=f"Inodes presque épuisés sur {mp}",
                        message=f"{inode_f:.1f} % des inodes sont utilisés sur {mp}.",
                        recommendation="Identifiez les répertoires contenant de nombreux petits fichiers (ex. caches temporaires).",
                        metrics={"mountpoint": mp, "inode_percent": inode_f},
                    ))
                elif inode_key in prev_active:
                    resolved_keys.append(inode_key)

        checks = _extract_checks(diagnostic_payload)

        # 3. Services systemd en échec
        failed_list = sorted({str(u).strip() for u in (failed_units or []) if str(u).strip()})
        for chk in checks:
            cid = str(chk.get("id") or "")
            if cid.startswith("services.") and str(chk.get("status")) in ("FAIL", "ERROR"):
                metrics = chk.get("metrics") or {}
                for unit in metrics.get("failed_units") or []:
                    u_name = str(unit).strip()
                    if u_name and u_name not in failed_list:
                        failed_list.append(u_name)
                if not metrics.get("failed_units") and not failed_list:
                    failed_list.append(cid)
        if failed_units is not None or checks:
            for unit in sorted(set(failed_list)):
                key = f"systemd:{unit}"
                current_keys.add(key)
                events.append(AlertEvent(
                    trigger="systemd_failed",
                    alert_key=key,
                    severity="critical",
                    title=f"Service systemd en échec : {unit}",
                    message=f"L'unité systemd '{unit}' est en état d'échec.",
                    recommendation=f"Consultez `systemctl status {unit}` et `journalctl -u {unit}`.",
                    metrics={"unit": unit},
                ))
            for k in list(prev_active.keys()):
                if k.startswith("systemd:") and k not in current_keys:
                    resolved_keys.append(k)

        # 4. Paquets cassés
        broken_list = sorted({str(p).strip() for p in (broken_packages or []) if str(p).strip()})
        for chk in checks:
            cid = str(chk.get("id") or "")
            if ("broken" in cid or cid.startswith("apt.")) and str(chk.get("status")) == "FAIL":
                metrics = chk.get("metrics") or {}
                for pkg in metrics.get("broken_packages") or []:
                    p_name = str(pkg).strip()
                    if p_name and p_name not in broken_list:
                        broken_list.append(p_name)
                if not broken_list:
                    broken_list.append(cid)
        if broken_packages is not None or checks:
            if broken_list:
                key = "apt:broken_packages"
                current_keys.add(key)
                events.append(AlertEvent(
                    trigger="broken_packages",
                    alert_key=key,
                    severity="critical",
                    title="Paquets cassés détectés",
                    message=f"{len(broken_list)} paquet(s)/contrôle(s) APT en échec : {', '.join(broken_list[:10])}.",
                    recommendation="Vérifiez avec `dpkg --audit` et `apt-get check` (aucune réparation automatique).",
                    metrics={"count": len(broken_list), "packages": broken_list[:20]},
                ))
            elif "apt:broken_packages" in prev_active:
                resolved_keys.append("apt:broken_packages")

        # 5. Erreurs système importantes
        sys_errors: list[str] = []
        for chk in checks:
            sev = str(chk.get("severity") or "").lower()
            st = str(chk.get("status") or "")
            cid = str(chk.get("id") or "")
            if sev in ("critical", "high", "error") and st in ("FAIL", "ERROR"):
                if not cid.startswith("services.") and not cid.startswith("apt."):
                    sys_errors.append(cid)
        if checks:
            if sys_errors:
                key = "system:critical_errors"
                current_keys.add(key)
                events.append(AlertEvent(
                    trigger="system_errors",
                    alert_key=key,
                    severity="error",
                    title="Erreurs système importantes détectées",
                    message=f"{len(sys_errors)} contrôle(s) critique(s) en erreur : {', '.join(sys_errors[:8])}.",
                    recommendation="Exécutez `deb-slim diagnose --verbose` pour examiner les détails expurgés.",
                    metrics={"checks": sys_errors[:15]},
                ))
            elif "system:critical_errors" in prev_active:
                resolved_keys.append("system:critical_errors")

        # 6. Échec d'une tâche planifiée
        if scheduled_runs is not None:
            latest_by_task: dict[str, dict[str, Any]] = {}
            for run in scheduled_runs:
                tid = str(run.get("task_id") or "")
                if tid and tid not in latest_by_task:
                    latest_by_task[tid] = run
            for tid, run in latest_by_task.items():
                st = str(run.get("status") or "")
                key = f"task:{tid}"
                if st in ("ERROR", "TIMEOUT", "PAUSED_AFTER_FAILURES", "BLOCKED"):
                    current_keys.add(key)
                    sev = "critical" if st == "PAUSED_AFTER_FAILURES" else "error"
                    events.append(AlertEvent(
                        trigger="task_failed",
                        alert_key=key,
                        severity=sev,
                        title=f"Échec de la tâche planifiée '{tid}'",
                        message=f"Dernier statut : {st} ({run.get('error') or run.get('skipped_reason') or 'voir historique'}).",
                        recommendation=f"Consultez `deb-slim maintenance status {tid}` et l'historique.",
                        metrics={"task_id": tid, "status": st, "exit_code": run.get("exit_code")},
                    ))
                elif key in prev_active:
                    resolved_keys.append(key)

        # 7. Snapshot absent ou invalide
        if snapshots is not None:
            key = "snapshot:health"
            if len(snapshots) == 0:
                current_keys.add(key)
                events.append(AlertEvent(
                    trigger="snapshot_invalid",
                    alert_key=key,
                    severity="warning",
                    title="Aucun snapshot logique disponible",
                    message="Aucun snapshot logique dpkg v2 n'est présent avant une opération de maintenance.",
                    recommendation="Créez un snapshot avec `deb-slim snapshot create` (ne remplace pas une sauvegarde complète).",
                    metrics={"count": 0, "invalid_count": 0},
                ))
            else:
                invalid = [
                    s.get("snapshot_id") or s.get("timestamp")
                    for s in snapshots
                    if str(s.get("status") or "") in ("INCOMPLETE", "CORRUPTED")
                ]
                if invalid:
                    current_keys.add(key)
                    events.append(AlertEvent(
                        trigger="snapshot_invalid",
                        alert_key=key,
                        severity="warning",
                        title="Snapshot(s) logique(s) invalide(s)",
                        message=f"{len(invalid)} snapshot(s) incomplet(s) ou corrompu(s) détecté(s).",
                        recommendation="Exécutez `deb-slim snapshot verify` pour contrôler l'intégrité SHA-256.",
                        metrics={"count": len(snapshots), "invalid_count": len(invalid)},
                    ))
                elif key in prev_active:
                    resolved_keys.append(key)

        processed = self._apply_notification_policy(
            events,
            resolved_keys=resolved_keys,
            emit=emit_notifications,
        )
        return {
            "evaluated_at": utc_now_iso(),
            "alerts_count": len(processed),
            "notified_count": sum(1 for e in processed if e.notified),
            "suppressed_count": sum(1 for e in processed if e.suppressed_by_cooldown),
            "resolved_keys": resolved_keys,
            "alerts": [e.to_dict() for e in processed],
        }
