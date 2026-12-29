"""Moteur d'exécution unitaire (oneshot) de la maintenance programmée L5.2.

Aucun ordonnanceur Python permanent n'est exécuté : chaque invocation traite
une seule tâche bornée (déclenchée par timer systemd ou CLI) puis quitte avec
un code de sortie normalisé.
"""

from __future__ import annotations

import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from deb_slim.diagnostics import get_diagnostic_report, run_all_diagnostics
from deb_slim.diagnostics.redaction import sanitize_diagnostic_payload
from deb_slim.executor import run_rules
from deb_slim.logger import get_logger, load_history
from deb_slim.maintenance.alerts import AlertManager
from deb_slim.maintenance.reports import build_maintenance_report, export_report_html
from deb_slim.maintenance.locks import (
    ConflictReport,
    MaintenanceLock,
    MaintenanceLockError,
    check_apt_conflicts,
    check_external_deb_slim_locks,
)
from deb_slim.maintenance.models import (
    ALLOWED_CLEANUP_RULES,
    DEFAULT_DISK_CRIT_PERCENT,
    DEFAULT_DISK_HYSTERESIS_PERCENT,
    DEFAULT_DISK_WARN_PERCENT,
    DEFAULT_INODE_WARN_PERCENT,
    EXIT_BLOCKED,
    EXIT_CONFIG_ERROR,
    EXIT_DEFERRED,
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_PARTIAL,
    EXIT_TIMEOUT,
    KIND_CLEANUP,
    KIND_READ_ONLY,
    ScheduledTaskSpec,
    extract_rule_id,
    is_rule_allowed_for_scheduled_cleanup,
)
from deb_slim.maintenance.store import MaintenanceStore, utc_now_iso
from deb_slim.maintenance.systemd_units import SystemdManager
from deb_slim.meta_detector import detect_meta_packages_with_versions
from deb_slim.rules_engine import (
    DEFAULT_PROTECTED_PACKAGES,
    DEFAULT_PROTECTED_PATHS,
    RISK_BLOCKED,
    RISK_SAFE,
    build_rules_list,
    load_rules_config,
)
from deb_slim.snapshot import list_snapshots
from deb_slim.version import rules_checksum
from scanner.disk_scanner import get_disk_usage, scan_directory

_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "warning": 1,
    "critical": 2,
    "error": 3,
    "none": 99,
}

_ALLOWED_SCAN_ROOTS = ("/home", "/var", "/usr", "/opt")


def _default_ac_power_probe() -> bool | None:
    """Retourne True sur secteur, False sur batterie, ou None si indéterminable (fixe/VM)."""
    power_dir = Path("/sys/class/power_supply")
    if not power_dir.is_dir():
        return None
    found_battery = False
    found_online_ac = False
    for entry in power_dir.iterdir():
        type_file = entry / "type"
        if not type_file.is_file():
            continue
        try:
            ptype = type_file.read_text(encoding="utf-8", errors="ignore").strip().lower()
        except OSError:
            continue
        if ptype == "mains":
            online_file = entry / "online"
            if online_file.is_file():
                try:
                    if online_file.read_text(encoding="utf-8").strip() == "1":
                        found_online_ac = True
                except OSError:
                    pass
        elif ptype == "battery":
            found_battery = True
    if found_online_ac:
        return True
    if found_battery:
        return False
    return None


def _default_statvfs(path: str) -> os.statvfs_result:
    return os.statvfs(path)


class MaintenanceEngine:
    """Orchestrateur one-shot L5.2 (tâches lecture seule et nettoyage strictement opt-in)."""

    def __init__(
        self,
        *,
        state_dir: Path | str | None = None,
        lock_path: Path | None = None,
        systemd_manager: SystemdManager | None = None,
        rules_path: Path | str | None = None,
        ac_power_probe: Callable[[], bool | None] = _default_ac_power_probe,
        apt_conflict_probe: Callable[[], ConflictReport] = check_apt_conflicts,
        external_lock_probe: Callable[[], ConflictReport] = check_external_deb_slim_locks,
        statvfs_fn: Callable[[str], Any] = _default_statvfs,
        diagnostics_fn: Callable[..., Any] | None = None,
        rules_runner_fn: Callable[..., dict[str, Any]] = run_rules,
        clock_fn: Callable[[], float] = time.time,
        uid_fn: Callable[[], int] = os.geteuid,
    ) -> None:
        self.store = MaintenanceStore(state_dir=state_dir)
        self.lock_path = lock_path
        self.systemd = systemd_manager or SystemdManager(state_dir=self.store.state_dir)
        self.rules_path = Path(rules_path) if rules_path is not None else None
        self._ac_power_probe = ac_power_probe
        self._apt_conflict_probe = apt_conflict_probe
        self._external_lock_probe = external_lock_probe
        self._statvfs = statvfs_fn
        self._diagnostics_fn = diagnostics_fn
        self._rules_runner = rules_runner_fn
        self._clock = clock_fn
        self._uid_fn = uid_fn
        self._logger = get_logger("deb-slim-maintenance")

    # --- CRUD & activation ---

    def list_tasks(self) -> list[dict[str, Any]]:
        tasks = self.store.load_tasks()
        state = self.store.load_state()
        flag_present = self.store.is_cleanup_flag_present()
        items: list[dict[str, Any]] = []
        for tid in sorted(tasks):
            spec = tasks[tid]
            st = state["tasks"].get(tid) if isinstance(state["tasks"].get(tid), dict) else {}
            timer_info = self.systemd.timer_status(spec)
            items.append({
                "id": spec.id,
                "name": spec.name,
                "kind": spec.kind,
                "unit_name": spec.unit_name,
                "destructive": spec.destructive,
                "enabled": spec.enabled,
                "enabled_by_default": spec.enabled_by_default,
                "confirm_scheduled_cleanup": spec.confirm_scheduled_cleanup,
                "cleanup_flag_present": flag_present if spec.kind == KIND_CLEANUP else None,
                "available_immediately": spec.kind == KIND_READ_ONLY,
                "on_calendar": spec.schedule.on_calendar,
                "randomized_delay_sec": spec.schedule.randomized_delay_sec,
                "persistent": spec.schedule.persistent,
                "user": spec.execution.user,
                "allowed_actions": list(spec.allowed_actions),
                "last_run_at": st.get("last_run_at"),
                "last_status": st.get("last_status"),
                "last_exit_code": st.get("last_exit_code"),
                "last_skipped_reason": st.get("last_skipped_reason", ""),
                "consecutive_failures": int(st.get("consecutive_failures", 0)),
                "paused": bool(st.get("paused", False)),
                "paused_reason": st.get("paused_reason", ""),
                "timer": timer_info,
            })
        return items

    def task_status(self, task_id: str | None = None) -> dict[str, Any]:
        if task_id is None:
            all_tasks = self.list_tasks()
            active_alerts = self.store.load_state().get("alerts") or {}
            return {
                "state_dir": str(self.store.state_dir),
                "tasks_count": len(all_tasks),
                "enabled_count": sum(1 for t in all_tasks if t["enabled"]),
                "paused_count": sum(1 for t in all_tasks if t["paused"]),
                "active_alerts": active_alerts,
                "tasks": all_tasks,
            }
        spec = self.store.get_task(task_id)
        st = self.store.get_task_state(task_id)
        recent = self.store.load_runs(task_id=task_id, limit=10)
        return {
            "task": spec.to_dict(),
            "state": st,
            "cleanup_flag_present": self.store.is_cleanup_flag_present() if spec.kind == KIND_CLEANUP else None,
            "timer": self.systemd.timer_status(spec),
            "recent_runs": recent,
        }

    def create_task(self, spec: ScheduledTaskSpec) -> dict[str, Any]:
        created = self.store.create_task(spec)
        return {"ok": True, "status": "CREATED", "task": created.to_dict()}

    def update_task(self, task_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        updated = self.store.update_task(task_id, updates)
        return {"ok": True, "status": "UPDATED", "task": updated.to_dict()}

    def enable_task(
        self,
        task_id: str,
        *,
        confirm: bool = False,
        actor_uid: int | None = None,
        apply_systemd: bool = False,
    ) -> dict[str, Any]:
        uid = self._uid_fn() if actor_uid is None else int(actor_uid)
        spec = self.store.get_task(task_id)
        spec.validate()

        if spec.kind == KIND_CLEANUP:
            if uid != 0:
                return {
                    "ok": False,
                    "status": "PERMISSION_DENIED",
                    "exit_code": EXIT_BLOCKED,
                    "reason": "Seul root (uid=0) peut activer une tâche de nettoyage programmée.",
                }
            if not confirm:
                return {
                    "ok": False,
                    "status": "CONFIRMATION_REQUIRED",
                    "exit_code": EXIT_BLOCKED,
                    "reason": (
                        "Confirmation explicite (--confirm) requise pour activer "
                        f"la tâche de nettoyage '{task_id}'."
                    ),
                }
            updated = self.store.update_task(
                task_id,
                {"enabled": True, "confirm_scheduled_cleanup": True},
            )
            self.store.write_cleanup_flag(task_id, actor_uid=uid)
        else:
            updated = self.store.update_task(task_id, {"enabled": True})

        self.store.reset_circuit_breaker(task_id)

        systemd_info: dict[str, Any] = {"applied": False}
        if apply_systemd:
            install_info = self.systemd.install_units(updated)
            ok_en, msg_en = self.systemd.enable_timer(updated)
            systemd_info = {
                "applied": True,
                "install": install_info,
                "enabled": ok_en,
                "message": msg_en,
            }

        self._logger.info("MAINTENANCE enable task=%s kind=%s uid=%s systemd=%s", task_id, spec.kind, uid, apply_systemd)
        return {
            "ok": True,
            "status": "ENABLED",
            "exit_code": EXIT_OK,
            "task_id": task_id,
            "kind": spec.kind,
            "cleanup_flag_present": self.store.is_cleanup_flag_present() if spec.kind == KIND_CLEANUP else None,
            "systemd": systemd_info,
        }

    def disable_task(
        self,
        task_id: str,
        *,
        actor_uid: int | None = None,
        apply_systemd: bool = False,
    ) -> dict[str, Any]:
        uid = self._uid_fn() if actor_uid is None else int(actor_uid)
        spec = self.store.get_task(task_id)

        if spec.kind == KIND_CLEANUP:
            updated = self.store.update_task(
                task_id,
                {"enabled": False, "confirm_scheduled_cleanup": False},
            )
            self.store.remove_cleanup_flag()
        else:
            updated = self.store.update_task(task_id, {"enabled": False})

        systemd_info: dict[str, Any] = {"applied": False}
        if apply_systemd:
            ok_dis, msg_dis = self.systemd.disable_timer(updated)
            systemd_info = {"applied": True, "disabled": ok_dis, "message": msg_dis}

        self._logger.info("MAINTENANCE disable task=%s kind=%s uid=%s systemd=%s", task_id, spec.kind, uid, apply_systemd)
        return {
            "ok": True,
            "status": "DISABLED",
            "exit_code": EXIT_OK,
            "task_id": task_id,
            "kind": spec.kind,
            "cleanup_flag_present": self.store.is_cleanup_flag_present() if spec.kind == KIND_CLEANUP else None,
            "systemd": systemd_info,
        }

    # --- Notifications avec anti-spam ---

    def _emit_notification(
        self,
        *,
        task: ScheduledTaskSpec,
        alert_key: str,
        severity: str,
        message: str,
        force: bool = False,
    ) -> bool:
        min_rank = _SEVERITY_RANK.get(task.notifications.min_severity, 1)
        sev_rank = _SEVERITY_RANK.get(severity, 0)
        if sev_rank < min_rank:
            return False

        state = self.store.load_state()
        last_sent_map = state.setdefault("notifications_last_sent", {})
        now_ts = self._clock()
        prev = last_sent_map.get(alert_key)
        cooldown = max(0, int(task.notifications.cooldown_sec))

        if not force and isinstance(prev, dict):
            prev_ts = float(prev.get("ts", 0.0))
            prev_rank = _SEVERITY_RANK.get(str(prev.get("severity", "info")), 0)
            # Aggravation (ex: warning -> critical) contourne le cooldown.
            if sev_rank <= prev_rank and (now_ts - prev_ts) < cooldown:
                return False

        last_sent_map[alert_key] = {"ts": now_ts, "severity": severity, "at": utc_now_iso()}
        self.store.save_state(state)

        log_msg = f"NOTIFY [{severity.upper()}] task={task.id} key={alert_key} : {message}"
        if severity in ("critical", "error"):
            self._logger.error(log_msg)
        elif severity == "warning":
            self._logger.warning(log_msg)
        else:
            self._logger.info(log_msg)

        if "desktop" in task.notifications.channels:
            self.store.record_notification({
                "task_id": task.id,
                "alert_key": alert_key,
                "severity": severity,
                "message": message,
                "channel": "desktop",
            })
        return True

    # --- Exécution one-shot ---

    def _finalize_run(
        self,
        *,
        task: ScheduledTaskSpec,
        run_id: str,
        started_at: str,
        started_mono: float,
        trigger: str,
        status: str,
        exit_code: int,
        summary: dict[str, Any] | None = None,
        skipped_reason: str = "",
        error: str = "",
        counts_as_failure: bool = False,
        resets_failures: bool = False,
    ) -> dict[str, Any]:
        duration_ms = max(0, int((time.monotonic() - started_mono) * 1000))
        record = {
            "run_id": run_id,
            "task_id": task.id,
            "kind": task.kind,
            "trigger": trigger,
            "started_at": started_at,
            "duration_ms": duration_ms,
            "status": status,
            "exit_code": exit_code,
            "skipped_reason": skipped_reason,
            "error": error,
            "summary": sanitize_diagnostic_payload(summary or {}),
        }
        persisted = self.store.record_run(record)

        prev_state = self.store.get_task_state(task.id)
        consec = int(prev_state.get("consecutive_failures", 0))
        paused = bool(prev_state.get("paused", False))
        paused_reason = str(prev_state.get("paused_reason", ""))

        if resets_failures:
            consec = 0
            paused = False
            paused_reason = ""
        elif counts_as_failure:
            consec += 1
            if (
                task.kind == KIND_CLEANUP
                and consec >= int(task.failure_policy.pause_after_consecutive_failures)
            ):
                paused = True
                paused_reason = f"Suspendue automatiquement après {consec} échecs consécutifs."
                self._emit_notification(
                    task=task,
                    alert_key=f"breaker:{task.id}",
                    severity="critical",
                    message=paused_reason,
                    force=True,
                )

        self.store.update_task_state(
            task.id,
            {
                "last_run_at": started_at,
                "last_status": status,
                "last_exit_code": exit_code,
                "last_skipped_reason": skipped_reason,
                "consecutive_failures": consec,
                "paused": paused,
                "paused_reason": paused_reason,
            },
        )
        self._logger.info(
            "MAINTENANCE run=%s task=%s status=%s exit=%d duration_ms=%d reason=%s",
            run_id,
            task.id,
            status,
            exit_code,
            duration_ms,
            skipped_reason or error or "ok",
        )
        return persisted

    def run_task(
        self,
        task_id: str,
        *,
        dry_run: bool | None = None,
        confirm: bool = False,
        scheduled: bool = False,
        trigger: str = "manual",
        actor_uid: int | None = None,
        reset_breaker: bool = False,
    ) -> dict[str, Any]:
        run_id = uuid.uuid4().hex[:12]
        started_at = utc_now_iso()
        started_mono = time.monotonic()
        uid = self._uid_fn() if actor_uid is None else int(actor_uid)

        try:
            task = self.store.get_task(task_id)
            task.validate()
        except (KeyError, ValueError) as exc:
            return {
                "run_id": run_id,
                "task_id": task_id,
                "status": "CONFIG_ERROR",
                "exit_code": EXIT_CONFIG_ERROR,
                "error": str(exc),
                "summary": {},
            }

        if reset_breaker:
            self.store.reset_circuit_breaker(task.id)

        current_state = self.store.get_task_state(task.id)
        if bool(current_state.get("paused")):
            return self._finalize_run(
                task=task,
                run_id=run_id,
                started_at=started_at,
                started_mono=started_mono,
                trigger=trigger,
                status="PAUSED_AFTER_FAILURES",
                exit_code=EXIT_BLOCKED,
                skipped_reason=str(current_state.get("paused_reason") or "Tâche suspendue par le disjoncteur."),
            )

        # Détermination du mode effectif (simulation par défaut pour cleanup).
        if task.kind == KIND_CLEANUP:
            if dry_run is None:
                effective_dry_run = bool(task.conditions.dry_run_only_by_default) if scheduled else True
            else:
                effective_dry_run = bool(dry_run)
        else:
            effective_dry_run = False

        # Contrôle d'autorisation pour les tâches de nettoyage.
        if task.kind == KIND_CLEANUP and not effective_dry_run:
            if uid != 0:
                return self._finalize_run(
                    task=task,
                    run_id=run_id,
                    started_at=started_at,
                    started_mono=started_mono,
                    trigger=trigger,
                    status="PERMISSION_DENIED",
                    exit_code=EXIT_BLOCKED,
                    skipped_reason="Exécution réelle de nettoyage réservée à root (uid=0).",
                )
            if scheduled:
                opted_in = (
                    task.enabled
                    and task.confirm_scheduled_cleanup
                    and self.store.is_cleanup_flag_present()
                )
                if not opted_in:
                    return self._finalize_run(
                        task=task,
                        run_id=run_id,
                        started_at=started_at,
                        started_mono=started_mono,
                        trigger=trigger,
                        status="SKIPPED_NOT_OPTED_IN",
                        exit_code=EXIT_DEFERRED,
                        skipped_reason="Double opt-in requis (enabled + confirm_scheduled_cleanup + cleanup-enabled.flag).",
                    )
            elif not confirm:
                return self._finalize_run(
                    task=task,
                    run_id=run_id,
                    started_at=started_at,
                    started_mono=started_mono,
                    trigger=trigger,
                    status="CONFIRMATION_REQUIRED",
                    exit_code=EXIT_BLOCKED,
                    skipped_reason="Confirmation explicite (--confirm) requise pour exécuter le nettoyage.",
                )

        # Condition batterie (AC power)
        if task.conditions.require_ac_power and not effective_dry_run:
            ac = self._ac_power_probe()
            if ac is False:
                return self._finalize_run(
                    task=task,
                    run_id=run_id,
                    started_at=started_at,
                    started_mono=started_mono,
                    trigger=trigger,
                    status="DEFERRED_ON_BATTERY",
                    exit_code=EXIT_DEFERRED,
                    skipped_reason="Machine sur batterie : exécution reportée.",
                )

        # Ordre canonique des verrous : scheduler.lock -> external deb-slim -> APT/dpkg
        lock = MaintenanceLock(lock_path=self.lock_path, task_id=task.id)
        try:
            lock.acquire()
        except MaintenanceLockError as exc:
            return self._finalize_run(
                task=task,
                run_id=run_id,
                started_at=started_at,
                started_mono=started_mono,
                trigger=trigger,
                status="DEFERRED_DEB_SLIM_BUSY",
                exit_code=EXIT_DEFERRED,
                skipped_reason=str(exc),
            )

        try:
            if task.conditions.require_no_deb_slim_lock:
                ext = self._external_lock_probe()
                if ext.deb_slim_busy:
                    return self._finalize_run(
                        task=task,
                        run_id=run_id,
                        started_at=started_at,
                        started_mono=started_mono,
                        trigger=trigger,
                        status="DEFERRED_DEB_SLIM_BUSY",
                        exit_code=EXIT_DEFERRED,
                        skipped_reason="; ".join(ext.reasons),
                        summary={"conflicts": ext.to_dict()},
                    )

            apt_conflicts = self._apt_conflict_probe() if task.conditions.require_no_apt_lock else ConflictReport()
            if task.kind == KIND_CLEANUP and task.conditions.require_no_apt_lock and apt_conflicts.apt_busy:
                return self._finalize_run(
                    task=task,
                    run_id=run_id,
                    started_at=started_at,
                    started_mono=started_mono,
                    trigger=trigger,
                    status="DEFERRED_APT_BUSY",
                    exit_code=EXIT_DEFERRED,
                    skipped_reason="; ".join(apt_conflicts.reasons),
                    summary={"conflicts": apt_conflicts.to_dict()},
                )

            # Dispatch métier
            if task.id == "daily-diagnose":
                status, exit_code, summary = self._exec_daily_diagnose()
            elif task.id == "weekly-storage":
                status, exit_code, summary = self._exec_weekly_storage(task)
            elif task.id == "monthly-report":
                status, exit_code, summary = self._exec_monthly_report()
            elif task.id == "package-check":
                status, exit_code, summary = self._exec_package_check(apt_conflicts)
            elif task.id == "disk-thresholds":
                status, exit_code, summary = self._exec_disk_thresholds(task)
            elif task.kind == KIND_CLEANUP:
                status, exit_code, summary = self._exec_cleanup(task, dry_run=effective_dry_run)
            else:
                status, exit_code, summary = self._exec_generic_read_only(task, apt_conflicts)

            is_failure = exit_code in (EXIT_ERROR, EXIT_TIMEOUT, EXIT_PARTIAL)
            is_success = exit_code == EXIT_OK
            if exit_code == EXIT_ERROR:
                self._emit_notification(
                    task=task,
                    alert_key=f"error:{task.id}",
                    severity="error",
                    message=str(summary.get("error") or f"Échec de la tâche {task.id}."),
                )
            return self._finalize_run(
                task=task,
                run_id=run_id,
                started_at=started_at,
                started_mono=started_mono,
                trigger=trigger,
                status=status,
                exit_code=exit_code,
                summary=summary,
                error=str(summary.get("error") or ""),
                counts_as_failure=is_failure,
                resets_failures=is_success,
            )

        except KeyboardInterrupt:
            return self._finalize_run(
                task=task,
                run_id=run_id,
                started_at=started_at,
                started_mono=started_mono,
                trigger=trigger,
                status="INTERRUPTED",
                exit_code=EXIT_INTERRUPTED,
                error="Exécution interrompue (SIGINT).",
            )
        except TimeoutError as exc:
            self._emit_notification(
                task=task,
                alert_key=f"timeout:{task.id}",
                severity="error",
                message=f"Timeout dépassé : {exc}",
            )
            return self._finalize_run(
                task=task,
                run_id=run_id,
                started_at=started_at,
                started_mono=started_mono,
                trigger=trigger,
                status="TIMEOUT",
                exit_code=EXIT_TIMEOUT,
                error=str(exc) or "Timeout dépassé.",
                counts_as_failure=True,
            )
        except Exception as exc:
            self._emit_notification(
                task=task,
                alert_key=f"error:{task.id}",
                severity="error",
                message=f"Erreur inattendue : {exc}",
            )
            return self._finalize_run(
                task=task,
                run_id=run_id,
                started_at=started_at,
                started_mono=started_mono,
                trigger=trigger,
                status="ERROR",
                exit_code=EXIT_ERROR,
                error=str(exc),
                counts_as_failure=True,
            )
        finally:
            lock.release()

    # --- Handlers métier ---

    def _exec_daily_diagnose(self) -> tuple[str, int, dict[str, Any]]:
        if self._diagnostics_fn is not None:
            payload = self._diagnostics_fn()
        else:
            report = run_all_diagnostics()
            payload = get_diagnostic_report(report=report)
        clean = sanitize_diagnostic_payload(payload)
        assert isinstance(clean, dict)
        incomplete = bool(clean.get("incomplete", False))
        summary = {
            "overall_status": clean.get("overall_status"),
            "highest_severity": clean.get("highest_severity"),
            "incomplete": incomplete,
            "summary": clean.get("summary") or {},
        }
        return ("PARTIAL" if incomplete else "OK"), (EXIT_PARTIAL if incomplete else EXIT_OK), summary

    def _exec_weekly_storage(self, task: ScheduledTaskSpec) -> tuple[str, int, dict[str, Any]]:
        disk = get_disk_usage("/")
        raw_roots = task.options.get("scan_roots") or ["/var", "/usr", "/opt"]
        safe_roots = [str(r) for r in raw_roots if str(r) in _ALLOWED_SCAN_ROOTS]
        max_depth = min(4, max(1, int(task.options.get("max_depth", 2))))
        scans: dict[str, Any] = {}
        for root in safe_roots:
            if Path(root).is_dir():
                res = scan_directory(root, max_depth=max_depth, prefer_ncdu=False)
                scans[root] = {
                    "engine": res.get("engine"),
                    "size_bytes": (res.get("tree") or {}).get("size_bytes", 0),
                }
        entry = {"disk_root": disk, "scans": scans}
        self.store.record_storage_snapshot(entry)
        return "OK", EXIT_OK, entry

    def _exec_monthly_report(self) -> tuple[str, int, dict[str, Any]]:
        month_key = datetime.now(timezone.utc).strftime("%Y-%m")
        runs = self.store.load_runs(limit=200)
        storage = self.store.load_storage_history(limit=12)
        exec_hist = load_history(limit=50)
        snaps = list_snapshots(include_invalid=True)

        status_counts: dict[str, int] = {}
        for r in runs:
            st = str(r.get("status") or "UNKNOWN")
            status_counts[st] = status_counts.get(st, 0) + 1

        report = {
            "month": month_key,
            "generated_at": utc_now_iso(),
            "scheduled_runs_count": len(runs),
            "scheduled_status_counts": status_counts,
            "storage_samples_count": len(storage),
            "cleanup_history_count": len(exec_hist),
            "snapshots_count": len(snaps),
            "snapshots_invalid_count": sum(
                1 for s in snaps if s.get("status") in ("INCOMPLETE", "CORRUPTED")
            ),
            "full_system_restore_capable": False,
        }
        md_lines = [
            f"# Rapport mensuel deb-slim ({month_key})",
            "",
            f"- Exécutions planifiées analysées : {report['scheduled_runs_count']}",
            f"- Relevés stockage : {report['storage_samples_count']}",
            f"- Historique nettoyages : {report['cleanup_history_count']}",
            f"- Snapshots logiques v2/v1 : {report['snapshots_count']} (invalides : {report['snapshots_invalid_count']})",
            "",
            "Note : un snapshot logique `dpkg` ne permet pas une restauration intégrale du système.",
        ]
        json_path, md_path = self.store.save_monthly_report(month_key, report, "\n".join(md_lines) + "\n")
        alert_mgr = AlertManager(state_dir=self.store.state_dir)
        active_alerts = [
            {"trigger": v.get("trigger"), "severity": v.get("severity"), "title": v.get("title"), "message": v.get("message")}
            for v in alert_mgr.load_active_alerts().values()
            if isinstance(v, dict)
        ]
        rich_report = build_maintenance_report(
            period_label=month_key,
            alerts=active_alerts,
            scheduled_runs=runs,
            execution_history=exec_hist,
            snapshots=snaps,
        )
        html_path = export_report_html(rich_report, self.store.reports_dir / f"{month_key}.html")
        return "OK", EXIT_OK, {
            **report,
            "json_path": str(json_path),
            "md_path": str(md_path),
            "html_path": str(html_path),
        }

    def _exec_package_check(self, apt_conflicts: ConflictReport) -> tuple[str, int, dict[str, Any]]:
        meta = detect_meta_packages_with_versions()
        if apt_conflicts.apt_busy:
            return "PARTIAL", EXIT_PARTIAL, {
                "incomplete": True,
                "skipped_reason": "apt_lock_busy",
                "conflicts": apt_conflicts.to_dict(),
                "meta_packages": meta,
            }
        if self._diagnostics_fn is not None:
            payload = self._diagnostics_fn(categories=["apt", "kernel"])
        else:
            report = run_all_diagnostics(categories=["apt", "kernel"])
            payload = get_diagnostic_report(report=report)
        clean = sanitize_diagnostic_payload(payload)
        assert isinstance(clean, dict)
        incomplete = bool(clean.get("incomplete", False))
        return ("PARTIAL" if incomplete else "OK"), (EXIT_PARTIAL if incomplete else EXIT_OK), {
            "overall_status": clean.get("overall_status"),
            "incomplete": incomplete,
            "meta_packages": meta,
            "summary": clean.get("summary") or {},
        }

    def _exec_disk_thresholds(self, task: ScheduledTaskSpec) -> tuple[str, int, dict[str, Any]]:
        mounts = task.options.get("mountpoints") or ["/", "/var", "/boot", "/boot/efi", "/home"]
        warn_pct = float(task.options.get("warn_percent", DEFAULT_DISK_WARN_PERCENT))
        crit_pct = float(task.options.get("critical_percent", DEFAULT_DISK_CRIT_PERCENT))
        hyst = float(task.options.get("hysteresis_percent", DEFAULT_DISK_HYSTERESIS_PERCENT))
        inode_warn = float(task.options.get("inode_warn_percent", DEFAULT_INODE_WARN_PERCENT))

        state = self.store.load_state()
        alerts_state = state.setdefault("alerts", {})
        checked: list[dict[str, Any]] = []
        active_alerts: list[dict[str, Any]] = []

        pending_notifications: list[tuple[str, str, str]] = []

        for mp in mounts:
            mp_str = str(mp)
            if not Path(mp_str).exists():
                continue
            try:
                st = self._statvfs(mp_str)
            except OSError:
                continue
            total = int(st.f_blocks) * int(st.f_frsize)
            avail = int(st.f_bavail) * int(st.f_frsize)
            used_pct = round(((total - avail) / total) * 100.0, 2) if total > 0 else 0.0
            inode_total = int(getattr(st, "f_files", 0))
            inode_free = int(getattr(st, "f_favail", 0))
            inode_pct = (
                round(((inode_total - inode_free) / inode_total) * 100.0, 2)
                if inode_total > 0
                else 0.0
            )
            checked.append({"mountpoint": mp_str, "used_percent": used_pct, "inode_percent": inode_pct})

            disk_key = f"disk:{mp_str}"
            prev_level = str((alerts_state.get(disk_key) or {}).get("level") or "ok")
            new_level = "ok"
            if used_pct >= crit_pct:
                new_level = "critical"
            elif prev_level == "critical" and used_pct >= (crit_pct - hyst):
                new_level = "critical"
            elif used_pct >= warn_pct:
                new_level = "warning"
            elif prev_level == "warning" and used_pct >= (warn_pct - hyst):
                new_level = "warning"

            if new_level == "ok":
                alerts_state.pop(disk_key, None)
            else:
                alerts_state[disk_key] = {"level": new_level, "used_percent": used_pct, "updated_at": utc_now_iso()}
                active_alerts.append({"key": disk_key, "level": new_level, "used_percent": used_pct})
                pending_notifications.append((disk_key, new_level, f"Espace disque {mp_str} à {used_pct:.1f} % ({new_level})."))

            inode_key = f"inodes:{mp_str}"
            prev_i = str((alerts_state.get(inode_key) or {}).get("level") or "ok")
            if inode_pct >= inode_warn or (prev_i == "warning" and inode_pct >= (inode_warn - hyst)):
                alerts_state[inode_key] = {"level": "warning", "inode_percent": inode_pct, "updated_at": utc_now_iso()}
                active_alerts.append({"key": inode_key, "level": "warning", "inode_percent": inode_pct})
                pending_notifications.append((inode_key, "warning", f"Inodes {mp_str} à {inode_pct:.1f} %."))
            else:
                alerts_state.pop(inode_key, None)

        self.store.save_state(state)
        for alert_key, severity, message in pending_notifications:
            self._emit_notification(
                task=task,
                alert_key=alert_key,
                severity=severity,
                message=message,
            )
        self.store.record_storage_snapshot({"source": "disk-thresholds", "mounts": checked})
        return "OK", EXIT_OK, {"mounts": checked, "active_alerts": active_alerts}

    def _exec_cleanup(self, task: ScheduledTaskSpec, *, dry_run: bool) -> tuple[str, int, dict[str, Any]]:
        selected_ids: set[str] = set()
        for action in task.allowed_actions:
            rid = extract_rule_id(action)
            if not rid:
                return "BLOCKED", EXIT_BLOCKED, {"error": f"Action non conforme : {action!r}"}
            ok, reason = is_rule_allowed_for_scheduled_cleanup(rid)
            if not ok:
                return "BLOCKED", EXIT_BLOCKED, {"error": reason}
            selected_ids.add(rid)

        if task.conditions.require_valid_rules_checksum:
            try:
                rules_checksum(self.rules_path)
            except Exception as exc:
                return "BLOCKED", EXIT_BLOCKED, {"error": f"Checksum rules.yaml invalide : {exc}"}

        config = load_rules_config(self.rules_path)
        all_rules = build_rules_list(config)
        protected_paths = list(config.get("protected_paths") or DEFAULT_PROTECTED_PATHS)
        protected_packages = list(config.get("protected_packages") or DEFAULT_PROTECTED_PACKAGES)

        by_id = {r.id: r for r in all_rules}
        safe_selected: set[str] = set()
        rejected: list[dict[str, str]] = []
        for rid in sorted(selected_ids):
            rule = by_id.get(rid)
            if rule is None:
                rejected.append({"rule_id": rid, "reason": "Règle absente de rules.yaml."})
                continue
            if rule.risk == RISK_BLOCKED or rule.blocked_reason:
                rejected.append({"rule_id": rid, "reason": rule.blocked_reason or "Règle bloquée."})
                continue
            if rule.risk != RISK_SAFE or not rule.safe:
                rejected.append({"rule_id": rid, "reason": f"Risque non autorisé en tâche planifiée ({rule.risk})."})
                continue
            if rid not in ALLOWED_CLEANUP_RULES:
                rejected.append({"rule_id": rid, "reason": "Hors liste blanche."})
                continue
            safe_selected.add(rid)

        if not safe_selected:
            return "BLOCKED", EXIT_BLOCKED, {
                "error": "Aucune règle SÛR éligible pour le nettoyage planifié.",
                "rejected": rejected,
            }

        report = self._rules_runner(
            rules=all_rules,
            selected_ids=safe_selected,
            dry_run=dry_run,
            protected_paths=protected_paths,
            protected_packages=protected_packages,
        )
        error_count = int(report.get("error_count", 0))
        summary = {
            "mode": report.get("mode", "DRY-RUN" if dry_run else "APPLY"),
            "dry_run": dry_run,
            "selected_rules": sorted(safe_selected),
            "rejected_rules": rejected,
            "removed_count": int(report.get("removed_count", 0)),
            "skipped_count": int(report.get("skipped_count", 0)),
            "error_count": error_count,
            "reclaimed_human": report.get("reclaimed_human", "0 B"),
        }
        if error_count > 0:
            summary["error"] = f"{error_count} erreur(s) pendant le nettoyage."
            return "PARTIAL", EXIT_PARTIAL, summary
        return ("SIMULATED" if dry_run else "OK"), EXIT_OK, summary

    def _exec_generic_read_only(
        self,
        task: ScheduledTaskSpec,
        apt_conflicts: ConflictReport,
    ) -> tuple[str, int, dict[str, Any]]:
        results: dict[str, Any] = {}
        for action in task.allowed_actions:
            if action == "disk.usage":
                results["disk_usage"] = get_disk_usage("/")
            elif action == "meta_packages.status":
                results["meta_packages"] = detect_meta_packages_with_versions()
            elif action == "snapshots.list":
                results["snapshots_count"] = len(list_snapshots(include_invalid=True))
            elif action == "history.list":
                results["history_count"] = len(load_history(limit=20))
            elif action.startswith("diagnostics.category:") or action == "diagnostics.run":
                if action == "diagnostics.category:apt" and apt_conflicts.apt_busy:
                    results["apt_skipped"] = "apt_lock_busy"
                    continue
                cats = None if action == "diagnostics.run" else [action.split(":", 1)[1]]
                if self._diagnostics_fn is not None:
                    res = self._diagnostics_fn(categories=cats)
                else:
                    res = get_diagnostic_report(report=run_all_diagnostics(categories=cats))
                results[action] = (sanitize_diagnostic_payload(res) or {}).get("overall_status")
        return "OK", EXIT_OK, results
