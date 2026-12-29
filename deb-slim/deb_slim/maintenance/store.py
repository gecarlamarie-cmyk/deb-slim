"""Stockage atomique, historique JSONL, état disjoncteur et notifications (L5.2)."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from deb_slim.diagnostics.redaction import sanitize_diagnostic_payload
from deb_slim.maintenance.models import (
    DEFAULT_STATE_DIR,
    KIND_CLEANUP,
    SCHEMA_VERSION,
    ScheduledTaskSpec,
    build_default_tasks,
)

FALLBACK_STATE_DIR = Path.home() / ".local" / "share" / "deb-slim" / "scheduler"
HISTORY_MAX_BYTES = 5 * 1024 * 1024  # 5 Mo
HISTORY_BACKUPS = 3
DEFAULT_HISTORY_MAX_ENTRIES = 500


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def select_state_dir(requested: Path | str | None = None) -> Path:
    if requested is not None:
        p = Path(requested)
        p.mkdir(parents=True, exist_ok=True)
        return p
    primary = Path(DEFAULT_STATE_DIR)
    try:
        primary.mkdir(parents=True, exist_ok=True)
        if os.access(primary, os.W_OK):
            return primary
    except OSError:
        pass
    FALLBACK_STATE_DIR.mkdir(parents=True, exist_ok=True)
    return FALLBACK_STATE_DIR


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


def _atomic_write_json(path: Path, data: Any, mode: int = 0o640) -> None:
    _atomic_write_text(path, json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n", mode=mode)


def _rotate_jsonl_if_needed(path: Path, max_bytes: int = HISTORY_MAX_BYTES, backups: int = HISTORY_BACKUPS) -> None:
    if not path.is_file():
        return
    try:
        if path.stat().st_size < max_bytes:
            return
    except OSError:
        return
    for idx in range(backups, 0, -1):
        src = path.with_suffix(f"{path.suffix}.{idx - 1}") if idx > 1 else path
        dst = path.with_suffix(f"{path.suffix}.{idx}")
        if src.is_file():
            try:
                os.replace(src, dst)
            except OSError:
                pass


def _append_jsonl(path: Path, entry: dict[str, Any], *, redact: bool = True) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    _rotate_jsonl_if_needed(path)
    payload = sanitize_diagnostic_payload(entry) if redact else entry
    assert isinstance(payload, dict)
    line = json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chmod(path, 0o640)
    except OSError:
        pass
    return payload


def _read_jsonl(path: Path, *, limit: int = 50, task_id: str | None = None) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        if task_id and item.get("task_id") != task_id:
            continue
        rows.append(item)
    rows.reverse()
    return rows[: max(1, int(limit))]


class MaintenanceStore:
    """Persiste la configuration des tâches, l'état runtime, l'historique et les alertes."""

    def __init__(self, state_dir: Path | str | None = None) -> None:
        self.state_dir = select_state_dir(state_dir)
        self.tasks_path = self.state_dir / "tasks.json"
        self.state_path = self.state_dir / "state.json"
        self.runs_path = self.state_dir / "runs.jsonl"
        self.storage_history_path = self.state_dir / "storage-history.jsonl"
        self.notifications_path = self.state_dir / "notifications.jsonl"
        self.reports_dir = self.state_dir / "reports"
        self.cleanup_flag_path = self.state_dir / "cleanup-enabled.flag"

    # --- CRUD tâches ---

    def load_tasks(self) -> dict[str, ScheduledTaskSpec]:
        if not self.tasks_path.is_file():
            defaults = {t.id: t for t in build_default_tasks()}
            return defaults
        raw = json.loads(self.tasks_path.read_text(encoding="utf-8"))
        items = raw.get("tasks") if isinstance(raw, dict) else raw
        if not isinstance(items, list):
            raise ValueError(f"Format invalide dans {self.tasks_path}.")
        tasks: dict[str, ScheduledTaskSpec] = {}
        for item in items:
            spec = ScheduledTaskSpec.from_dict(item)
            tasks[spec.id] = spec
        return tasks

    def save_tasks(self, tasks: dict[str, ScheduledTaskSpec]) -> None:
        ordered = []
        for task in sorted(tasks.values(), key=lambda t: t.id):
            task.validate()
            ordered.append(task.to_dict())
        _atomic_write_json(
            self.tasks_path,
            {"schema_version": SCHEMA_VERSION, "tasks": ordered},
            mode=0o640,
        )

    def ensure_initialized(self) -> dict[str, ScheduledTaskSpec]:
        tasks = self.load_tasks()
        if not self.tasks_path.is_file():
            self.save_tasks(tasks)
        return tasks

    def get_task(self, task_id: str) -> ScheduledTaskSpec:
        tasks = self.load_tasks()
        if task_id not in tasks:
            raise KeyError(f"Tâche de maintenance inconnue : {task_id!r}")
        return tasks[task_id]

    def create_task(self, spec: ScheduledTaskSpec) -> ScheduledTaskSpec:
        spec.validate()
        if spec.kind == KIND_CLEANUP:
            # Une tâche de nettoyage créée ne peut jamais démarrer activée implicitement.
            spec.enabled = False
            spec.enabled_by_default = False
            spec.confirm_scheduled_cleanup = False
        tasks = self.load_tasks()
        if spec.id in tasks:
            raise ValueError(f"Une tâche nommée '{spec.id}' existe déjà.")
        tasks[spec.id] = spec
        self.save_tasks(tasks)
        return spec

    def update_task(self, task_id: str, updates: dict[str, Any]) -> ScheduledTaskSpec:
        tasks = self.load_tasks()
        if task_id not in tasks:
            raise KeyError(f"Tâche de maintenance inconnue : {task_id!r}")
        current = tasks[task_id].to_dict()
        # Le kind et l'id sont immuables après création.
        if "kind" in updates and updates["kind"] != current["kind"]:
            raise ValueError("Le type (kind) d'une tâche existante est immuable.")
        if "id" in updates and updates["id"] != current["id"]:
            raise ValueError("L'identifiant (id) d'une tâche existante est immuable.")

        for key, value in updates.items():
            if key in ("schedule", "execution", "conditions", "failure_policy", "notifications", "options") and isinstance(value, dict):
                merged = dict(current.get(key) or {})
                merged.update(value)
                current[key] = merged
            else:
                current[key] = value

        if current.get("kind") == KIND_CLEANUP and current.get("enabled_by_default"):
            raise ValueError("Une tâche de nettoyage ne peut jamais avoir enabled_by_default=True.")

        updated = ScheduledTaskSpec.from_dict(current)
        tasks[task_id] = updated
        self.save_tasks(tasks)
        return updated

    # --- Double verrou physique cleanup ---

    def is_cleanup_flag_present(self) -> bool:
        return self.cleanup_flag_path.is_file()

    def write_cleanup_flag(self, task_id: str, actor_uid: int) -> Path:
        payload = {
            "enabled_for": task_id,
            "confirmed_at": utc_now_iso(),
            "actor_uid": actor_uid,
        }
        _atomic_write_json(self.cleanup_flag_path, payload, mode=0o640)
        return self.cleanup_flag_path

    def remove_cleanup_flag(self) -> bool:
        if self.cleanup_flag_path.exists():
            self.cleanup_flag_path.unlink()
            return True
        return False

    # --- État runtime & disjoncteur ---

    def load_state(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            return {"schema_version": SCHEMA_VERSION, "tasks": {}, "alerts": {}, "notifications_last_sent": {}}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("tasks", {})
                data.setdefault("alerts", {})
                data.setdefault("notifications_last_sent", {})
                return data
        except (json.JSONDecodeError, OSError):
            pass
        return {"schema_version": SCHEMA_VERSION, "tasks": {}, "alerts": {}, "notifications_last_sent": {}}

    def save_state(self, state: dict[str, Any]) -> None:
        _atomic_write_json(self.state_path, state, mode=0o640)

    def get_task_state(self, task_id: str) -> dict[str, Any]:
        state = self.load_state()
        entry = state["tasks"].get(task_id)
        if isinstance(entry, dict):
            return dict(entry)
        return {
            "last_run_at": None,
            "last_status": None,
            "last_exit_code": None,
            "last_skipped_reason": "",
            "consecutive_failures": 0,
            "paused": False,
            "paused_reason": "",
        }

    def update_task_state(self, task_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        state = self.load_state()
        current = state["tasks"].get(task_id)
        if not isinstance(current, dict):
            current = {
                "last_run_at": None,
                "last_status": None,
                "last_exit_code": None,
                "last_skipped_reason": "",
                "consecutive_failures": 0,
                "paused": False,
                "paused_reason": "",
            }
        current.update(patch)
        state["tasks"][task_id] = current
        self.save_state(state)
        return dict(current)

    def reset_circuit_breaker(self, task_id: str) -> dict[str, Any]:
        return self.update_task_state(
            task_id,
            {"consecutive_failures": 0, "paused": False, "paused_reason": ""},
        )

    # --- Historiques & rapports ---

    def record_run(self, entry: dict[str, Any]) -> dict[str, Any]:
        enriched = {
            "timestamp": utc_now_iso(),
            **entry,
        }
        return _append_jsonl(self.runs_path, enriched, redact=True)

    def load_runs(self, *, task_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        return _read_jsonl(self.runs_path, limit=min(limit, DEFAULT_HISTORY_MAX_ENTRIES), task_id=task_id)

    def record_storage_snapshot(self, entry: dict[str, Any]) -> dict[str, Any]:
        enriched = {"timestamp": utc_now_iso(), **entry}
        return _append_jsonl(self.storage_history_path, enriched, redact=True)

    def load_storage_history(self, *, limit: int = 52) -> list[dict[str, Any]]:
        return _read_jsonl(self.storage_history_path, limit=limit)

    def save_monthly_report(self, month_key: str, report: dict[str, Any], markdown: str) -> tuple[Path, Path]:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        clean_report = sanitize_diagnostic_payload(report)
        json_path = self.reports_dir / f"{month_key}.json"
        md_path = self.reports_dir / f"{month_key}.md"
        _atomic_write_json(json_path, clean_report, mode=0o640)
        _atomic_write_text(md_path, markdown, mode=0o640)
        return json_path, md_path

    def record_notification(self, event: dict[str, Any]) -> dict[str, Any]:
        enriched = {"timestamp": utc_now_iso(), **event}
        return _append_jsonl(self.notifications_path, enriched, redact=True)

    def load_notifications(self, *, limit: int = 50) -> list[dict[str, Any]]:
        return _read_jsonl(self.notifications_path, limit=limit)
