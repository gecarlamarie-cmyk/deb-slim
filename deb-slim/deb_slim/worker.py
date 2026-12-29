"""Worker privilégié deb-slim accessible exclusivement via socket Unix IPC.

Exigences de sécurité mises en oeuvre :
- Aucun port HTTP ouvert : communication AF_UNIX uniquement.
- Identification noyau du processus appelant via SO_PEERCRED (jamais par l'enveloppe JSON).
- Liste blanche fermée d'opérations v1.0 et validation stricte de chaque paramètre.
- Union immuable des protections (rules.yaml ne peut pas désactiver les garde-fous).
- Jeton plan_token HMAC à usage unique obligatoire avant toute opération destructive.
- Verrou exclusif (threading.Lock + flock) empêchant toute exécution concurrente.
- Journalisation JSONL d'audit append-only avec identité noyau et contexte acteur.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import logging
import os
import pwd
import signal
import socket
import stat
import struct
import sys
import threading
import time
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from deb_slim.diagnostics import (
    get_diagnostic_report,
    run_all_diagnostics,
    run_diagnostic,
)
from deb_slim.diagnostics.models import build_dashboard_summary
from deb_slim.diagnostics.redaction import sanitize_diagnostic_payload
from deb_slim.executor import run_rules
from deb_slim.ipc_protocol import (
    DEFAULT_AUDIT_LOG,
    DEFAULT_FRAME_TIMEOUT,
    DEFAULT_IDLE_TIMEOUT,
    DEFAULT_LOCK_PATH,
    DEFAULT_SOCKET_PATH,
    ERR_EXECUTION_FAILED,
    ERR_INTERNAL,
    ERR_INVALID_FRAME,
    ERR_INVALID_PARAMS,
    ERR_NOT_FOUND,
    ERR_OS_UNSUPPORTED,
    ERR_RATE_LIMITED,
    ERR_SNAPSHOT_FAILED,
    ERR_TIMEOUT,
    ERR_UNAUTHORIZED_PEER,
    ERR_WORKER_BUSY,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    MAX_SCAN_NODES,
    ADMIN_OPERATIONS,
    MUTATING_OPERATIONS,
    READ_OPERATIONS,
    SCHEMA_VERSION,
    SIMULATION_OPERATIONS,
    IPCError,
    PlanTokenManager,
    ReplayCache,
    build_error_response,
    build_success_response,
    merge_immutable_protections,
    read_frame,
    validate_ipc_scan_path,
    validate_request,
    write_frame,
)
from deb_slim.admin_settings import (
    load_admin_settings,
    save_admin_settings_patch,
    settings_constraints,
)
from deb_slim.logger import HISTORY_JSONL
from deb_slim.maintenance import (
    AlertManager,
    MaintenanceEngine,
    MaintenanceStore,
    build_maintenance_report,
    redact_private_text,
    render_report_html,
)
from deb_slim.meta_detector import (
    GNOME_CRITICAL_PACKAGES,
    detect_meta_packages_with_versions,
    get_blocked_apt_rules,
)
from deb_slim.os_check import UnsupportedOSError, assert_debian_trixie, is_debian_trixie
from deb_slim.restore import restore_from_snapshot
from deb_slim.rules_engine import (
    build_rules_list,
    get_cleanable_patterns,
    get_gnome_minimal_config,
    load_rules_config,
)
from deb_slim.snapshot import (
    compare_snapshots,
    get_latest_snapshot,
    get_snapshot_dir,
    list_snapshots,
    verify_snapshot,
)
from deb_slim.snapshot_providers import probe_all_providers
from deb_slim.version import VERSION, resolve_rules_path, rules_checksum
from scanner.disk_scanner import get_disk_usage, scan_directory, top_home_directories

DEFAULT_DIAGNOSTICS_HISTORY = Path("/var/lib/deb-slim/diagnostics-history.jsonl")
_DIAG_CACHE_TTL_SECONDS = 30.0
_DIAG_HISTORY_MAX_ENTRIES = 200
_PEERCRED_STRUCT = struct.Struct("3i")
_DEFAULT_WEB_USER = "deb-slim-web"
_MAX_CONCURRENT_CONNECTIONS = 8
_MAX_JOBS_RETAINED = 64
_JOB_TTL_SECONDS = 3600.0
_RATE_WINDOW_SECONDS = 60.0
_RATE_LIMITS: dict[str, int] = {
    "read": 60,
    "diagnose": 12,
    "scan": 6,
    "admin": 10,
    "simulate": 10,
    "execute": 2,
}

_logger = logging.getLogger("deb-slim-worker")


@dataclass(frozen=True)
class PeerIdentity:
    """Identité vérifiée par le noyau Linux via SO_PEERCRED."""

    pid: int
    uid: int
    gid: int


def read_peer_credentials(conn: socket.socket) -> PeerIdentity:
    """Récupère (pid, uid, gid) du processus pair depuis le noyau."""
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED_STRUCT.size)
    pid, uid, gid = _PEERCRED_STRUCT.unpack(raw)
    return PeerIdentity(pid=pid, uid=uid, gid=gid)


def resolve_default_allowed_uids() -> frozenset[int]:
    """Autorise uniquement root (0) et le compte système deb-slim-web s'il existe."""
    allowed = {0}
    try:
        allowed.add(pwd.getpwnam(_DEFAULT_WEB_USER).pw_uid)
    except KeyError:
        pass
    return frozenset(allowed)


class WorkerRateLimiter:
    """Limiteur de débit borné en mémoire par (peer_uid, catégorie)."""

    def __init__(self, limits: dict[str, int] | None = None, window_seconds: float = _RATE_WINDOW_SECONDS) -> None:
        self._limits = dict(limits or _RATE_LIMITS)
        self._window = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[tuple[int, str], deque[float]] = {}

    def check(self, peer_uid: int, category: str, *, now: float | None = None) -> None:
        limit = self._limits.get(category, 10)
        current = now if now is not None else time.monotonic()
        cutoff = current - self._window
        key = (peer_uid, category)
        with self._lock:
            # Purge légère des buckets devenus vides pour borner la mémoire.
            stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
            for k in stale:
                del self._buckets[k]
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                raise IPCError(
                    ERR_RATE_LIMITED,
                    f"Quota IPC dépassé pour la catégorie '{category}' ({limit}/min).",
                    retryable=True,
                )
            bucket.append(current)


class AuditLogger:
    """Journal d'audit structuré JSONL (append-only, O_NOFOLLOW, mode 0640)."""

    def __init__(self, log_path: Path, *, strict: bool = False) -> None:
        self._path = log_path
        self._strict = strict
        self._lock = threading.Lock()

    def write(self, entry: dict[str, Any]) -> None:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            **entry,
        }
        line = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with self._lock:
            try:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(str(self._path), flags, 0o640)
                try:
                    os.write(fd, line)
                finally:
                    os.close(fd)
            except OSError as exc:
                if self._strict:
                    raise IPCError(ERR_INTERNAL, "Impossible d'écrire le journal d'audit.") from exc
                _logger.warning("Échec écriture audit (%s) : %s", self._path, exc)


class JobRegistry:
    """Registre borné en mémoire des tâches asynchrones d'exécution."""

    def __init__(self, max_jobs: int = _MAX_JOBS_RETAINED, ttl_seconds: float = _JOB_TTL_SECONDS) -> None:
        self._max_jobs = max_jobs
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._jobs: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    def _prune(self, now: float) -> None:
        cutoff = now - self._ttl
        while self._jobs:
            jid, (created_at, data) = next(iter(self._jobs.items()))
            if created_at < cutoff and data.get("status") != "RUNNING":
                self._jobs.pop(jid)
            else:
                break
        while len(self._jobs) >= self._max_jobs:
            for jid, (_, data) in list(self._jobs.items()):
                if data.get("status") != "RUNNING":
                    self._jobs.pop(jid)
                    break
            else:
                break

    def create(self, operation: str, peer_uid: int) -> str:
        job_id = str(uuid.uuid4())
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            self._jobs[job_id] = (
                now,
                {
                    "job_id": job_id,
                    "operation": operation,
                    "peer_uid": peer_uid,
                    "status": "RUNNING",
                    "started_at": datetime.now(timezone.utc).isoformat(),
                    "finished_at": None,
                    "report": None,
                    "error": None,
                },
            )
        return job_id

    def finish(self, job_id: str, status: str, *, report: dict[str, Any] | None = None, error: dict[str, Any] | None = None) -> None:
        with self._lock:
            entry = self._jobs.get(job_id)
            if not entry:
                return
            created_at, data = entry
            data["status"] = status
            data["finished_at"] = datetime.now(timezone.utc).isoformat()
            data["report"] = report
            data["error"] = error
            self._jobs[job_id] = (created_at, data)

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._jobs.get(job_id)
            if not entry:
                return None
            return dict(entry[1])


def _truncate_tree(node: dict[str, Any], budget: list[int]) -> tuple[dict[str, Any], bool]:
    """Borne le nombre total de nœuds retournés par disk.scan."""
    if budget[0] <= 0:
        return {}, True
    budget[0] -= 1
    truncated = False
    out = {k: v for k, v in node.items() if k != "children"}
    raw_children = node.get("children")
    if isinstance(raw_children, list):
        kept_children: list[dict[str, Any]] = []
        for child in raw_children:
            if not isinstance(child, dict):
                continue
            if budget[0] <= 0:
                truncated = True
                break
            trimmed, child_trunc = _truncate_tree(child, budget)
            if trimmed:
                kept_children.append(trimmed)
            truncated = truncated or child_trunc
        out["children"] = kept_children
    return out, truncated


def _summarize_params(operation: str, params: dict[str, Any]) -> dict[str, Any]:
    """Résumé sûr des paramètres pour l'audit (sans contenu YAML ni token brut)."""
    if operation == "apply.dry_run":
        return {"selected_count": len(params.get("selected_ids", [])), "selected_ids": params.get("selected_ids", [])}
    if operation in ("apply.execute", "restore.execute"):
        return {"confirm_irreversible": bool(params.get("confirm_irreversible"))}
    return dict(params)


class DebSlimWorker:
    """Serveur IPC privilégié sur socket Unix avec contrôle d'identité noyau."""

    def __init__(
        self,
        *,
        socket_path: Path = DEFAULT_SOCKET_PATH,
        lock_path: Path = DEFAULT_LOCK_PATH,
        audit_log_path: Path = DEFAULT_AUDIT_LOG,
        rules_path: Path | None = None,
        history_path: Path = HISTORY_JSONL,
        diagnostics_history_path: Path = DEFAULT_DIAGNOSTICS_HISTORY,
        allowed_uids: frozenset[int] | None = None,
        socket_mode: int = 0o660,
        frame_timeout: float = DEFAULT_FRAME_TIMEOUT,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        max_connections: int = _MAX_CONCURRENT_CONNECTIONS,
        strict_paths: bool = False,
        rate_limits: dict[str, int] | None = None,
        plan_tokens: PlanTokenManager | None = None,
        maintenance_state_dir: Path | None = None,
        admin_settings_path: Path | None = None,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.lock_path = Path(lock_path)
        self.rules_path = Path(rules_path) if rules_path is not None else None
        self.history_path = Path(history_path)
        self.diagnostics_history_path = Path(diagnostics_history_path)
        self.maintenance_state_dir = Path(maintenance_state_dir) if maintenance_state_dir is not None else None
        self.admin_settings_path = Path(admin_settings_path) if admin_settings_path is not None else None
        self.allowed_uids = allowed_uids if allowed_uids is not None else resolve_default_allowed_uids()
        self.socket_mode = socket_mode
        self.frame_timeout = frame_timeout
        self.idle_timeout = idle_timeout
        self.strict_paths = strict_paths

        self.audit = AuditLogger(Path(audit_log_path), strict=strict_paths)
        self.replay = ReplayCache()
        self.tokens = plan_tokens or PlanTokenManager()
        self.limiter = WorkerRateLimiter(limits=rate_limits)
        self.jobs = JobRegistry()

        self._diag_lock = threading.Lock()
        self._diag_cache: dict[str, tuple[float, dict[str, Any]]] = {}

        self._conn_sem = threading.BoundedSemaphore(max_connections)
        self._exec_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._server_sock: socket.socket | None = None
        self._owns_socket_file = False

    def _active_rules_path(self) -> Path:
        return resolve_rules_path(self.rules_path)

    def _load_rules_and_protections(self) -> tuple[Path, str, dict[str, Any], list[str], list[str]]:
        rpath = self._active_rules_path()
        config = load_rules_config(rpath)
        sha = rules_checksum(rpath)
        protected_paths, protected_packages = merge_immutable_protections(config)
        return rpath, sha, config, protected_paths, protected_packages

    def _rate_category(self, operation: str) -> str:
        if operation == "disk.scan":
            return "scan"
        if operation in ("diagnostics.run", "diagnostics.category"):
            return "diagnose"
        if operation in ADMIN_OPERATIONS:
            return "admin"
        if operation in SIMULATION_OPERATIONS:
            return "simulate"
        if operation in MUTATING_OPERATIONS:
            return "execute"
        return "read"

    def _record_diagnostic_history(self, report_dict: dict[str, Any], *, actor_channel: str) -> str:
        """Persiste un résumé compact (jamais de logs bruts ni secrets), borné à 200 entrées."""
        entry_id = str(uuid.uuid4())
        dashboard = report_dict.get("dashboard") if isinstance(report_dict.get("dashboard"), dict) else {}
        mod_statuses = {
            str(m.get("module")): str(m.get("status"))
            for m in (report_dict.get("modules") or [])
            if isinstance(m, dict) and m.get("module")
        }
        entry = {
            "entry_id": entry_id,
            "generated_at": report_dict.get("generated_at"),
            "trigger": actor_channel or "cli",
            "os_supported": bool(report_dict.get("os_supported", False)),
            "overall_status": report_dict.get("overall_status"),
            "highest_severity": report_dict.get("highest_severity"),
            "health_score": dashboard.get("health_score"),
            "incomplete": bool(report_dict.get("incomplete", False)),
            "incomplete_count": len(report_dict.get("incomplete_checks") or []),
            "duration_ms": int(report_dict.get("duration_ms", 0) or 0),
            "summary": dict(report_dict.get("summary") or {}),
            "module_statuses": mod_statuses,
        }
        line = json.dumps(entry, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"
        with self._diag_lock:
            try:
                self.diagnostics_history_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
                existing_lines: list[str] = []
                if self.diagnostics_history_path.is_file() and not self.diagnostics_history_path.is_symlink():
                    existing_lines = self.diagnostics_history_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if len(existing_lines) >= _DIAG_HISTORY_MAX_ENTRIES + 50:
                    kept = existing_lines[-(_DIAG_HISTORY_MAX_ENTRIES - 1) :]
                    kept.append(line.strip())
                    tmp = self.diagnostics_history_path.with_suffix(".tmp")
                    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(str(tmp), flags, 0o640)
                    try:
                        os.write(fd, ("\n".join(kept) + "\n").encode("utf-8"))
                    finally:
                        os.close(fd)
                    os.replace(tmp, self.diagnostics_history_path)
                else:
                    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(str(self.diagnostics_history_path), flags, 0o640)
                    try:
                        os.write(fd, line.encode("utf-8"))
                    finally:
                        os.close(fd)
            except OSError as exc:
                _logger.warning("Échec écriture historique diagnostic (%s) : %s", self.diagnostics_history_path, exc)
        return entry_id

    def _read_diagnostic_history(self, limit: int) -> list[dict[str, Any]]:
        with self._diag_lock:
            if not self.diagnostics_history_path.is_file() or self.diagnostics_history_path.is_symlink():
                return []
            try:
                lines = self.diagnostics_history_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                return []
        rows: list[dict[str, Any]] = []
        for raw in reversed(lines):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                rows.append(sanitize_diagnostic_payload(parsed))  # type: ignore[arg-type]
            if len(rows) >= limit:
                break
        return rows

    def _get_or_run_diagnostics(
        self,
        *,
        categories: list[str] | None,
        refresh: bool,
        actor_channel: str,
    ) -> dict[str, Any]:
        cache_key = "full" if categories is None else ",".join(sorted(categories))
        now = time.monotonic()
        if not refresh:
            with self._diag_lock:
                cached = self._diag_cache.get(cache_key)
                if cached and (now - cached[0]) < _DIAG_CACHE_TTL_SECONDS:
                    return dict(cached[1])

        raw_report = get_diagnostic_report(categories=categories, global_timeout=60.0)
        sanitized = sanitize_diagnostic_payload(raw_report)
        assert isinstance(sanitized, dict)
        sanitized["dashboard"] = sanitize_diagnostic_payload(build_dashboard_summary(sanitized))
        entry_id = self._record_diagnostic_history(sanitized, actor_channel=actor_channel)
        sanitized["history_entry_id"] = entry_id

        with self._diag_lock:
            self._diag_cache[cache_key] = (time.monotonic(), sanitized)
            for mod in sanitized.get("modules") or []:
                if isinstance(mod, dict) and mod.get("module"):
                    mod_key = f"cat:{mod['module']}"
                    self._diag_cache[mod_key] = (
                        time.monotonic(),
                        {
                            "schema_version": sanitized.get("schema_version"),
                            "generated_at": sanitized.get("generated_at"),
                            "os_supported": sanitized.get("os_supported"),
                            "os_detail": sanitized.get("os_detail"),
                            "read_only": True,
                            **mod,
                        },
                    )
        return dict(sanitized)

    def _acquire_exclusive_lock(self) -> int:
        if not self._exec_lock.acquire(blocking=False):
            raise IPCError(ERR_WORKER_BUSY, "Une opération privilégiée est déjà en cours.", retryable=True)
        try:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.lock_path), flags, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                os.close(fd)
                raise IPCError(
                    ERR_WORKER_BUSY,
                    "Verrou d'exécution détenu par un autre processus deb-slim.",
                    retryable=True,
                ) from exc
            return fd
        except Exception:
            self._exec_lock.release()
            raise

    def _release_exclusive_lock(self, fd: int) -> None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            try:
                os.close(fd)
            finally:
                self._exec_lock.release()

    def _audit_event(
        self,
        *,
        peer: PeerIdentity,
        request_id: str | None,
        operation: str | None,
        actor: dict[str, str] | None,
        params_summary: dict[str, Any] | None,
        rules_sha256: str | None,
        plan_jti: str | None,
        job_id: str | None,
        outcome: str,
        error_code: str | None,
        duration_ms: int,
    ) -> None:
        self.audit.write({
            "request_id": request_id,
            "peer_pid": peer.pid,
            "peer_uid": peer.uid,
            "peer_gid": peer.gid,
            "actor_channel": (actor or {}).get("channel", ""),
            "actor_session_ref": (actor or {}).get("session_ref", ""),
            "actor_remote_addr": (actor or {}).get("remote_addr", ""),
            "operation": operation,
            "params_summary": params_summary or {},
            "rules_sha256": rules_sha256,
            "plan_jti": plan_jti,
            "job_id": job_id,
            "outcome": outcome,
            "error_code": error_code,
            "duration_ms": duration_ms,
        })

    def _safe_audit_event(self, **kwargs: Any) -> None:
        try:
            self._audit_event(**kwargs)
        except IPCError:
            _logger.critical("Échec d'écriture du journal d'audit pour l'événement %s", kwargs.get("operation"))

    def _maintenance_store(self) -> MaintenanceStore:
        if self.maintenance_state_dir is not None:
            return MaintenanceStore(state_dir=self.maintenance_state_dir)
        return MaintenanceStore()

    def _maintenance_engine(self) -> MaintenanceEngine:
        return MaintenanceEngine(state_dir=self.maintenance_state_dir)

    def _alert_manager(self) -> AlertManager:
        if self.maintenance_state_dir is not None:
            return AlertManager(state_dir=self.maintenance_state_dir)
        return AlertManager()

    @staticmethod
    def _read_proc_memory() -> dict[str, Any]:
        mem_path = Path("/proc/meminfo")
        values_kb: dict[str, int] = {}
        for line in mem_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split(":", 1)
            if len(parts) != 2:
                continue
            key = parts[0].strip()
            tokens = parts[1].strip().split()
            if tokens and tokens[0].isdigit():
                values_kb[key] = int(tokens[0])
        total_kb = values_kb.get("MemTotal")
        avail_kb = values_kb.get("MemAvailable", values_kb.get("MemFree"))
        if total_kb is None or avail_kb is None or total_kb <= 0:
            raise ValueError("Champs MemTotal/MemAvailable absents dans /proc/meminfo.")
        total_b = total_kb * 1024
        avail_b = max(0, min(avail_kb * 1024, total_b))
        used_b = total_b - avail_b
        swap_total_b = values_kb.get("SwapTotal", 0) * 1024
        swap_free_b = values_kb.get("SwapFree", 0) * 1024
        swap_used_b = max(0, swap_total_b - swap_free_b)
        return {
            "total_bytes": total_b,
            "available_bytes": avail_b,
            "used_bytes": used_b,
            "used_percent": round((used_b / total_b) * 100.0, 1),
            "swap_total_bytes": swap_total_b,
            "swap_used_bytes": swap_used_b,
        }

    def _read_cached_anomalies(self) -> dict[str, Any] | None:
        with self._diag_lock:
            cached = self._diag_cache.get("full")
            if cached:
                data = cached[1]
                dash = data.get("dashboard") if isinstance(data.get("dashboard"), dict) else {}
                warnings = int(dash.get("warnings", 0) or 0)
                errors = int(dash.get("errors", 0) or 0)
                return {
                    "count": warnings + errors,
                    "warning_count": warnings,
                    "fail_count": errors,
                    "unknown_count": int(dash.get("unknown", 0) or 0),
                    "status": str(dash.get("status") or data.get("overall_status") or "UNKNOWN"),
                    "collected_at": data.get("generated_at"),
                    "from_cache": True,
                }
        entries = self._read_diagnostic_history(1)
        if entries:
            last = entries[0]
            warnings = int(last.get("warnings", 0) or 0)
            errors = int(last.get("errors", 0) or 0)
            return {
                "count": warnings + errors,
                "warning_count": warnings,
                "fail_count": errors,
                "unknown_count": int(last.get("unknown", 0) or 0),
                "status": str(last.get("status") or "UNKNOWN"),
                "collected_at": last.get("generated_at"),
                "from_cache": False,
            }
        return None

    def _compute_overall_health(
        self,
        *,
        disk: dict[str, Any] | None,
        anomalies: dict[str, Any] | None,
        alerts: dict[str, Any] | None,
        maintenance: dict[str, Any] | None,
    ) -> str:
        signals: list[str] = []
        if alerts and isinstance(alerts.get("items"), list):
            for item in alerts["items"]:
                sev = str((item or {}).get("severity", "")).upper()
                if sev in ("CRITICAL", "ERROR", "FAIL"):
                    signals.append("CRITICAL")
                elif sev in ("WARN", "WARNING"):
                    signals.append("WARNING")
        if anomalies:
            st = str(anomalies.get("status") or "").upper()
            if st in ("CRITICAL", "ERROR", "FAIL") or int(anomalies.get("fail_count", 0) or 0) > 0:
                signals.append("FAIL")
            elif st in ("WARN", "WARNING") or int(anomalies.get("warning_count", 0) or 0) > 0:
                signals.append("WARNING")
            elif st == "OK":
                signals.append("OK")
        if disk and disk.get("used_percent") is not None:
            pct = float(disk["used_percent"])
            if pct >= 92.0:
                signals.append("CRITICAL")
            elif pct >= 85.0:
                signals.append("WARNING")
            else:
                signals.append("OK")
        if maintenance and int(maintenance.get("paused_count", 0) or 0) > 0:
            signals.append("WARNING")
        if not signals:
            return "UNKNOWN"
        for level in ("CRITICAL", "FAIL", "WARNING", "OK"):
            if level in signals:
                return level
        return "UNKNOWN"

    def _handle_operation(
        self,
        operation: str,
        params: dict[str, Any],
        peer: PeerIdentity,
        *,
        actor_channel: str = "cli",
    ) -> tuple[Any, str | None, str | None, str | None]:
        """Exécute une opération autorisée. Retourne (result, rules_sha, plan_jti, job_id)."""
        if operation == "system.ping":
            os_ok, os_detail = is_debian_trixie()
            return (
                {
                    "version": VERSION,
                    "schema_version": SCHEMA_VERSION,
                    "os_ok": os_ok,
                    "os_detail": os_detail,
                    "busy": self._exec_lock.locked(),
                },
                None,
                None,
                None,
            )

        if operation == "job.status":
            job = self.jobs.get(params["job_id"])
            if job is None:
                raise IPCError(ERR_INVALID_PARAMS, "Identifiant de tâche inconnu ou expiré.")
            if peer.uid != 0 and job["peer_uid"] != peer.uid:
                raise IPCError(ERR_UNAUTHORIZED_PEER, "Accès refusé à cette tâche.")
            return job, None, None, params["job_id"]

        if operation == "disk.usage":
            return get_disk_usage("/"), None, None, None

        if operation == "snapshots.list":
            snap_dir = get_snapshot_dir()
            snaps = list_snapshots(snap_dir)
            latest = snaps[0]["timestamp"] if snaps else None
            return {"snapshots": snaps, "count": len(snaps), "latest": latest, "snapshot_dir": str(snap_dir)}, None, None, None

        if operation == "history.list":
            limit = int(params["limit"])
            mode_filter = str(params.get("mode") or "").strip().upper()
            search_filter = str(params.get("search") or "").strip().lower()
            rows: list[dict[str, Any]] = []
            if self.history_path.is_file():
                lines = self.history_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                for line in reversed(lines):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        entry = json.loads(stripped)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(entry, dict):
                        continue
                    if mode_filter and mode_filter != "ALL" and str(entry.get("mode") or "").upper() != mode_filter:
                        continue
                    if search_filter:
                        haystack = json.dumps(entry, ensure_ascii=False).lower()
                        if search_filter not in haystack:
                            continue
                    rows.append(entry)
                    if len(rows) >= limit:
                        break
            return {"entries": rows, "count": len(rows), "filters": {"mode": mode_filter, "search": search_filter}}, None, None, None

        if operation == "diagnostics.run":
            result = self._get_or_run_diagnostics(
                categories=params["categories"],
                refresh=bool(params["refresh"]),
                actor_channel=actor_channel,
            )
            return result, None, None, None

        if operation == "diagnostics.category":
            category = params["category"]
            refresh = bool(params["refresh"])
            cache_key = f"cat:{category}"
            now = time.monotonic()
            if not refresh:
                with self._diag_lock:
                    cached = self._diag_cache.get(cache_key)
                    if cached and (now - cached[0]) < _DIAG_CACHE_TTL_SECONDS:
                        return dict(cached[1]), None, None, None
            os_ok, os_detail = is_debian_trixie()
            sub = run_diagnostic(category)
            payload = sanitize_diagnostic_payload({
                "schema_version": "1.0",
                "generated_at": sub.collected_at,
                "os_supported": os_ok,
                "os_detail": os_detail,
                "read_only": True,
                **sub.to_dict(),
            })
            assert isinstance(payload, dict)
            with self._diag_lock:
                self._diag_cache[cache_key] = (time.monotonic(), payload)
            return dict(payload), None, None, None

        if operation == "diagnostics.get_check":
            check_id = params["check_id"]
            cat_prefix = check_id.split(".", 1)[0]
            # Cherche d'abord dans le cache récent avant de collecter uniquement la catégorie cible.
            found: dict[str, Any] | None = None
            meta: dict[str, Any] = {}
            now = time.monotonic()
            with self._diag_lock:
                for key in ("full", f"cat:{cat_prefix}"):
                    cached = self._diag_cache.get(key)
                    if not cached or (now - cached[0]) >= _DIAG_CACHE_TTL_SECONDS:
                        continue
                    data = cached[1]
                    if key == "full":
                        for mod in data.get("modules") or []:
                            if isinstance(mod, dict) and mod.get("module") == cat_prefix:
                                for chk in mod.get("checks") or []:
                                    if isinstance(chk, dict) and chk.get("id") == check_id:
                                        found = chk
                                        meta = {"generated_at": data.get("generated_at"), "os_supported": data.get("os_supported"), "read_only": True}
                                        break
                    else:
                        for chk in data.get("checks") or []:
                            if isinstance(chk, dict) and chk.get("id") == check_id:
                                found = chk
                                meta = {"generated_at": data.get("generated_at"), "os_supported": data.get("os_supported"), "read_only": True}
                                break
                    if found is not None:
                        break
            if found is None:
                os_ok, os_detail = is_debian_trixie()
                sub = run_diagnostic(cat_prefix)
                mod_payload = sanitize_diagnostic_payload({
                    "schema_version": "1.0",
                    "generated_at": sub.collected_at,
                    "os_supported": os_ok,
                    "os_detail": os_detail,
                    "read_only": True,
                    **sub.to_dict(),
                })
                assert isinstance(mod_payload, dict)
                with self._diag_lock:
                    self._diag_cache[f"cat:{cat_prefix}"] = (time.monotonic(), mod_payload)
                for chk in mod_payload.get("checks") or []:
                    if isinstance(chk, dict) and chk.get("id") == check_id:
                        found = chk
                        meta = {"generated_at": mod_payload.get("generated_at"), "os_supported": os_ok, "read_only": True}
                        break
            if found is None:
                raise IPCError(ERR_NOT_FOUND, f"Contrôle de diagnostic introuvable : '{check_id}'.")
            return sanitize_diagnostic_payload({**meta, "check": found}), None, None, None

        if operation == "diagnostics.history":
            limit = int(params["limit"])
            entries = self._read_diagnostic_history(limit)
            return {"entries": entries, "count": len(entries), "limit": limit}, None, None, None

        if operation == "overview.get":
            collected_at = datetime.now(timezone.utc).isoformat()
            missing: list[dict[str, str]] = []
            os_ok, os_detail = is_debian_trixie()

            disk: dict[str, Any] | None = None
            try:
                disk = get_disk_usage("/")
            except Exception as exc:
                missing.append({"source": "disk", "reason": redact_private_text(f"Lecture disque impossible : {exc}")})

            top_home: list[dict[str, Any]] | None = None
            home_totals: dict[str, Any] | None = None
            home_summary_text: str | None = None
            rules_sha: str | None = None
            try:
                _, rules_sha, config, protected_paths, _ = self._load_rules_and_protections()
                home_data = top_home_directories(
                    "/home",
                    limit=10,
                    protected_paths=protected_paths,
                    cleanable_patterns=get_cleanable_patterns(config),
                    include_summary=True,
                )
                top_home = list(home_data.get("top_home") or [])
                home_totals = dict(home_data.get("home_totals") or {})
                home_summary_text = str(home_data.get("home_summary") or "")
            except Exception as exc:
                missing.append({"source": "home_scan", "reason": redact_private_text(f"Analyse /home indisponible : {exc}")})

            memory: dict[str, Any] | None = None
            try:
                memory = self._read_proc_memory()
            except Exception as exc:
                missing.append({"source": "memory", "reason": redact_private_text(f"Collecte RAM indisponible : {exc}")})

            load_info: dict[str, Any] | None = None
            try:
                l1, l5, l15 = os.getloadavg()
                load_info = {
                    "load_1m": round(l1, 2),
                    "load_5m": round(l5, 2),
                    "load_15m": round(l15, 2),
                    "cpu_count": os.cpu_count(),
                }
            except Exception as exc:
                missing.append({"source": "load", "reason": redact_private_text(f"Charge système indisponible : {exc}")})

            anomalies: dict[str, Any] | None = None
            try:
                anomalies = self._read_cached_anomalies()
                if anomalies is None:
                    missing.append({
                        "source": "diagnostics",
                        "reason": "Aucun diagnostic récent en cache ou dans l'historique. Lancez une analyse dans Diagnostic système.",
                    })
            except Exception as exc:
                missing.append({"source": "diagnostics", "reason": redact_private_text(f"Diagnostic indisponible : {exc}")})

            alerts_info: dict[str, Any] | None = None
            try:
                mgr = self._alert_manager()
                state_present = mgr.alerts_state_path.is_file()
                active_map = mgr.load_active_alerts()
                items = [
                    sanitize_diagnostic_payload(dict(v, key=k))
                    for k, v in sorted(active_map.items())
                    if isinstance(v, dict)
                ]
                alerts_info = {
                    "count": len(items),
                    "items": items,
                    "state_present": state_present,
                }
            except Exception as exc:
                missing.append({"source": "alerts", "reason": redact_private_text(f"Alertes locales indisponibles : {exc}")})

            latest_snapshot: dict[str, Any] | None = None
            snapshots_count: int | None = None
            try:
                snap_dir = get_snapshot_dir()
                snaps = list_snapshots(snap_dir)
                snapshots_count = len(snaps)
                raw_latest = snaps[0] if snaps else get_latest_snapshot(snap_dir)
                if raw_latest:
                    latest_snapshot = {
                        "timestamp": raw_latest.get("timestamp"),
                        "age_days": raw_latest.get("age_days"),
                        "badge": raw_latest.get("badge"),
                        "deb_slim_version": raw_latest.get("deb_slim_version"),
                        "schema_version": raw_latest.get("schema_version") or ("v2" if raw_latest.get("manifest_version") else "v1"),
                        "integrity_status": raw_latest.get("integrity_status") or raw_latest.get("status") or "UNKNOWN",
                        "snapshot_category": "logical_dpkg",
                        "full_system_restore_capable": False,
                    }
            except Exception as exc:
                missing.append({"source": "snapshots", "reason": redact_private_text(f"Lecture des snapshots impossible : {exc}")})

            maintenance_info: dict[str, Any] | None = None
            try:
                engine = self._maintenance_engine()
                store = engine.store
                tasks = engine.list_tasks()
                enabled_tasks = [t for t in tasks if t.get("enabled") and not t.get("paused")]
                next_task = enabled_tasks[0] if enabled_tasks else None
                maintenance_info = {
                    "total_tasks": len(tasks),
                    "enabled_count": sum(1 for t in tasks if t.get("enabled")),
                    "paused_count": sum(1 for t in tasks if t.get("paused")),
                    "cleanup_flag_present": store.is_cleanup_flag_present(),
                    "next_task": (
                        {
                            "id": next_task.get("id"),
                            "name": next_task.get("name"),
                            "on_calendar": next_task.get("on_calendar"),
                            "kind": next_task.get("kind"),
                            "next_elapse": (next_task.get("timer") or {}).get("next_elapse"),
                        }
                        if next_task
                        else None
                    ),
                }
            except Exception as exc:
                missing.append({"source": "maintenance", "reason": redact_private_text(f"État maintenance indisponible : {exc}")})

            overall_health = self._compute_overall_health(
                disk=disk,
                anomalies=anomalies,
                alerts=alerts_info,
                maintenance=maintenance_info,
            )
            payload = sanitize_diagnostic_payload({
                "collected_at": collected_at,
                "read_only": True,
                "overall_health": overall_health,
                "os": {"supported": os_ok, "detail": os_detail},
                "disk": disk,
                "home_totals": home_totals,
                "home_summary": home_summary_text,
                "top_home": top_home,
                "memory": memory,
                "load": load_info,
                "anomalies": anomalies,
                "alerts": alerts_info,
                "snapshots_count": snapshots_count,
                "latest_snapshot": latest_snapshot,
                "maintenance": maintenance_info,
                "missing_sources": missing,
            })
            return payload, rules_sha, None, None

        if operation == "maintenance.status":
            collected_at = datetime.now(timezone.utc).isoformat()
            missing_m: list[dict[str, str]] = []
            status_data: dict[str, Any] | None = None
            alerts_data: dict[str, Any] | None = None
            try:
                engine = self._maintenance_engine()
                status_data = engine.task_status()
            except Exception as exc:
                missing_m.append({"source": "maintenance_tasks", "reason": redact_private_text(f"Tâches indisponibles : {exc}")})
            try:
                mgr = self._alert_manager()
                active_map = mgr.load_active_alerts()
                items = [
                    sanitize_diagnostic_payload(dict(v, key=k))
                    for k, v in sorted(active_map.items())
                    if isinstance(v, dict)
                ]
                alerts_data = {
                    "count": len(items),
                    "items": items,
                    "state_present": mgr.alerts_state_path.is_file(),
                }
            except Exception as exc:
                missing_m.append({"source": "alerts", "reason": redact_private_text(f"Alertes indisponibles : {exc}")})
            return (
                sanitize_diagnostic_payload({
                    "collected_at": collected_at,
                    "read_only": True,
                    "status": status_data,
                    "alerts": alerts_data,
                    "missing_sources": missing_m,
                }),
                None,
                None,
                None,
            )

        if operation == "maintenance.history":
            limit = int(params["limit"])
            task_filter = str(params.get("task_id") or "").strip()
            status_filter = str(params.get("status") or "").strip().upper()
            collected_at = datetime.now(timezone.utc).isoformat()
            missing_h: list[dict[str, str]] = []
            runs: list[dict[str, Any]] = []
            notifications: list[dict[str, Any]] = []
            try:
                store = self._maintenance_store()
                raw_runs = store.load_runs(task_id=task_filter or None, limit=max(limit, 100))
                if status_filter and status_filter != "ALL":
                    raw_runs = [r for r in raw_runs if str(r.get("status") or "").upper() == status_filter]
                runs = raw_runs[:limit]
                notifications = store.load_notifications(limit=min(limit, 50))
            except Exception as exc:
                missing_h.append({"source": "maintenance_history", "reason": redact_private_text(f"Historique maintenance indisponible : {exc}")})
            return (
                sanitize_diagnostic_payload({
                    "collected_at": collected_at,
                    "read_only": True,
                    "limit": limit,
                    "filters": {"task_id": task_filter, "status": status_filter},
                    "runs": runs,
                    "notifications": notifications,
                    "missing_sources": missing_h,
                }),
                None,
                None,
                None,
            )

        if operation == "admin.settings.get":
            collected_at = datetime.now(timezone.utc).isoformat()
            settings = load_admin_settings(self.admin_settings_path)
            return (
                sanitize_diagnostic_payload({
                    "collected_at": collected_at,
                    "read_only": True,
                    "settings": settings,
                    "constraints": settings_constraints(),
                }),
                None,
                None,
                None,
            )

        if operation == "admin.settings.update":
            try:
                updated = save_admin_settings_patch(
                    params,
                    actor_uid=peer.uid,
                    path=self.admin_settings_path,
                )
            except ValueError as exc:
                raise IPCError(ERR_INVALID_PARAMS, str(exc)) from exc
            except RuntimeError as exc:
                raise IPCError(ERR_EXECUTION_FAILED, str(exc)) from exc
            return (
                sanitize_diagnostic_payload({
                    "ok": True,
                    "status": "UPDATED",
                    "settings": updated,
                    "constraints": settings_constraints(),
                }),
                None,
                None,
                None,
            )

        if operation == "admin.services.status":
            collected_at = datetime.now(timezone.utc).isoformat()
            engine = self._maintenance_engine()
            systemd_ok = engine.systemd.is_available()
            services: list[dict[str, Any]] = []
            for unit in (
                "deb-slim-worker.socket",
                "deb-slim-worker.service",
                "deb-slim-web.service",
            ):
                active = "UNAVAILABLE"
                enabled = "UNAVAILABLE"
                if systemd_ok:
                    try:
                        r_act = engine.systemd._runner(["systemctl", "is-active", unit], 5.0)
                        active = (r_act.stdout or r_act.stderr or "unknown").strip().splitlines()[0]
                    except Exception:
                        active = "UNKNOWN"
                    try:
                        r_en = engine.systemd._runner(["systemctl", "is-enabled", unit], 5.0)
                        enabled = (r_en.stdout or r_en.stderr or "unknown").strip().splitlines()[0]
                    except Exception:
                        enabled = "UNKNOWN"
                services.append({"unit": unit, "active_state": active, "enabled_state": enabled})

            permissions_matrix = [
                {"action": "Consultation & diagnostics", "required_role": "session_web", "destructive": False},
                {"action": "Profil de nettoyage & rétention", "required_role": "session_web + CSRF", "destructive": False},
                {"action": "Activation tâches lecture seule", "required_role": "session_web + CSRF", "destructive": False},
                {"action": "Activation cache-clean planifiée", "required_role": "root (uid=0) + confirmation CLI", "destructive": True},
                {"action": "Exécution nettoyage / restauration", "required_role": "jeton HMAC dry-run + confirmation", "destructive": True},
                {"action": "Édition rules.yaml", "required_role": "sudo local (refusé via web 403)", "destructive": True},
            ]
            return (
                sanitize_diagnostic_payload({
                    "collected_at": collected_at,
                    "read_only": True,
                    "systemd_available": systemd_ok,
                    "services": services,
                    "permissions": permissions_matrix,
                    "caller_uid": peer.uid,
                    "multi_host_enabled": False,
                }),
                None,
                None,
                None,
            )

        if operation == "maintenance.task.toggle":
            engine = self._maintenance_engine()
            task_id = params["task_id"]
            enabled = bool(params["enabled"])
            confirm = bool(params.get("confirm", False))
            try:
                if enabled:
                    res = engine.enable_task(
                        task_id,
                        confirm=confirm,
                        actor_uid=peer.uid,
                        apply_systemd=False,
                    )
                else:
                    # Désactiver une tâche destructive exige aussi root si non-local
                    spec = engine.store.get_task(task_id)
                    if spec.destructive and peer.uid != 0:
                        return (
                            {
                                "ok": False,
                                "status": "PERMISSION_DENIED",
                                "reason": "La gestion d'une tâche de nettoyage destructive est réservée à root (CLI).",
                                "task_id": task_id,
                            },
                            None,
                            None,
                            None,
                        )
                    res = engine.disable_task(
                        task_id,
                        actor_uid=peer.uid,
                        apply_systemd=False,
                    )
            except KeyError as exc:
                raise IPCError(ERR_NOT_FOUND, f"Tâche introuvable : {task_id}") from exc
            except ValueError as exc:
                raise IPCError(ERR_INVALID_PARAMS, str(exc)) from exc
            return sanitize_diagnostic_payload(res), None, None, None

        if operation == "snapshots.verify":
            snap_dir = get_snapshot_dir()
            ver = verify_snapshot(params["snapshot_id"], snap_dir)
            return sanitize_diagnostic_payload({**ver, "read_only": True}), None, None, None

        if operation == "snapshots.compare":
            snap_dir = get_snapshot_dir()
            try:
                diff = compare_snapshots(params["base_id"], params["target_id"], snap_dir)
            except FileNotFoundError as exc:
                raise IPCError(ERR_NOT_FOUND, str(exc)) from exc
            except Exception as exc:
                raise IPCError(ERR_EXECUTION_FAILED, redact_private_text(f"Comparaison impossible : {exc}")) from exc
            return sanitize_diagnostic_payload({**diff, "read_only": True}), None, None, None

        if operation == "report.export":
            fmt = str(params["format"]).lower()
            period_label = params.get("period_label")
            diag_payload: dict[str, Any] | None = None
            with self._diag_lock:
                cached = self._diag_cache.get("full")
                if cached:
                    diag_payload = dict(cached[1])
            alerts_list: list[dict[str, Any]] = []
            try:
                active_map = self._alert_manager().load_active_alerts()
                alerts_list = [
                    dict(v, key=k) for k, v in sorted(active_map.items()) if isinstance(v, dict)
                ]
            except Exception:
                pass
            scheduled_runs: list[dict[str, Any]] = []
            try:
                scheduled_runs = self._maintenance_store().load_runs(limit=50)
            except Exception:
                pass
            exec_history: list[dict[str, Any]] = []
            if self.history_path.is_file():
                for line in reversed(self.history_path.read_text(encoding="utf-8", errors="ignore").splitlines()):
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        parsed = json.loads(s)
                        if isinstance(parsed, dict):
                            exec_history.append(parsed)
                    except json.JSONDecodeError:
                        continue
                    if len(exec_history) >= 50:
                        break
            snaps_list: list[dict[str, Any]] = []
            try:
                snaps_list = list_snapshots(get_snapshot_dir(), include_invalid=True)
            except Exception:
                pass
            report = build_maintenance_report(
                period_label=period_label,
                diagnostic_payload=diag_payload,
                alerts=alerts_list,
                scheduled_runs=scheduled_runs,
                execution_history=exec_history,
                snapshots=snaps_list,
            )
            date_slug = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            if fmt == "html":
                html_str = render_report_html(report)
                return (
                    {
                        "format": "html",
                        "filename": f"deb-slim-rapport-{date_slug}.html",
                        "content_type": "text/html; charset=utf-8",
                        "generated_at": report.get("generated_at"),
                        "content": html_str,
                        "privacy_redacted": True,
                    },
                    None,
                    None,
                    None,
                )
            return (
                sanitize_diagnostic_payload({
                    "format": "json",
                    "filename": f"deb-slim-rapport-{date_slug}.json",
                    "content_type": "application/json; charset=utf-8",
                    "generated_at": report.get("generated_at"),
                    "content": report,
                    "privacy_redacted": True,
                }),
                None,
                None,
                None,
            )

        if operation == "snapshots.providers":
            collected_at = datetime.now(timezone.utc).isoformat()
            data = probe_all_providers()
            return (
                sanitize_diagnostic_payload({
                    "collected_at": collected_at,
                    "read_only": True,
                    **data,
                }),
                None,
                None,
                None,
            )

        if operation == "security.status":
            collected_at = datetime.now(timezone.utc).isoformat()
            missing_s: list[dict[str, str]] = []
            rpath: str | None = None
            sha: str | None = None
            protected_paths: list[str] = []
            protected_packages: list[str] = []
            try:
                rp, sha, _cfg, protected_paths, protected_packages = self._load_rules_and_protections()
                rpath = str(rp)
            except Exception as exc:
                protected_paths, protected_packages = merge_immutable_protections({})
                missing_s.append({"source": "rules", "reason": redact_private_text(f"Lecture rules.yaml impossible (protections codées en dur actives) : {exc}")})
            sec_diag: dict[str, Any] | None = None
            with self._diag_lock:
                cached_sec = self._diag_cache.get("cat:security")
                if cached_sec:
                    sec_diag = dict(cached_sec[1])
            if sec_diag is None:
                missing_s.append({
                    "source": "security_diagnostics",
                    "reason": "Aucun contrôle sécurité en cache — lancez le module sécurité dans Diagnostic système.",
                })
            return (
                sanitize_diagnostic_payload({
                    "collected_at": collected_at,
                    "read_only": True,
                    "web_read_only": True,
                    "rules_path": rpath,
                    "rules_sha256": sha,
                    "protected_paths": protected_paths,
                    "protected_packages": protected_packages,
                    "gnome_critical_packages": sorted(GNOME_CRITICAL_PACKAGES),
                    "privileges_model": [
                        {"component": "deb-slim-web", "role": "Interface HTTP non privilégiée", "can_modify_system": False},
                        {"component": "deb-slim-worker", "role": "Worker root via socket Unix IPC + jeton HMAC à usage unique", "can_modify_system": True},
                        {"component": "deb-slim-sched", "role": "Tâches planifiées de diagnostic en lecture seule (timers systemd)", "can_modify_system": False},
                    ],
                    "security_diagnostics": sec_diag,
                    "missing_sources": missing_s,
                }),
                sha,
                None,
                None,
            )

        if operation == "disk.scan":
            target = validate_ipc_scan_path(params["path"])
            if not target.exists():
                raise IPCError(ERR_INVALID_PARAMS, f"Chemin introuvable : {target}")
            scan_res = scan_directory(
                target_path=target,
                max_depth=params["max_depth"],
                prefer_ncdu=params["prefer_ncdu"],
            )
            trimmed, truncated = _truncate_tree(scan_res.get("tree", {}), [MAX_SCAN_NODES])
            scan_res["tree"] = trimmed
            scan_res["truncated"] = truncated
            return scan_res, None, None, None

        if operation == "rules.get_raw":
            rpath = self._active_rules_path()
            if not rpath.is_file():
                raise IPCError(ERR_INVALID_PARAMS, "Fichier rules.yaml introuvable.")
            content = rpath.read_text(encoding="utf-8")
            sha = rules_checksum(rpath)
            return {"rules_path": str(rpath), "sha256": sha, "content": content, "read_only": True}, sha, None, None

        if operation == "rules.list":
            rpath, sha, config, protected_paths, protected_packages = self._load_rules_and_protections()
            rules = build_rules_list(config)
            return (
                {
                    "rules_path": str(rpath),
                    "rules_sha256": sha,
                    "protected_paths": protected_paths,
                    "protected_packages": protected_packages,
                    "gnome_minimal": get_gnome_minimal_config(config),
                    "rules": [r.to_dict() for r in rules],
                },
                sha,
                None,
                None,
            )

        if operation == "meta_packages.status":
            _, sha, config, _, _ = self._load_rules_and_protections()
            meta_with_versions = detect_meta_packages_with_versions()
            meta_names = [m["name"] for m in meta_with_versions]
            apt_cfg = config.get("apt_packages") or {}
            apt_targets = [str(e.get("name", "")).strip() for e in (apt_cfg.get("packages") or []) if e.get("name")]
            blocked = get_blocked_apt_rules(apt_targets, meta_names) if meta_names else {}
            return (
                {
                    "installed": meta_names,
                    "installed_with_versions": meta_with_versions,
                    "gnome_minimal_enabled": get_gnome_minimal_config(config)["enabled"],
                    "blocked_rules": [{"package": pkg, "blocked_by": meta} for pkg, meta in blocked.items()],
                },
                sha,
                None,
                None,
            )

        if operation == "disk.top_home":
            _, sha, config, protected_paths, _ = self._load_rules_and_protections()
            summary = top_home_directories(
                "/home",
                limit=params["limit"],
                protected_paths=protected_paths,
                cleanable_patterns=get_cleanable_patterns(config),
                include_summary=True,
            )
            return summary, sha, None, None

        if operation == "apply.dry_run":
            _, sha, config, protected_paths, protected_packages = self._load_rules_and_protections()
            rules = build_rules_list(config)
            valid_ids = {r.id for r in rules}
            selected_ids = params["selected_ids"]
            unknown = [rid for rid in selected_ids if rid not in valid_ids]
            if unknown:
                raise IPCError(ERR_INVALID_PARAMS, f"Identifiant(s) de règle inconnu(s) : {', '.join(unknown)}")
            report = run_rules(
                rules=rules,
                selected_ids=set(selected_ids),
                dry_run=True,
                protected_paths=protected_paths,
                protected_packages=protected_packages,
            )
            token, exp = self.tokens.issue(
                target_operation="apply.execute",
                peer_uid=peer.uid,
                rules_sha256=sha,
                plan_params={"selected_ids": sorted(selected_ids)},
            )
            return (
                {
                    "report": report,
                    "plan_token": token,
                    "expires_at": exp,
                    "rules_sha256": sha,
                },
                sha,
                None,
                None,
            )

        if operation == "restore.dry_run":
            if params["allow_expired"] and peer.uid != 0:
                raise IPCError(
                    ERR_UNAUTHORIZED_PEER,
                    "La restauration d'un snapshot expiré (allow_expired) est réservée à root (uid=0).",
                )
            rpath, sha, _, _, _ = self._load_rules_and_protections()
            report = restore_from_snapshot(
                timestamp=params["timestamp"],
                dry_run=True,
                rules_path=rpath,
                allow_expired=params["allow_expired"],
            )
            token: str | None = None
            exp: int | None = None
            if report.get("status") == "DRY_RUN_OK":
                token, exp = self.tokens.issue(
                    target_operation="restore.execute",
                    peer_uid=peer.uid,
                    rules_sha256=sha,
                    plan_params={
                        "timestamp": report.get("snapshot_timestamp") or params["timestamp"],
                        "allow_expired": params["allow_expired"],
                    },
                )
            return (
                {
                    "report": report,
                    "plan_token": token,
                    "expires_at": exp,
                    "rules_sha256": sha,
                },
                sha,
                None,
                None,
            )

        if operation == "apply.execute":
            try:
                assert_debian_trixie()
            except UnsupportedOSError as exc:
                raise IPCError(ERR_OS_UNSUPPORTED, str(exc)) from exc

            lock_fd = self._acquire_exclusive_lock()
            try:
                rpath, sha, config, protected_paths, protected_packages = self._load_rules_and_protections()
                claims = self.tokens.verify_and_consume(
                    params["plan_token"],
                    expected_operation="apply.execute",
                    peer_uid=peer.uid,
                    current_rules_sha256=sha,
                )
                selected_ids = list(claims["plan_params"]["selected_ids"])
                rules = build_rules_list(config)
                job_id = self.jobs.create(operation, peer.uid)
                plan_jti = claims["jti"]
            except Exception:
                self._release_exclusive_lock(lock_fd)
                raise

            def _run_apply_job() -> None:
                try:
                    report = run_rules(
                        rules=rules,
                        selected_ids=set(selected_ids),
                        dry_run=False,
                        protected_paths=protected_paths,
                        protected_packages=protected_packages,
                    )
                    status = str(report.get("status", "OK"))
                    err_obj = (
                        {"code": ERR_SNAPSHOT_FAILED, "message": report.get("error", "Échec snapshot préalable."), "retryable": False}
                        if status == "ERROR" and report.get("error") and "snapshot" in str(report.get("error")).lower()
                        else None
                    )
                    self.jobs.finish(job_id, status, report=report, error=err_obj)
                    self._safe_audit_event(
                        peer=peer,
                        request_id=None,
                        operation=f"{operation}.done",
                        actor=None,
                        params_summary={"selected_ids": selected_ids},
                        rules_sha256=sha,
                        plan_jti=plan_jti,
                        job_id=job_id,
                        outcome=status,
                        error_code=err_obj["code"] if err_obj else (ERR_EXECUTION_FAILED if status in ("ERROR", "PARTIAL_ERROR") else None),
                        duration_ms=0,
                    )
                except Exception:
                    _logger.exception("Erreur interne dans job apply.execute %s", job_id)
                    self.jobs.finish(
                        job_id,
                        "ERROR",
                        error={"code": ERR_INTERNAL, "message": "Erreur interne lors de l'exécution.", "retryable": False},
                    )
                finally:
                    self._release_exclusive_lock(lock_fd)

            thread = threading.Thread(target=_run_apply_job, name=f"deb-slim-job-{job_id[:8]}", daemon=True)
            thread.start()
            return {"job_id": job_id, "status": "RUNNING"}, sha, plan_jti, job_id

        if operation == "restore.execute":
            try:
                assert_debian_trixie()
            except UnsupportedOSError as exc:
                raise IPCError(ERR_OS_UNSUPPORTED, str(exc)) from exc

            lock_fd = self._acquire_exclusive_lock()
            try:
                rpath, sha, _, _, _ = self._load_rules_and_protections()
                claims = self.tokens.verify_and_consume(
                    params["plan_token"],
                    expected_operation="restore.execute",
                    peer_uid=peer.uid,
                    current_rules_sha256=sha,
                )
                plan_params = claims["plan_params"]
                allow_expired = bool(plan_params.get("allow_expired", False))
                if allow_expired and peer.uid != 0:
                    raise IPCError(ERR_UNAUTHORIZED_PEER, "allow_expired est réservé à root (uid=0).")
                job_id = self.jobs.create(operation, peer.uid)
                plan_jti = claims["jti"]
            except Exception:
                self._release_exclusive_lock(lock_fd)
                raise

            def _run_restore_job() -> None:
                try:
                    report = restore_from_snapshot(
                        timestamp=plan_params.get("timestamp"),
                        dry_run=False,
                        rules_path=rpath,
                        allow_expired=allow_expired,
                    )
                    raw_status = str(report.get("status", "ERROR"))
                    job_status = "OK" if raw_status in ("RESTORED", "NOTHING_TO_DO") else "ERROR"
                    err_obj = (
                        None
                        if job_status == "OK"
                        else {"code": ERR_EXECUTION_FAILED, "message": str(report.get("reason", "Échec de restauration.")), "retryable": False}
                    )
                    self.jobs.finish(job_id, job_status, report=report, error=err_obj)
                    self._safe_audit_event(
                        peer=peer,
                        request_id=None,
                        operation=f"{operation}.done",
                        actor=None,
                        params_summary={"timestamp": plan_params.get("timestamp"), "allow_expired": allow_expired},
                        rules_sha256=sha,
                        plan_jti=plan_jti,
                        job_id=job_id,
                        outcome=raw_status,
                        error_code=err_obj["code"] if err_obj else None,
                        duration_ms=0,
                    )
                except Exception:
                    _logger.exception("Erreur interne dans job restore.execute %s", job_id)
                    self.jobs.finish(
                        job_id,
                        "ERROR",
                        error={"code": ERR_INTERNAL, "message": "Erreur interne lors de la restauration.", "retryable": False},
                    )
                finally:
                    self._release_exclusive_lock(lock_fd)

            thread = threading.Thread(target=_run_restore_job, name=f"deb-slim-job-{job_id[:8]}", daemon=True)
            thread.start()
            return {"job_id": job_id, "status": "RUNNING"}, sha, plan_jti, job_id

        raise IPCError(ERR_INTERNAL, "Opération non implémentée.")

    def handle_connection(self, conn: socket.socket) -> None:
        """Traite une connexion Unix (authentification noyau + boucle bornée)."""
        start = time.monotonic()
        peer = PeerIdentity(pid=-1, uid=-1, gid=-1)
        try:
            peer = read_peer_credentials(conn)
        except OSError:
            self._safe_audit_event(
                peer=peer,
                request_id=None,
                operation=None,
                actor=None,
                params_summary=None,
                rules_sha256=None,
                plan_jti=None,
                job_id=None,
                outcome="DENIED",
                error_code=ERR_UNAUTHORIZED_PEER,
                duration_ms=int((time.monotonic() - start) * 1000),
            )
            conn.close()
            return

        if peer.uid not in self.allowed_uids:
            err = IPCError(ERR_UNAUTHORIZED_PEER, "Identité Unix non autorisée à utiliser ce worker.")
            duration_ms = int((time.monotonic() - start) * 1000)
            self._safe_audit_event(
                peer=peer,
                request_id=None,
                operation=None,
                actor=None,
                params_summary=None,
                rules_sha256=None,
                plan_jti=None,
                job_id=None,
                outcome="DENIED",
                error_code=err.code,
                duration_ms=duration_ms,
            )
            try:
                write_frame(conn, build_error_response(None, err, duration_ms), max_bytes=MAX_RESPONSE_BYTES, timeout=self.frame_timeout)
            except IPCError:
                pass
            conn.close()
            return

        try:
            conn.settimeout(self.idle_timeout)
            try:
                raw_req = read_frame(conn, max_bytes=MAX_REQUEST_BYTES, timeout=self.frame_timeout)
            except IPCError as err:
                duration_ms = int((time.monotonic() - start) * 1000)
                self._safe_audit_event(
                    peer=peer,
                    request_id=None,
                    operation=None,
                    actor=None,
                    params_summary=None,
                    rules_sha256=None,
                    plan_jti=None,
                    job_id=None,
                    outcome="REJECTED",
                    error_code=err.code,
                    duration_ms=duration_ms,
                )
                self._safe_send_error(conn, None, err, duration_ms)
                return

            req_id = raw_req.get("request_id") if isinstance(raw_req.get("request_id"), str) else None
            operation: str | None = raw_req.get("operation") if isinstance(raw_req.get("operation"), str) else None
            actor: dict[str, str] | None = None
            params_summary: dict[str, Any] = {}
            rules_sha: str | None = None
            plan_jti: str | None = None
            job_id: str | None = None

            try:
                req = validate_request(raw_req)
                req_id = req["request_id"]
                operation = req["operation"]
                actor = req["actor"]
                params_summary = _summarize_params(operation, req["params"])

                self.limiter.check(peer.uid, self._rate_category(operation))
                self.replay.check_and_record(peer.uid, req_id)

                result, rules_sha, plan_jti, job_id = self._handle_operation(
                    operation,
                    req["params"],
                    peer,
                    actor_channel=actor.get("channel", "cli"),
                )
                duration_ms = int((time.monotonic() - start) * 1000)
                resp = build_success_response(req_id, result, duration_ms)
                write_frame(conn, resp, max_bytes=MAX_RESPONSE_BYTES, timeout=self.frame_timeout)
                self._safe_audit_event(
                    peer=peer,
                    request_id=req_id,
                    operation=operation,
                    actor=actor,
                    params_summary=params_summary,
                    rules_sha256=rules_sha,
                    plan_jti=plan_jti,
                    job_id=job_id,
                    outcome="OK",
                    error_code=None,
                    duration_ms=duration_ms,
                )
            except IPCError as err:
                duration_ms = int((time.monotonic() - start) * 1000)
                self._safe_audit_event(
                    peer=peer,
                    request_id=req_id,
                    operation=operation,
                    actor=actor,
                    params_summary=params_summary,
                    rules_sha256=rules_sha,
                    plan_jti=plan_jti,
                    job_id=job_id,
                    outcome="REJECTED",
                    error_code=err.code,
                    duration_ms=duration_ms,
                )
                self._safe_send_error(conn, req_id, err, duration_ms)
            except Exception:
                _logger.exception("Erreur interne inattendue sur opération %s", operation)
                err = IPCError(ERR_INTERNAL, "Erreur interne du worker.")
                duration_ms = int((time.monotonic() - start) * 1000)
                self._safe_audit_event(
                    peer=peer,
                    request_id=req_id,
                    operation=operation,
                    actor=actor,
                    params_summary=params_summary,
                    rules_sha256=rules_sha,
                    plan_jti=plan_jti,
                    job_id=job_id,
                    outcome="ERROR",
                    error_code=err.code,
                    duration_ms=duration_ms,
                )
                self._safe_send_error(conn, req_id, err, duration_ms)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _safe_send_error(self, conn: socket.socket, request_id: str | None, err: IPCError, duration_ms: int) -> None:
        try:
            write_frame(
                conn,
                build_error_response(request_id, err, duration_ms),
                max_bytes=MAX_RESPONSE_BYTES,
                timeout=self.frame_timeout,
            )
        except IPCError:
            pass

    def _acquire_listen_socket(self) -> socket.socket:
        """Utilise le socket activé par systemd (LISTEN_FDS) ou crée un socket Unix sécurisé."""
        listen_pid = os.environ.get("LISTEN_PID")
        listen_fds = os.environ.get("LISTEN_FDS")
        if listen_pid == str(os.getpid()) and listen_fds == "1":
            sock = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(1.0)
            self._owns_socket_file = False
            return sock

        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        if self.socket_path.exists() or self.socket_path.is_symlink():
            st = self.socket_path.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
                raise RuntimeError(f"Refus de remplacer un fichier non-socket : {self.socket_path}")
            self.socket_path.unlink()

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o117)
        try:
            sock.bind(str(self.socket_path))
        finally:
            os.umask(old_umask)
        os.chmod(self.socket_path, self.socket_mode)
        sock.listen(_MAX_CONCURRENT_CONNECTIONS)
        sock.settimeout(1.0)
        self._owns_socket_file = True
        return sock

    def start(self) -> socket.socket:
        """Prépare et ouvre le socket d'écoute (utile pour les tests)."""
        self._server_sock = self._acquire_listen_socket()
        return self._server_sock

    def serve_forever(self) -> None:
        if self._server_sock is None:
            self.start()
        assert self._server_sock is not None
        _logger.info(
            "deb-slim-worker prêt (socket=%s, allowed_uids=%s, strict_paths=%s)",
            self.socket_path,
            sorted(self.allowed_uids),
            self.strict_paths,
        )
        try:
            while not self._stop_event.is_set():
                try:
                    conn, _ = self._server_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    continue

                if not self._conn_sem.acquire(blocking=False):
                    err = IPCError(ERR_RATE_LIMITED, "Nombre maximal de connexions simultanées atteint.", retryable=True)
                    self._safe_send_error(conn, None, err, 0)
                    conn.close()
                    continue

                def _worker_thread(client_conn: socket.socket) -> None:
                    try:
                        self.handle_connection(client_conn)
                    finally:
                        self._conn_sem.release()

                threading.Thread(target=_worker_thread, args=(conn,), daemon=True).start()
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._owns_socket_file and self.socket_path.exists():
            try:
                self.socket_path.unlink(missing_ok=True)
            except OSError:
                pass
            self._owns_socket_file = False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="deb-slim-worker", description="Worker privilégié IPC deb-slim")
    parser.add_argument("--socket", type=Path, default=DEFAULT_SOCKET_PATH)
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK_PATH)
    parser.add_argument("--audit-log", type=Path, default=DEFAULT_AUDIT_LOG)
    parser.add_argument("--rules", type=Path, default=None)
    parser.add_argument("--diagnostics-history", type=Path, default=DEFAULT_DIAGNOSTICS_HISTORY)
    parser.add_argument("--strict-paths", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
    )

    worker = DebSlimWorker(
        socket_path=args.socket,
        lock_path=args.lock,
        audit_log_path=args.audit_log,
        rules_path=args.rules,
        diagnostics_history_path=args.diagnostics_history,
        strict_paths=args.strict_paths,
    )

    def _on_signal(_signum: int, _frame: Any) -> None:
        worker.stop()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    worker.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
