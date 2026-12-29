"""Protocole IPC v1.0 strict entre deb-slim-web/CLI et deb-slim-worker.

Transport : socket Unix AF_UNIX/SOCK_STREAM, framing binaire big-endian uint32
suivi d'un payload UTF-8 JSON strict.

Ce module ne dépend d'aucune bibliothèque externe (stdlib uniquement).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import socket
import struct
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from deb_slim.meta_detector import GNOME_CRITICAL_PACKAGES
from deb_slim.rules_engine import DEFAULT_PROTECTED_PACKAGES, DEFAULT_PROTECTED_PATHS

SCHEMA_VERSION = "1.0"

DEFAULT_SOCKET_PATH = Path("/run/deb-slim/worker.sock")
DEFAULT_LOCK_PATH = Path("/run/deb-slim/worker.lock")
DEFAULT_AUDIT_LOG = Path("/var/log/deb-slim-audit.jsonl")

HEADER_STRUCT = struct.Struct(">I")
MAX_REQUEST_BYTES = 65_536       # 64 KiB
MAX_RESPONSE_BYTES = 4_194_304   # 4 MiB
MAX_SCAN_NODES = 5_000
MAX_SELECTED_IDS = 64
MAX_HISTORY_LIMIT = 200
MAX_DIAGNOSTICS_HISTORY_LIMIT = 100
MAX_TOP_HOME_LIMIT = 20
MAX_SCAN_DEPTH = 4
MAX_TOKEN_LEN = 512

DIAGNOSTIC_CATEGORIES: tuple[str, ...] = (
    "storage",
    "memory",
    "cpu",
    "boot",
    "apt",
    "kernel",
    "services",
    "logs",
    "security",
)

TIMESTAMP_SKEW_SECONDS = 60.0
REPLAY_TTL_SECONDS = 300.0
REPLAY_MAX_ENTRIES = 4_096
PLAN_TOKEN_TTL_SECONDS = 600.0

DEFAULT_FRAME_TIMEOUT = 5.0
DEFAULT_IDLE_TIMEOUT = 30.0
DEFAULT_CLIENT_TIMEOUT = 30.0

# Racines autorisées pour disk.scan : `/` est explicitement interdit.
ALLOWED_SCAN_ROOTS: tuple[Path, ...] = (
    Path("/home"),
    Path("/usr"),
    Path("/var"),
    Path("/opt"),
)

# Liste blanche fermée des opérations IPC v1.0.
READ_OPERATIONS: frozenset[str] = frozenset({
    "system.ping",
    "rules.list",
    "rules.get_raw",
    "meta_packages.status",
    "snapshots.list",
    "history.list",
    "disk.usage",
    "disk.top_home",
    "disk.scan",
    "job.status",
    "diagnostics.run",
    "diagnostics.category",
    "diagnostics.get_check",
    "diagnostics.history",
    "overview.get",
    "maintenance.status",
    "maintenance.history",
    "snapshots.providers",
    "security.status",
    "admin.settings.get",
    "admin.services.status",
    "snapshots.compare",
    "snapshots.verify",
    "report.export",
})
ADMIN_OPERATIONS: frozenset[str] = frozenset({
    "admin.settings.update",
    "maintenance.task.toggle",
})
SIMULATION_OPERATIONS: frozenset[str] = frozenset({
    "apply.dry_run",
    "restore.dry_run",
})
MUTATING_OPERATIONS: frozenset[str] = frozenset({
    "apply.execute",
    "restore.execute",
})
ALLOWED_OPERATIONS: frozenset[str] = (
    READ_OPERATIONS | ADMIN_OPERATIONS | SIMULATION_OPERATIONS | MUTATING_OPERATIONS
)

# Codes d'erreur stables du protocole IPC.
ERR_SCHEMA_VERSION = "ERR_SCHEMA_VERSION"
ERR_INVALID_FRAME = "ERR_INVALID_FRAME"
ERR_PAYLOAD_TOO_LARGE = "ERR_PAYLOAD_TOO_LARGE"
ERR_INVALID_JSON = "ERR_INVALID_JSON"
ERR_UNKNOWN_OPERATION = "ERR_UNKNOWN_OPERATION"
ERR_INVALID_PARAMS = "ERR_INVALID_PARAMS"
ERR_UNAUTHORIZED_PEER = "ERR_UNAUTHORIZED_PEER"
ERR_REPLAY_DETECTED = "ERR_REPLAY_DETECTED"
ERR_INVALID_PLAN_TOKEN = "ERR_INVALID_PLAN_TOKEN"
ERR_RULES_CHANGED = "ERR_RULES_CHANGED"
ERR_OS_UNSUPPORTED = "ERR_OS_UNSUPPORTED"
ERR_SNAPSHOT_FAILED = "ERR_SNAPSHOT_FAILED"
ERR_WORKER_BUSY = "ERR_WORKER_BUSY"
ERR_RATE_LIMITED = "ERR_RATE_LIMITED"
ERR_EXECUTION_FAILED = "ERR_EXECUTION_FAILED"
ERR_TIMEOUT = "ERR_TIMEOUT"
ERR_NOT_FOUND = "ERR_NOT_FOUND"
ERR_INTERNAL = "ERR_INTERNAL"

_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_TASK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_PERIOD_LABEL_RE = re.compile(r"^[0-9A-Za-z_-]{1,32}$")
_STATUS_FILTER_RE = re.compile(r"^[A-Z0-9_]{1,32}$")
_ALLOWED_HISTORY_MODES = frozenset({"", "ALL", "DRY_RUN", "APPLY", "RESTORE", "RESTORE_DRY_RUN"})
_ALLOWED_REPORT_FORMATS = frozenset({"json", "html"})
_DIAG_CHECK_ID_RE = re.compile(r"^([a-z]+)\.[a-z0-9_]{1,64}$")
_SNAPSHOT_TS_RE = re.compile(r"^(?:\d{4}-\d{2}-\d{2}_\d{6}(?:_[0-9]{1,4})?|\d{4}-\d{2}-\d{2}T\d{6}Z-[0-9a-f]{8})$")
_ALLOWED_CHANNELS = frozenset({"web", "cli", "system"})
_REQUEST_KEYS = frozenset({"schema_version", "request_id", "timestamp", "operation", "params", "actor"})
_ACTOR_KEYS = frozenset({"channel", "session_ref", "remote_addr"})
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


class IPCError(Exception):
    """Erreur protocolaire ou d'autorisation avec code stable."""

    def __init__(self, code: str, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
        }


def _reject_json_constant(token: str) -> Any:
    raise IPCError(ERR_INVALID_JSON, f"Constante JSON interdite : {token}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise IPCError(ERR_INVALID_JSON, f"Clé JSON dupliquée : {key!r}")
        obj[key] = value
    return obj


def _assert_no_null_bytes(value: Any) -> None:
    if isinstance(value, str):
        if "\x00" in value:
            raise IPCError(ERR_INVALID_JSON, "Octet nul interdit dans une chaîne JSON.")
    elif isinstance(value, list):
        for item in value:
            _assert_no_null_bytes(item)
    elif isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or "\x00" in k:
                raise IPCError(ERR_INVALID_JSON, "Clé JSON invalide.")
            _assert_no_null_bytes(v)


def parse_strict_json(raw: bytes) -> dict[str, Any]:
    """Décode UTF-8 + JSON strict (sans NaN/Infinity, clés dupliquées ni octet nul)."""
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise IPCError(ERR_INVALID_FRAME, "Encodage UTF-8 invalide.") from exc

    try:
        obj = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except IPCError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise IPCError(ERR_INVALID_JSON, f"JSON invalide : {exc}") from exc

    if not isinstance(obj, dict):
        raise IPCError(ERR_INVALID_JSON, "La charge utile JSON doit être un objet.")
    _assert_no_null_bytes(obj)
    return obj


def encode_frame(payload: dict[str, Any], *, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    """Sérialise un message JSON en trame préfixée sur 4 octets big-endian."""
    try:
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise IPCError(ERR_INTERNAL, "Impossible de sérialiser la réponse JSON.") from exc

    if len(body) == 0:
        raise IPCError(ERR_INVALID_FRAME, "Trame vide interdite.")
    if len(body) > max_bytes:
        raise IPCError(
            ERR_PAYLOAD_TOO_LARGE,
            f"Taille de trame ({len(body)} octets) supérieure à la limite ({max_bytes}).",
        )
    return HEADER_STRUCT.pack(len(body)) + body


def _recv_exact(conn: socket.socket, size: int, deadline: float) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise IPCError(ERR_TIMEOUT, "Délai dépassé lors de la lecture IPC.", retryable=True)
        conn.settimeout(timeout)
        try:
            chunk = conn.recv(remaining)
        except socket.timeout as exc:
            raise IPCError(ERR_TIMEOUT, "Délai dépassé lors de la lecture IPC.", retryable=True) from exc
        except OSError as exc:
            raise IPCError(ERR_INVALID_FRAME, f"Erreur de lecture socket : {exc}") from exc
        if not chunk:
            raise IPCError(ERR_INVALID_FRAME, "Connexion fermée prématurément.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(
    conn: socket.socket,
    *,
    max_bytes: int = MAX_REQUEST_BYTES,
    timeout: float = DEFAULT_FRAME_TIMEOUT,
) -> dict[str, Any]:
    """Lit une trame complète depuis le socket avec bornes de taille et de délai."""
    deadline = time.monotonic() + timeout
    header = _recv_exact(conn, HEADER_STRUCT.size, deadline)
    (length,) = HEADER_STRUCT.unpack(header)
    if length == 0:
        raise IPCError(ERR_INVALID_FRAME, "Longueur de trame nulle interdite.")
    if length > max_bytes:
        raise IPCError(
            ERR_PAYLOAD_TOO_LARGE,
            f"Trame rejetée : {length} octets > limite {max_bytes}.",
        )
    body = _recv_exact(conn, length, deadline)
    return parse_strict_json(body)


def write_frame(
    conn: socket.socket,
    payload: dict[str, Any],
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    timeout: float = DEFAULT_FRAME_TIMEOUT,
) -> None:
    """Écrit une trame complète avec délai maximal."""
    frame = encode_frame(payload, max_bytes=max_bytes)
    conn.settimeout(timeout)
    try:
        conn.sendall(frame)
    except socket.timeout as exc:
        raise IPCError(ERR_TIMEOUT, "Délai dépassé lors de l'écriture IPC.", retryable=True) from exc
    except OSError as exc:
        raise IPCError(ERR_INVALID_FRAME, f"Erreur d'écriture socket : {exc}") from exc


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_uuid4(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise IPCError(ERR_INVALID_PARAMS, f"'{field_name}' doit être une chaîne UUIDv4.")
    try:
        parsed = uuid.UUID(value, version=4)
    except ValueError as exc:
        raise IPCError(ERR_INVALID_PARAMS, f"'{field_name}' n'est pas un UUIDv4 valide.") from exc
    if str(parsed) != value.lower():
        raise IPCError(ERR_INVALID_PARAMS, f"Format '{field_name}' invalide.")
    return value.lower()


def parse_iso_utc_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise IPCError(ERR_INVALID_PARAMS, "'timestamp' doit être une chaîne ISO-8601 UTC.")
    normalized = value.replace("Z", "+00:00") if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise IPCError(ERR_INVALID_PARAMS, "'timestamp' ISO-8601 invalide.") from exc
    if dt.tzinfo is None:
        raise IPCError(ERR_INVALID_PARAMS, "'timestamp' doit inclure le fuseau UTC.")
    return dt.astimezone(timezone.utc)


def validate_ipc_scan_path(raw_path: Any) -> Path:
    """Valide strictement un chemin de scan (interdit `/`, `/etc`, `/root`, `..`, symlinks sortants)."""
    if not isinstance(raw_path, str):
        raise IPCError(ERR_INVALID_PARAMS, "'path' doit être une chaîne absolue.")
    cleaned = raw_path.strip()
    if not cleaned or "\x00" in cleaned:
        raise IPCError(ERR_INVALID_PARAMS, "Chemin de scan vide ou invalide.")

    raw_parts = cleaned.replace("\\", "/").split("/")
    if ".." in raw_parts:
        raise IPCError(ERR_INVALID_PARAMS, "La traversée de répertoire ('..') est interdite.")

    candidate = Path(cleaned)
    if not candidate.is_absolute():
        raise IPCError(ERR_INVALID_PARAMS, "Le chemin à scanner doit être absolu.")

    resolved = candidate.resolve(strict=False)
    if resolved == Path("/"):
        raise IPCError(ERR_INVALID_PARAMS, "Le scan de la racine '/' est interdit (utilisez /home, /usr, /var ou /opt).")

    for root in ALLOWED_SCAN_ROOTS:
        if resolved == root or resolved.is_relative_to(root):
            return resolved

    allowed = ", ".join(str(r) for r in ALLOWED_SCAN_ROOTS)
    raise IPCError(ERR_INVALID_PARAMS, f"Chemin hors périmètre autorisé ({allowed}).")


def _reject_extra_keys(params: dict[str, Any], allowed: frozenset[str], operation: str) -> None:
    extra = set(params.keys()) - allowed
    if extra:
        names = ", ".join(sorted(extra))
        raise IPCError(ERR_INVALID_PARAMS, f"Champ(s) inconnu(s) pour '{operation}' : {names}")


def validate_operation_params(operation: str, raw_params: Any) -> dict[str, Any]:
    """Valide les paramètres d'une opération selon son schéma strict."""
    if not isinstance(raw_params, dict):
        raise IPCError(ERR_INVALID_PARAMS, "'params' doit être un objet JSON.")

    if operation in (
        "system.ping",
        "rules.list",
        "rules.get_raw",
        "meta_packages.status",
        "snapshots.list",
        "snapshots.providers",
        "disk.usage",
        "overview.get",
        "maintenance.status",
        "security.status",
        "admin.settings.get",
        "admin.services.status",
    ):
        _reject_extra_keys(raw_params, frozenset(), operation)
        return {}

    if operation == "history.list":
        _reject_extra_keys(raw_params, frozenset({"limit", "mode", "search"}), operation)
        limit = raw_params.get("limit", 50)
        if not _is_strict_int(limit) or not (1 <= limit <= MAX_HISTORY_LIMIT):
            raise IPCError(ERR_INVALID_PARAMS, f"'limit' doit être un entier entre 1 et {MAX_HISTORY_LIMIT}.")
        mode = str(raw_params.get("mode") or "").strip().upper()
        if mode not in _ALLOWED_HISTORY_MODES:
            raise IPCError(ERR_INVALID_PARAMS, f"Filtre 'mode' invalide : {mode!r}")
        search = str(raw_params.get("search") or "").strip()
        if len(search) > 64 or _CTRL_CHAR_RE.search(search):
            raise IPCError(ERR_INVALID_PARAMS, "Filtre 'search' invalide (max 64 caractères).")
        cleaned_hist: dict[str, Any] = {"limit": limit}
        if mode:
            cleaned_hist["mode"] = mode
        if search:
            cleaned_hist["search"] = search
        return cleaned_hist

    if operation == "maintenance.history":
        _reject_extra_keys(raw_params, frozenset({"limit", "task_id", "status"}), operation)
        limit = raw_params.get("limit", 50)
        if not _is_strict_int(limit) or not (1 <= limit <= MAX_HISTORY_LIMIT):
            raise IPCError(ERR_INVALID_PARAMS, f"'limit' doit être un entier entre 1 et {MAX_HISTORY_LIMIT}.")
        task_id = str(raw_params.get("task_id") or "").strip()
        if task_id and not _TASK_ID_RE.match(task_id):
            raise IPCError(ERR_INVALID_PARAMS, f"Filtre 'task_id' invalide : {task_id!r}")
        status_f = str(raw_params.get("status") or "").strip().upper()
        if status_f and status_f != "ALL" and not _STATUS_FILTER_RE.match(status_f):
            raise IPCError(ERR_INVALID_PARAMS, f"Filtre 'status' invalide : {status_f!r}")
        cleaned_mhist: dict[str, Any] = {"limit": limit}
        if task_id:
            cleaned_mhist["task_id"] = task_id
        if status_f:
            cleaned_mhist["status"] = status_f
        return cleaned_mhist

    if operation == "snapshots.verify":
        _reject_extra_keys(raw_params, frozenset({"snapshot_id"}), operation)
        sid = raw_params.get("snapshot_id")
        if not isinstance(sid, str) or not _SNAPSHOT_TS_RE.match(sid):
            raise IPCError(ERR_INVALID_PARAMS, "Format 'snapshot_id' invalide.")
        return {"snapshot_id": sid}

    if operation == "snapshots.compare":
        _reject_extra_keys(raw_params, frozenset({"base_id", "target_id"}), operation)
        base_id = raw_params.get("base_id")
        target_id = raw_params.get("target_id")
        if not isinstance(base_id, str) or not _SNAPSHOT_TS_RE.match(base_id):
            raise IPCError(ERR_INVALID_PARAMS, "Format 'base_id' invalide.")
        if not isinstance(target_id, str) or not _SNAPSHOT_TS_RE.match(target_id):
            raise IPCError(ERR_INVALID_PARAMS, "Format 'target_id' invalide.")
        return {"base_id": base_id, "target_id": target_id}

    if operation == "report.export":
        _reject_extra_keys(raw_params, frozenset({"format", "period_label"}), operation)
        fmt = str(raw_params.get("format") or "json").strip().lower()
        if fmt not in _ALLOWED_REPORT_FORMATS:
            raise IPCError(ERR_INVALID_PARAMS, "Format d'export invalide (attendu : json ou html).")
        period_label = raw_params.get("period_label")
        if period_label is not None:
            if not isinstance(period_label, str) or not _PERIOD_LABEL_RE.match(period_label):
                raise IPCError(ERR_INVALID_PARAMS, "Format 'period_label' invalide.")
        return {"format": fmt, "period_label": period_label}

    if operation == "admin.settings.update":
        allowed = frozenset({
            "cleaning_profile",
            "retention_days",
            "min_keep_healthy",
            "max_total_mb",
            "diagnostics_history_limit",
        })
        _reject_extra_keys(raw_params, allowed, operation)
        if not raw_params:
            raise IPCError(ERR_INVALID_PARAMS, "Aucun paramètre fourni pour la mise à jour.")
        return dict(raw_params)

    if operation == "maintenance.task.toggle":
        _reject_extra_keys(raw_params, frozenset({"task_id", "enabled", "confirm"}), operation)
        tid = raw_params.get("task_id")
        if not isinstance(tid, str) or not _TASK_ID_RE.match(tid):
            raise IPCError(ERR_INVALID_PARAMS, "Identifiant de tâche invalide.")
        enabled = raw_params.get("enabled")
        if not isinstance(enabled, bool):
            raise IPCError(ERR_INVALID_PARAMS, "'enabled' doit être un booléen.")
        confirm = raw_params.get("confirm", False)
        if not isinstance(confirm, bool):
            raise IPCError(ERR_INVALID_PARAMS, "'confirm' doit être un booléen.")
        return {"task_id": tid, "enabled": enabled, "confirm": confirm}

    if operation == "disk.top_home":
        _reject_extra_keys(raw_params, frozenset({"limit"}), operation)
        limit = raw_params.get("limit", 10)
        if not _is_strict_int(limit) or not (1 <= limit <= MAX_TOP_HOME_LIMIT):
            raise IPCError(ERR_INVALID_PARAMS, f"'limit' doit être un entier entre 1 et {MAX_TOP_HOME_LIMIT}.")
        return {"limit": limit}

    if operation == "disk.scan":
        _reject_extra_keys(raw_params, frozenset({"path", "max_depth", "prefer_ncdu"}), operation)
        resolved = validate_ipc_scan_path(raw_params.get("path", "/home"))
        max_depth = raw_params.get("max_depth", 3)
        if not _is_strict_int(max_depth) or not (1 <= max_depth <= MAX_SCAN_DEPTH):
            raise IPCError(ERR_INVALID_PARAMS, f"'max_depth' doit être un entier entre 1 et {MAX_SCAN_DEPTH}.")
        prefer_ncdu = raw_params.get("prefer_ncdu", True)
        if not isinstance(prefer_ncdu, bool):
            raise IPCError(ERR_INVALID_PARAMS, "'prefer_ncdu' doit être un booléen.")
        return {"path": str(resolved), "max_depth": max_depth, "prefer_ncdu": prefer_ncdu}

    if operation == "job.status":
        _reject_extra_keys(raw_params, frozenset({"job_id"}), operation)
        return {"job_id": _validate_uuid4(raw_params.get("job_id"), "job_id")}

    if operation == "diagnostics.run":
        _reject_extra_keys(raw_params, frozenset({"categories", "refresh"}), operation)
        raw_cats = raw_params.get("categories")
        cats: list[str] | None = None
        if raw_cats is not None:
            if not isinstance(raw_cats, list) or len(raw_cats) == 0 or len(raw_cats) > len(DIAGNOSTIC_CATEGORIES):
                raise IPCError(ERR_INVALID_PARAMS, "'categories' doit être une liste non vide de catégories valides.")
            cats = []
            seen: set[str] = set()
            for entry in raw_cats:
                if not isinstance(entry, str) or entry not in DIAGNOSTIC_CATEGORIES:
                    raise IPCError(ERR_INVALID_PARAMS, f"Catégorie de diagnostic inconnue : {entry!r}")
                if entry not in seen:
                    seen.add(entry)
                    cats.append(entry)
        refresh = raw_params.get("refresh", False)
        if not isinstance(refresh, bool):
            raise IPCError(ERR_INVALID_PARAMS, "'refresh' doit être un booléen.")
        return {"categories": cats, "refresh": refresh}

    if operation == "diagnostics.category":
        _reject_extra_keys(raw_params, frozenset({"category", "refresh"}), operation)
        cat = raw_params.get("category")
        if not isinstance(cat, str) or cat not in DIAGNOSTIC_CATEGORIES:
            raise IPCError(ERR_INVALID_PARAMS, f"Catégorie de diagnostic inconnue : {cat!r}")
        refresh = raw_params.get("refresh", False)
        if not isinstance(refresh, bool):
            raise IPCError(ERR_INVALID_PARAMS, "'refresh' doit être un booléen.")
        return {"category": cat, "refresh": refresh}

    if operation == "diagnostics.get_check":
        _reject_extra_keys(raw_params, frozenset({"check_id"}), operation)
        check_id = raw_params.get("check_id")
        if not isinstance(check_id, str):
            raise IPCError(ERR_INVALID_PARAMS, "'check_id' doit être une chaîne.")
        match = _DIAG_CHECK_ID_RE.match(check_id)
        if not match or match.group(1) not in DIAGNOSTIC_CATEGORIES:
            raise IPCError(ERR_INVALID_PARAMS, f"Identifiant de contrôle invalide : {check_id!r}")
        return {"check_id": check_id}

    if operation == "diagnostics.history":
        _reject_extra_keys(raw_params, frozenset({"limit"}), operation)
        limit = raw_params.get("limit", 20)
        if not _is_strict_int(limit) or not (1 <= limit <= MAX_DIAGNOSTICS_HISTORY_LIMIT):
            raise IPCError(ERR_INVALID_PARAMS, f"'limit' doit être un entier entre 1 et {MAX_DIAGNOSTICS_HISTORY_LIMIT}.")
        return {"limit": limit}

    if operation == "apply.dry_run":
        _reject_extra_keys(raw_params, frozenset({"selected_ids"}), operation)
        ids = raw_params.get("selected_ids")
        if not isinstance(ids, list) or len(ids) == 0 or len(ids) > MAX_SELECTED_IDS:
            raise IPCError(
                ERR_INVALID_PARAMS,
                f"'selected_ids' doit contenir entre 1 et {MAX_SELECTED_IDS} identifiants.",
            )
        cleaned: list[str] = []
        seen: set[str] = set()
        for entry in ids:
            if not isinstance(entry, str) or not _RULE_ID_RE.match(entry):
                raise IPCError(ERR_INVALID_PARAMS, f"Identifiant de règle invalide : {entry!r}")
            if entry not in seen:
                seen.add(entry)
                cleaned.append(entry)
        return {"selected_ids": sorted(cleaned)}

    if operation == "restore.dry_run":
        _reject_extra_keys(raw_params, frozenset({"timestamp", "allow_expired"}), operation)
        ts = raw_params.get("timestamp")
        if ts is not None:
            if not isinstance(ts, str) or not _SNAPSHOT_TS_RE.match(ts):
                raise IPCError(ERR_INVALID_PARAMS, "Format de 'timestamp' snapshot invalide.")
        allow_expired = raw_params.get("allow_expired", False)
        if not isinstance(allow_expired, bool):
            raise IPCError(ERR_INVALID_PARAMS, "'allow_expired' doit être un booléen.")
        return {"timestamp": ts, "allow_expired": allow_expired}

    if operation in ("apply.execute", "restore.execute"):
        _reject_extra_keys(raw_params, frozenset({"plan_token", "confirm_irreversible"}), operation)
        token = raw_params.get("plan_token")
        if not isinstance(token, str) or not (16 <= len(token) <= MAX_TOKEN_LEN):
            raise IPCError(ERR_INVALID_PLAN_TOKEN, "Jeton de planification manquant ou invalide.")
        if _CTRL_CHAR_RE.search(token):
            raise IPCError(ERR_INVALID_PLAN_TOKEN, "Caractères interdits dans le jeton de planification.")
        confirm = raw_params.get("confirm_irreversible")
        if confirm is not True:
            raise IPCError(
                ERR_INVALID_PARAMS,
                "'confirm_irreversible' doit être explicitement true.",
            )
        return {"plan_token": token, "confirm_irreversible": True}

    raise IPCError(ERR_UNKNOWN_OPERATION, f"Opération non autorisée : {operation!r}")


def _validate_actor(raw_actor: Any) -> dict[str, str]:
    if raw_actor is None:
        return {"channel": "cli", "session_ref": "", "remote_addr": ""}
    if not isinstance(raw_actor, dict):
        raise IPCError(ERR_INVALID_PARAMS, "'actor' doit être un objet JSON.")
    extra = set(raw_actor.keys()) - _ACTOR_KEYS
    if extra:
        raise IPCError(ERR_INVALID_PARAMS, f"Champ(s) inconnu(s) dans 'actor' : {', '.join(sorted(extra))}")

    channel = raw_actor.get("channel", "web")
    if not isinstance(channel, str) or channel not in _ALLOWED_CHANNELS:
        raise IPCError(ERR_INVALID_PARAMS, "'actor.channel' invalide.")

    result: dict[str, str] = {"channel": channel}
    for key in ("session_ref", "remote_addr"):
        val = raw_actor.get(key, "")
        if not isinstance(val, str) or len(val) > 128 or _CTRL_CHAR_RE.search(val):
            raise IPCError(ERR_INVALID_PARAMS, f"'actor.{key}' invalide.")
        result[key] = val
    return result


def validate_request(obj: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
    """Valide intégralement l'enveloppe et la charge utile d'une requête IPC v1.0."""
    extra = set(obj.keys()) - _REQUEST_KEYS
    if extra:
        raise IPCError(ERR_INVALID_JSON, f"Champ(s) inconnu(s) dans la requête : {', '.join(sorted(extra))}")

    version = obj.get("schema_version")
    if version != SCHEMA_VERSION:
        raise IPCError(
            ERR_SCHEMA_VERSION,
            f"Version de schéma non supportée : {version!r} (attendue : '{SCHEMA_VERSION}').",
        )

    request_id = _validate_uuid4(obj.get("request_id"), "request_id")
    ts_dt = parse_iso_utc_timestamp(obj.get("timestamp"))
    current = now if now is not None else datetime.now(timezone.utc)
    if abs((current - ts_dt).total_seconds()) > TIMESTAMP_SKEW_SECONDS:
        raise IPCError(ERR_REPLAY_DETECTED, "Horodatage de requête hors fenêtre de fraîcheur (±60s).")

    operation = obj.get("operation")
    if not isinstance(operation, str) or operation not in ALLOWED_OPERATIONS:
        raise IPCError(ERR_UNKNOWN_OPERATION, f"Opération refusée : {operation!r}")

    params = validate_operation_params(operation, obj.get("params", {}))
    actor = _validate_actor(obj.get("actor"))

    return {
        "schema_version": SCHEMA_VERSION,
        "request_id": request_id,
        "timestamp": ts_dt.isoformat(),
        "operation": operation,
        "params": params,
        "actor": actor,
    }


def make_request(
    operation: str,
    params: dict[str, Any] | None = None,
    *,
    actor: dict[str, str] | None = None,
    request_id: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Construit une enveloppe de requête IPC v1.0 prête à envoyer."""
    return {
        "schema_version": SCHEMA_VERSION,
        "request_id": request_id or str(uuid.uuid4()),
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "operation": operation,
        "params": params if params is not None else {},
        "actor": actor if actor is not None else {"channel": "cli", "session_ref": "", "remote_addr": ""},
    }


def build_success_response(request_id: str | None, result: Any, duration_ms: int) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "request_id": request_id,
        "ok": True,
        "result": result,
        "error": None,
        "duration_ms": max(0, int(duration_ms)),
    }


def build_error_response(request_id: str | None, err: IPCError, duration_ms: int) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "request_id": request_id,
        "ok": False,
        "result": None,
        "error": err.to_dict(),
        "duration_ms": max(0, int(duration_ms)),
    }


def merge_immutable_protections(config: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Calcule l'union immuable des chemins et paquets protégés.

    Un fichier rules.yaml modifié ne peut jamais retirer une protection codée en dur.
    """
    yaml_paths = config.get("protected_paths") if isinstance(config.get("protected_paths"), list) else []
    yaml_pkgs = config.get("protected_packages") if isinstance(config.get("protected_packages"), list) else []

    merged_paths: list[str] = []
    for entry in (*DEFAULT_PROTECTED_PATHS, *yaml_paths):
        s = str(entry).strip()
        if s and s not in merged_paths:
            merged_paths.append(s)

    merged_pkgs: list[str] = []
    for entry in (*DEFAULT_PROTECTED_PACKAGES, *GNOME_CRITICAL_PACKAGES, *yaml_pkgs):
        s = str(entry).strip()
        if s and s not in merged_pkgs:
            merged_pkgs.append(s)

    return merged_paths, merged_pkgs


def payload_digest(data: dict[str, Any]) -> str:
    """Empreinte SHA-256 déterministe d'un sous-payload canonique."""
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class ReplayCache:
    """Cache borné avec TTL pour bloquer le rejeu d'un même (peer_uid, request_id)."""

    def __init__(self, ttl_seconds: float = REPLAY_TTL_SECONDS, max_entries: int = REPLAY_MAX_ENTRIES) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._seen: OrderedDict[tuple[int, str], float] = OrderedDict()

    def check_and_record(self, peer_uid: int, request_id: str, *, now: float | None = None) -> None:
        current = now if now is not None else time.monotonic()
        cutoff = current - self._ttl
        key = (peer_uid, request_id)
        with self._lock:
            while self._seen:
                oldest_key, oldest_ts = next(iter(self._seen.items()))
                if oldest_ts <= cutoff:
                    self._seen.pop(oldest_key)
                else:
                    break
            if key in self._seen:
                raise IPCError(ERR_REPLAY_DETECTED, "Requête déjà traitée (rejeu bloqué).")
            if len(self._seen) >= self._max_entries:
                raise IPCError(ERR_RATE_LIMITED, "Cache anti-rejeu saturé ; réessayez plus tard.", retryable=True)
            self._seen[key] = current


class PlanTokenManager:
    """Émet et consomme des jetons plan_token HMAC-SHA256 à usage unique.

    La clé est générée aléatoirement en mémoire au démarrage du worker :
    un redémarrage invalide automatiquement tous les jetons précédents.
    """

    def __init__(
        self,
        *,
        secret_key: bytes | None = None,
        ttl_seconds: float = PLAN_TOKEN_TTL_SECONDS,
        max_consumed: int = 4_096,
    ) -> None:
        self._key = secret_key if secret_key is not None else secrets.token_bytes(32)
        self._ttl = ttl_seconds
        self._max_consumed = max_consumed
        self._lock = threading.Lock()
        self._consumed: OrderedDict[str, float] = OrderedDict()

    def _sign(self, body_b64: str) -> str:
        sig = hmac.new(self._key, body_b64.encode("ascii"), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")

    def issue(
        self,
        *,
        target_operation: str,
        peer_uid: int,
        rules_sha256: str,
        plan_params: dict[str, Any],
        now: float | None = None,
    ) -> tuple[str, int]:
        if target_operation not in MUTATING_OPERATIONS:
            raise ValueError(f"Opération cible invalide pour plan_token : {target_operation}")
        current = now if now is not None else time.time()
        exp = int(current + self._ttl)
        claims = {
            "jti": str(uuid.uuid4()),
            "op": target_operation,
            "peer_uid": peer_uid,
            "rules_sha256": rules_sha256,
            "plan_params": plan_params,
            "payload_hash": payload_digest(plan_params),
            "exp": exp,
        }
        raw = json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        body_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        token = f"{body_b64}.{self._sign(body_b64)}"
        return token, exp

    def verify_and_consume(
        self,
        token: str,
        *,
        expected_operation: str,
        peer_uid: int,
        current_rules_sha256: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise IPCError(ERR_INVALID_PLAN_TOKEN, "Format de jeton de planification invalide.")
        body_b64, sig_b64 = parts
        expected_sig = self._sign(body_b64)
        if not hmac.compare_digest(sig_b64, expected_sig):
            raise IPCError(ERR_INVALID_PLAN_TOKEN, "Signature du jeton de planification invalide.")

        padding = "=" * ((4 - len(body_b64) % 4) % 4)
        try:
            claims = json.loads(base64.urlsafe_b64decode(body_b64 + padding).decode("utf-8"))
        except Exception as exc:
            raise IPCError(ERR_INVALID_PLAN_TOKEN, "Contenu du jeton de planification illisible.") from exc

        if not isinstance(claims, dict):
            raise IPCError(ERR_INVALID_PLAN_TOKEN, "Charge utile du jeton invalide.")

        jti = claims.get("jti")
        exp = claims.get("exp")
        op = claims.get("op")
        tok_uid = claims.get("peer_uid")
        tok_rules_sha = claims.get("rules_sha256")
        plan_params = claims.get("plan_params")
        tok_hash = claims.get("payload_hash")

        if (
            not isinstance(jti, str)
            or not _is_strict_int(exp)
            or op != expected_operation
            or not _is_strict_int(tok_uid)
            or tok_uid != peer_uid
            or not isinstance(plan_params, dict)
            or payload_digest(plan_params) != tok_hash
        ):
            raise IPCError(ERR_INVALID_PLAN_TOKEN, "Jeton de planification invalide pour cette opération.")

        current = now if now is not None else time.time()
        if current > exp:
            raise IPCError(ERR_INVALID_PLAN_TOKEN, "Jeton de planification expiré ; relancez un dry-run.")

        if tok_rules_sha != current_rules_sha256:
            raise IPCError(
                ERR_RULES_CHANGED,
                "rules.yaml a été modifié depuis la simulation ; relancez un dry-run.",
            )

        with self._lock:
            while self._consumed:
                oldest_jti, oldest_exp = next(iter(self._consumed.items()))
                if oldest_exp < current:
                    self._consumed.pop(oldest_jti)
                else:
                    break
            if jti in self._consumed:
                raise IPCError(ERR_INVALID_PLAN_TOKEN, "Jeton de planification déjà consommé (usage unique).")
            if len(self._consumed) >= self._max_consumed:
                self._consumed.popitem(last=False)
            self._consumed[jti] = float(exp)

        return claims
