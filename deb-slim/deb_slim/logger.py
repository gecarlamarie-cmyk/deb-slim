"""Journalisation persistante des actions deb-slim et lecture de l'historique."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

SYSTEM_LOG_FILE = Path("/var/log/deb-slim.log")
FALLBACK_LOG_FILE = Path.home() / ".local" / "share" / "deb-slim" / "log"
HISTORY_JSONL = Path("/var/log/deb-slim-history.jsonl")
FALLBACK_HISTORY_JSONL = Path.home() / ".local" / "share" / "deb-slim" / "history.jsonl"

LOG_MAX_BYTES = 5 * 1024 * 1024  # 5 Mo
LOG_BACKUP_COUNT = 3


def _select_writable_path(primary: Path, fallback: Path) -> Path:
    try:
        primary.parent.mkdir(parents=True, exist_ok=True)
        with primary.open("a", encoding="utf-8"):
            pass
        return primary
    except OSError:
        fallback.parent.mkdir(parents=True, exist_ok=True)
        return fallback


def get_log_file() -> Path:
    return _select_writable_path(SYSTEM_LOG_FILE, FALLBACK_LOG_FILE)


def get_history_file() -> Path:
    return _select_writable_path(HISTORY_JSONL, FALLBACK_HISTORY_JSONL)


def get_logger(name: str = "deb-slim") -> logging.Logger:
    """Configure et retourne le logger principal deb-slim avec rotation (5 Mo x 3)."""
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    log_path = get_log_file()
    handler = RotatingFileHandler(
        log_path,
        maxBytes=LOG_MAX_BYTES,
        backupCount=LOG_BACKUP_COUNT,
        encoding="utf-8",
    )
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-7s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return logger


def record_run(entry: dict[str, Any]) -> dict[str, Any]:
    """Ajoute une exécution (dry-run ou apply) à l'historique JSONL."""
    enriched = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **entry,
    }
    history_path = get_history_file()
    with history_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(enriched, ensure_ascii=False) + "\n")
    return enriched


def load_history(limit: int = 50) -> list[dict[str, Any]]:
    """Charge les derniers runs depuis le fichier JSONL (plus récents d'abord)."""
    for candidate in (HISTORY_JSONL, FALLBACK_HISTORY_JSONL):
        if candidate.is_file():
            rows: list[dict[str, Any]] = []
            for line in candidate.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            rows.reverse()
            return rows[:limit]
    return []
