"""Persistance sûre et versionnée des paramètres d'administration Dashboard 2.0 (L6.3).

Garanties :
- Stockage JSON atomique (fichier temporaire + fsync + chmod + os.replace).
- Préservation des clés existantes/inconnues lors des mises à jour.
- Validation stricte des bornes côté serveur (aucun chemin arbitraire, aucune commande).
- Aucun secret ni donnée personnelle stockés ici.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from deb_slim.rules_engine import DEFAULT_PROFILE, VALID_PROFILES, normalize_profile

SCHEMA_VERSION = 1
DEFAULT_ADMIN_SETTINGS_PATH = Path("/var/lib/deb-slim/admin-settings.json")
FALLBACK_ADMIN_SETTINGS_PATH = Path.home() / ".local" / "share" / "deb-slim" / "admin-settings.json"

ALLOWED_UPDATE_KEYS: frozenset[str] = frozenset({
    "cleaning_profile",
    "retention_days",
    "min_keep_healthy",
    "max_total_mb",
    "diagnostics_history_limit",
})

MIN_RETENTION_DAYS = 7
MAX_RETENTION_DAYS = 365
MIN_KEEP_HEALTHY_MIN = 1
MIN_KEEP_HEALTHY_MAX = 20
MIN_MAX_TOTAL_MB = 64
MAX_MAX_TOTAL_MB = 102_400
MIN_DIAG_HISTORY_LIMIT = 20
MAX_DIAG_HISTORY_LIMIT = 500


def default_admin_settings() -> dict[str, Any]:
    """Retourne les valeurs conservatrices par défaut."""
    return {
        "schema_version": SCHEMA_VERSION,
        "cleaning_profile": DEFAULT_PROFILE,
        "retention_days": 30,
        "min_keep_healthy": 2,
        "max_total_mb": None,
        "diagnostics_history_limit": 200,
        "updated_at": None,
        "updated_by_uid": None,
    }


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_admin_settings_update(raw: dict[str, Any]) -> dict[str, Any]:
    """Valide un patch partiel des paramètres d'administration côté serveur."""
    if not isinstance(raw, dict):
        raise ValueError("Les paramètres doivent être un objet JSON.")
    extra = set(raw.keys()) - ALLOWED_UPDATE_KEYS
    if extra:
        names = ", ".join(sorted(extra))
        raise ValueError(f"Paramètre(s) non autorisé(s) : {names}")
    if not raw:
        raise ValueError("Aucun paramètre à mettre à jour.")

    cleaned: dict[str, Any] = {}

    if "cleaning_profile" in raw:
        raw_prof = raw["cleaning_profile"]
        if not isinstance(raw_prof, str) or not raw_prof.strip():
            raise ValueError(
                f"Profil de nettoyage invalide : {raw_prof!r}. "
                f"Valeurs autorisées : {', '.join(VALID_PROFILES)}."
            )
        cleaned["cleaning_profile"] = normalize_profile(raw_prof)

    if "retention_days" in raw:
        val = raw["retention_days"]
        if not _is_strict_int(val) or not (MIN_RETENTION_DAYS <= val <= MAX_RETENTION_DAYS):
            raise ValueError(
                f"'retention_days' doit être un entier entre {MIN_RETENTION_DAYS} et {MAX_RETENTION_DAYS}."
            )
        cleaned["retention_days"] = val

    if "min_keep_healthy" in raw:
        val = raw["min_keep_healthy"]
        if not _is_strict_int(val) or not (MIN_KEEP_HEALTHY_MIN <= val <= MIN_KEEP_HEALTHY_MAX):
            raise ValueError(
                f"'min_keep_healthy' doit être un entier entre {MIN_KEEP_HEALTHY_MIN} et {MIN_KEEP_HEALTHY_MAX}."
            )
        cleaned["min_keep_healthy"] = val

    if "max_total_mb" in raw:
        val = raw["max_total_mb"]
        if val is not None and (not _is_strict_int(val) or not (MIN_MAX_TOTAL_MB <= val <= MAX_MAX_TOTAL_MB)):
            raise ValueError(
                f"'max_total_mb' doit être null ou un entier entre {MIN_MAX_TOTAL_MB} et {MAX_MAX_TOTAL_MB}."
            )
        cleaned["max_total_mb"] = val

    if "diagnostics_history_limit" in raw:
        val = raw["diagnostics_history_limit"]
        if not _is_strict_int(val) or not (MIN_DIAG_HISTORY_LIMIT <= val <= MAX_DIAG_HISTORY_LIMIT):
            raise ValueError(
                f"'diagnostics_history_limit' doit être un entier entre "
                f"{MIN_DIAG_HISTORY_LIMIT} et {MAX_DIAG_HISTORY_LIMIT}."
            )
        cleaned["diagnostics_history_limit"] = val

    return cleaned


def _atomic_write_json(path: Path, data: dict[str, Any], mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        payload = json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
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


def _resolve_read_path(path: Path | None = None) -> Path:
    if path is not None:
        return Path(path)
    if DEFAULT_ADMIN_SETTINGS_PATH.is_file():
        return DEFAULT_ADMIN_SETTINGS_PATH
    if FALLBACK_ADMIN_SETTINGS_PATH.is_file():
        return FALLBACK_ADMIN_SETTINGS_PATH
    return DEFAULT_ADMIN_SETTINGS_PATH


def _resolve_write_path(path: Path | None = None) -> Path:
    if path is not None:
        return Path(path)
    parent = DEFAULT_ADMIN_SETTINGS_PATH.parent
    try:
        if parent.is_dir() and os.access(parent, os.W_OK):
            return DEFAULT_ADMIN_SETTINGS_PATH
        if not parent.exists() and os.access(parent.parent, os.W_OK):
            parent.mkdir(parents=True, exist_ok=True)
            return DEFAULT_ADMIN_SETTINGS_PATH
    except OSError:
        pass
    FALLBACK_ADMIN_SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    return FALLBACK_ADMIN_SETTINGS_PATH


def load_admin_settings(path: Path | None = None) -> dict[str, Any]:
    """Charge les paramètres en fusionnant avec les défauts (préserve les champs existants)."""
    target = _resolve_read_path(path)
    merged = default_admin_settings()
    if target.is_file() and not target.is_symlink():
        raw = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            merged.update(raw)
    merged["schema_version"] = int(merged.get("schema_version") or SCHEMA_VERSION)
    try:
        merged["cleaning_profile"] = normalize_profile(str(merged.get("cleaning_profile") or ""))
    except ValueError:
        merged["cleaning_profile"] = DEFAULT_PROFILE
    return merged


def save_admin_settings_patch(
    patch: dict[str, Any],
    *,
    actor_uid: int | None = None,
    path: Path | None = None,
) -> dict[str, Any]:
    """Valide et applique un patch partiel sans écraser les autres clés existantes."""
    validated = validate_admin_settings_update(patch)
    target = _resolve_write_path(path)

    existing: dict[str, Any] = default_admin_settings()
    if target.is_file() and not target.is_symlink():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                # Préserve toutes les clés existantes, y compris futures/personnalisées
                existing.update(loaded)
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Configuration existante illisible ({target.name}) : {exc}") from exc

    existing.update(validated)
    existing["schema_version"] = max(SCHEMA_VERSION, int(existing.get("schema_version") or SCHEMA_VERSION))
    existing["updated_at"] = datetime.now(timezone.utc).isoformat()
    existing["updated_by_uid"] = actor_uid
    _atomic_write_json(target, existing, mode=0o640)
    return existing


def settings_constraints() -> dict[str, Any]:
    """Retourne les bornes valides pour l'interface d'administration."""
    return {
        "valid_profiles": list(VALID_PROFILES),
        "default_profile": DEFAULT_PROFILE,
        "retention_days": {"min": MIN_RETENTION_DAYS, "max": MAX_RETENTION_DAYS},
        "min_keep_healthy": {"min": MIN_KEEP_HEALTHY_MIN, "max": MIN_KEEP_HEALTHY_MAX},
        "max_total_mb": {"min": MIN_MAX_TOTAL_MB, "max": MAX_MAX_TOTAL_MB},
        "diagnostics_history_limit": {"min": MIN_DIAG_HISTORY_LIMIT, "max": MAX_DIAG_HISTORY_LIMIT},
    }
