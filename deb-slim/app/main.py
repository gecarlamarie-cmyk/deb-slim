"""Serveur web FastAPI + Jinja2 pour deb-slim (http://localhost:8000).

Garanties de sécurité intégrées :
- Refuse de démarrer si /etc/debian_version ne correspond pas à Debian 13 (trixie).
- Validation anti-path-traversal stricte sur /api/scan (bloque ../, /etc/passwd, etc.).
- Protection CSRF via en-tête obligatoire `X-Requested-With: deb-slim` sur POST/PUT/PATCH/DELETE.
- Limitation de débit en mémoire (10 requêtes POST/min par IP, configurable).
- Validation YAML stricte avant toute sauvegarde dans /etc/deb-slim/rules.yaml.
"""

from __future__ import annotations

import os
import tempfile
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from deb_slim.executor import run_rules
from deb_slim.logger import load_history
from deb_slim.meta_detector import (
    detect_meta_packages,
    detect_meta_packages_with_versions,
    get_blocked_apt_rules,
)
from deb_slim.os_check import UnsupportedOSError, assert_debian_trixie
from deb_slim.restore import restore_from_snapshot
from deb_slim.rules_engine import (
    DEFAULT_PROTECTED_PACKAGES,
    DEFAULT_PROTECTED_PATHS,
    build_rules_list,
    get_cleanable_patterns,
    get_gnome_minimal_config,
    load_rules_config,
)
from deb_slim.snapshot import list_snapshots, get_latest_snapshot
from deb_slim.version import VERSION, resolve_rules_path, rules_checksum
from scanner.disk_scanner import get_disk_usage, scan_directory, top_home_directories

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = Path("/usr/share/deb-slim/templates")
if not TEMPLATES_DIR.is_dir():
    TEMPLATES_DIR = BASE_DIR / "templates"

STATIC_DIR = Path("/usr/share/deb-slim/static")
if not STATIC_DIR.is_dir():
    STATIC_DIR = BASE_DIR / "static"

ALLOWED_SCAN_ROOTS: tuple[Path, ...] = (
    Path("/home"),
    Path("/usr"),
    Path("/var"),
    Path("/opt"),
)

CSRF_HEADER_NAME = "x-requested-with"
CSRF_HEADER_VALUE = "deb-slim"
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

RATE_LIMIT_MAX_REQUESTS = int(os.environ.get("DEB_SLIM_RATE_LIMIT", "10"))
RATE_LIMIT_WINDOW_SECONDS = 60.0

_rate_buckets: dict[str, deque[float]] = defaultdict(deque)
_rate_lock = threading.Lock()


class ApplyRequest(BaseModel):
    selected_ids: list[str] = Field(default_factory=list)
    dry_run: bool = True


class ScanRequest(BaseModel):
    path: str = "/home"
    max_depth: int = 3
    prefer_ncdu: bool = True


class RawRulesRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=250_000)


class RestoreRequest(BaseModel):
    snapshot: str | None = None  # timestamp du snapshot, None = plus récent
    dry_run: bool = True


def reset_rate_limiter() -> None:
    """Réinitialise les compteurs de limitation de débit (utile pour les tests)."""
    with _rate_lock:
        _rate_buckets.clear()


def check_rate_limit(client_ip: str, now: float | None = None) -> tuple[bool, int]:
    """Vérifie si une IP peut exécuter une requête mutante (fenêtre glissante 60s)."""
    current = now if now is not None else time.monotonic()
    cutoff = current - RATE_LIMIT_WINDOW_SECONDS
    with _rate_lock:
        bucket = _rate_buckets[client_ip]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (current - bucket[0])) + 1)
            return False, retry_after
        bucket.append(current)
        return True, 0


def validate_scan_path(raw_path: str) -> Path:
    """Valide un chemin utilisateur contre le path traversal et hors-périmètre.

    Autorise exactement `/` ou tout sous-dossier strict de /home, /usr, /var, /opt.
    Refuse explicitement tout octet nul, composant `..`, ou chemin sensible (/etc, /root, /proc).
    """
    cleaned = raw_path.strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError("Chemin vide ou invalide.")

    raw_parts = cleaned.replace("\\", "/").split("/")
    if ".." in raw_parts:
        raise ValueError("Sécurité : la traversée de répertoire ('..') est interdite.")

    candidate = Path(cleaned)
    if not candidate.is_absolute():
        raise ValueError("Le chemin à scanner doit être absolu (ex: /home).")

    resolved = candidate.resolve()
    if resolved == Path("/"):
        return resolved

    for root in ALLOWED_SCAN_ROOTS:
        if resolved == root or resolved.is_relative_to(root):
            return resolved

    allowed_display = ", ".join(str(r) for r in ALLOWED_SCAN_ROOTS)
    raise ValueError(f"Chemin non autorisé : {resolved} (racines autorisées : /, {allowed_display})")


def validate_rules_yaml_content(content: str) -> dict[str, Any]:
    """Valide que le texte YAML est syntaxiquement sain et contient les garde-fous."""
    if not content.strip():
        raise ValueError("Le fichier rules.yaml ne peut pas être vide.")
    if yaml is None:
        raise RuntimeError(
            "PyYAML n'est pas installé. Exécutez `pip install -r requirements.txt`."
        )
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ValueError(f"YAML invalide : {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Structure YAML invalide : un dictionnaire racine est attendu.")

    for required_key in ("protected_paths", "protected_packages"):
        value = data.get(required_key)
        if not isinstance(value, list) or len(value) == 0:
            raise ValueError(
                f"Section obligatoire '{required_key}' manquante ou vide dans rules.yaml."
            )
    return data


def atomic_write_rules(rules_path: Path, content: str) -> str:
    """Écrit rules.yaml de manière atomique et retourne son nouveau SHA256."""
    rules_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=str(rules_path.parent),
        prefix=".rules_",
        suffix=".tmp",
        delete=False,
    ) as tmp:
        tmp.write(content)
        tmp_path = Path(tmp.name)
    os.replace(tmp_path, rules_path)
    return rules_checksum(rules_path)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        os_version = assert_debian_trixie()
    except UnsupportedOSError as exc:
        raise RuntimeError(str(exc)) from exc
    _app.state.os_version = os_version
    _app.state.rules_path = resolve_rules_path()
    yield


app = FastAPI(
    title="deb-slim",
    version=VERSION,
    description="Nettoyage automatisé et sécurisé pour Debian 13 (trixie) + GNOME",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    """Applique la protection CSRF (header custom) et le rate limiting sur /api/*."""
    path = request.url.path
    if path.startswith("/api/") and request.method in MUTATING_METHODS:
        # 1. Protection CSRF par en-tête personnalisé obligatoire
        header_val = request.headers.get(CSRF_HEADER_NAME, "").strip().lower()
        if header_val != CSRF_HEADER_VALUE:
            return JSONResponse(
                status_code=403,
                content={
                    "detail": (
                        "Protection CSRF : en-tête 'X-Requested-With: deb-slim' requis."
                    )
                },
            )

        # 2. Limitation de débit (10 requêtes/minute/IP par défaut)
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = check_rate_limit(client_ip)
        if not allowed:
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(retry_after)},
                content={
                    "detail": (
                        f"Trop de requêtes ({RATE_LIMIT_MAX_REQUESTS}/min max). "
                        f"Réessayez dans {retry_after}s."
                    )
                },
            )

    return await call_next(request)


if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    rules_path = resolve_rules_path()
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "version": VERSION,
            "os_version": getattr(request.app.state, "os_version", "Debian 13 (trixie)"),
            "rules_path": str(rules_path),
            "rules_sha256": rules_checksum(rules_path)[:16],
        },
    )


@app.get("/api/dashboard")
async def api_dashboard() -> dict[str, Any]:
    config = load_rules_config()
    protected_paths = list(config.get("protected_paths") or DEFAULT_PROTECTED_PATHS)
    home_scan = top_home_directories(
        "/home",
        limit=10,
        protected_paths=protected_paths,
        cleanable_patterns=get_cleanable_patterns(config),
        include_summary=True,
    )
    if not isinstance(home_scan, dict):
        raise RuntimeError("Le scanner n'a pas retourné son résumé de volumes.")
    home_totals = {
        key: home_scan[key]
        for key in (
            "total_bytes",
            "cleanable_bytes",
            "protected_bytes",
            "neutral_bytes",
            "total_human",
            "cleanable_human",
            "protected_human",
            "neutral_human",
        )
    }
    meta_installed = detect_meta_packages()
    gnome_minimal_cfg = get_gnome_minimal_config(config)
    return {
        "version": VERSION,
        "rules_path": str(resolve_rules_path()),
        "rules_sha256": rules_checksum(),
        "disk": get_disk_usage("/"),
        "top_home": home_scan["directories"],
        "home_totals": home_totals,
        "home_summary": (
            f"Sur les dossiers du Top 10 (sans recompter les sous-dossiers) : "
            f"{home_totals['cleanable_human']} récupérables parmi les cibles présentes "
            f"selon les règles actuelles, "
            f"{home_totals['protected_human']} protégés et "
            f"{home_totals['neutral_human']} à analyser. Aucun nettoyage n'est lancé ici."
        ),
        "meta_packages_detected": meta_installed,
        "gnome_minimal_enabled": gnome_minimal_cfg["enabled"],
        "has_gnome_meta": any(
            m in {"gnome", "gnome-core", "task-gnome-desktop", "task-desktop"}
            for m in meta_installed
        ),
    }


@app.post("/api/scan")
async def api_scan(payload: ScanRequest) -> dict[str, Any]:
    try:
        target = validate_scan_path(payload.path)
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    if not target.exists():
        raise HTTPException(status_code=404, detail=f"Chemin introuvable : {target}")
    return scan_directory(
        target_path=target,
        max_depth=max(1, min(payload.max_depth, 5)),
        prefer_ncdu=payload.prefer_ncdu,
    )


@app.get("/api/rules")
async def api_rules() -> dict[str, Any]:
    rules_path = resolve_rules_path()
    config = load_rules_config(rules_path)
    rules = build_rules_list(config)
    gnome_minimal_cfg = get_gnome_minimal_config(config)
    meta_installed = detect_meta_packages()
    return {
        "rules_path": str(rules_path),
        "rules_sha256": rules_checksum(rules_path),
        "protected_paths": list(config.get("protected_paths") or DEFAULT_PROTECTED_PATHS),
        "protected_packages": list(config.get("protected_packages") or DEFAULT_PROTECTED_PACKAGES),
        "gnome_minimal": gnome_minimal_cfg,
        "meta_packages_detected": meta_installed,
        "rules": [rule.to_dict() for rule in rules],
    }


@app.get("/api/rules/raw")
async def api_rules_raw_get() -> dict[str, Any]:
    rules_path = resolve_rules_path()
    if not rules_path.is_file():
        raise HTTPException(status_code=404, detail=f"Fichier introuvable : {rules_path}")
    content = rules_path.read_text(encoding="utf-8")
    return {
        "rules_path": str(rules_path),
        "sha256": rules_checksum(rules_path),
        "content": content,
    }


@app.post("/api/rules/raw")
async def api_rules_raw_save(payload: RawRulesRequest) -> dict[str, Any]:
    try:
        validate_rules_yaml_content(payload.content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    rules_path = resolve_rules_path()
    try:
        new_sha = atomic_write_rules(rules_path, payload.content)
    except OSError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Impossible d'enregistrer {rules_path} : {exc}",
        ) from exc

    return {"saved": True, "rules_path": str(rules_path), "sha256": new_sha}


@app.post("/api/apply")
async def api_apply(payload: ApplyRequest) -> dict[str, Any]:
    config = load_rules_config()
    rules = build_rules_list(config)
    protected_paths = list(config.get("protected_paths") or DEFAULT_PROTECTED_PATHS)
    protected_packages = list(config.get("protected_packages") or DEFAULT_PROTECTED_PACKAGES)
    return run_rules(
        rules=rules,
        selected_ids=set(payload.selected_ids),
        dry_run=payload.dry_run,
        protected_paths=protected_paths,
        protected_packages=protected_packages,
    )


@app.get("/api/history")
async def api_history() -> dict[str, Any]:
    return {"entries": load_history(limit=50)}


@app.get("/api/meta-packages")
async def api_meta_packages() -> dict[str, Any]:
    """Détecte les méta-paquets installés et les règles apt bloquées."""
    config = load_rules_config()
    meta_installed = detect_meta_packages()
    meta_with_versions = detect_meta_packages_with_versions()
    gnome_minimal_cfg = get_gnome_minimal_config(config)

    # Rules apt bloquées
    apt_cfg = config.get("apt_packages") or {}
    apt_targets = [
        str(e.get("name", "")).strip()
        for e in (apt_cfg.get("packages") or [])
        if e.get("name")
    ]
    blocked_rules = get_blocked_apt_rules(apt_targets, meta_installed) if meta_installed else {}

    return {
        "installed": meta_installed,
        "installed_with_versions": meta_with_versions,
        "gnome_minimal_enabled": gnome_minimal_cfg["enabled"],
        "gnome_minimal_config": gnome_minimal_cfg,
        "blocked_rules": [
            {"package": pkg, "blocked_by": meta}
            for pkg, meta in blocked_rules.items()
        ],
        "has_gnome_meta": any(
            m in {"gnome", "gnome-core", "task-gnome-desktop", "task-desktop"}
            for m in meta_installed
        ),
    }


@app.get("/api/snapshots")
async def api_snapshots() -> dict[str, Any]:
    """Liste tous les snapshots disponibles."""
    snapshots = list_snapshots()
    latest = get_latest_snapshot()
    return {
        "snapshots": snapshots,
        "count": len(snapshots),
        "latest": latest["timestamp"] if latest else None,
        "snapshot_dir": "/var/backups/deb-slim",
    }


@app.post("/api/restore")
async def api_restore(payload: RestoreRequest) -> dict[str, Any]:
    """Restaure le système à partir d'un snapshot."""
    result = restore_from_snapshot(
        timestamp=payload.snapshot,
        dry_run=payload.dry_run,
    )
    return result
