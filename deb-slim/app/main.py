"""Serveur web FastAPI + Jinja2 non privilégié pour deb-slim (http://127.0.0.1:8000).

Architecture L1.3 :
- Aucun accès root direct : n'importe ni executor, ni restore, ni snapshot, ni disk_scanner,
  ni rules_engine, ni meta_detector, ni logger, ni subprocess, ni PyYAML.
- Toutes les opérations système passent exclusivement par le socket Unix IPC de deb-slim-worker.
- Authentification locale obligatoire (jeton admin vérifié par empreinte scrypt, cookie HttpOnly
  + SameSite=Strict, jeton CSRF unique par session, vérification Origin).
- Édition de rules.yaml désactivée côté web (lecture seule ; modification via sudo uniquement).
- Opérations réelles (apply / restore) protégées par plan_token à usage unique + confirmation explicite.
- En-têtes de sécurité HTTP (CSP, nosniff, DENY, no-referrer, no-store sur /api/*) et rate limiting borné.
"""

from __future__ import annotations

import asyncio
import os
import re
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from app.auth import (
    SESSION_COOKIE_NAME,
    AuthVerifier,
    SessionInfo,
    SessionStore,
)
from deb_slim.ipc_client import DebSlimIPCClient
from deb_slim.ipc_protocol import (
    DEFAULT_SOCKET_PATH,
    DIAGNOSTIC_CATEGORIES,
    ERR_EXECUTION_FAILED,
    ERR_INTERNAL,
    ERR_INVALID_FRAME,
    ERR_INVALID_JSON,
    ERR_INVALID_PARAMS,
    ERR_INVALID_PLAN_TOKEN,
    ERR_NOT_FOUND,
    ERR_OS_UNSUPPORTED,
    ERR_PAYLOAD_TOO_LARGE,
    ERR_RATE_LIMITED,
    ERR_REPLAY_DETECTED,
    ERR_RULES_CHANGED,
    ERR_SCHEMA_VERSION,
    ERR_SNAPSHOT_FAILED,
    ERR_TIMEOUT,
    ERR_UNAUTHORIZED_PEER,
    ERR_UNKNOWN_OPERATION,
    ERR_WORKER_BUSY,
    MAX_DIAGNOSTICS_HISTORY_LIMIT,
    IPCError,
    validate_ipc_scan_path,
)
from deb_slim.version import VERSION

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

CSRF_HEADER_NAME = "x-csrf-token"
LEGACY_CSRF_HEADER_NAME = "x-requested-with"
LEGACY_CSRF_HEADER_VALUE = "deb-slim"
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

RATE_LIMIT_MAX_REQUESTS = int(os.environ.get("DEB_SLIM_RATE_LIMIT", "10"))
LOGIN_RATE_LIMIT_MAX_REQUESTS = int(os.environ.get("DEB_SLIM_LOGIN_RATE_LIMIT", "5"))
RATE_LIMIT_WINDOW_SECONDS = 60.0
_MAX_RATE_BUCKETS = 2048

_IPC_HTTP_STATUS: dict[str, int] = {
    ERR_SCHEMA_VERSION: 502,
    ERR_INVALID_FRAME: 502,
    ERR_PAYLOAD_TOO_LARGE: 413,
    ERR_INVALID_JSON: 400,
    ERR_UNKNOWN_OPERATION: 403,
    ERR_INVALID_PARAMS: 400,
    ERR_UNAUTHORIZED_PEER: 403,
    ERR_REPLAY_DETECTED: 409,
    ERR_INVALID_PLAN_TOKEN: 409,
    ERR_RULES_CHANGED: 409,
    ERR_OS_UNSUPPORTED: 403,
    ERR_SNAPSHOT_FAILED: 500,
    ERR_WORKER_BUSY: 409,
    ERR_RATE_LIMITED: 429,
    ERR_EXECUTION_FAILED: 500,
    ERR_TIMEOUT: 504,
    ERR_NOT_FOUND: 404,
    ERR_INTERNAL: 500,
}

_DIAG_CHECK_ID_RE = re.compile(r"^([a-z]+)\.[a-z0-9_]{1,64}$")

_rate_buckets: dict[str, deque[float]] = {}
_rate_lock = threading.Lock()

auth_verifier = AuthVerifier()
session_store = SessionStore()


class LoginRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=256)


class ApplyRequest(BaseModel):
    selected_ids: list[str] = Field(default_factory=list)
    dry_run: bool = True
    plan_token: str | None = None
    confirm_irreversible: bool = False


class AdminSettingsUpdateRequest(BaseModel):
    cleaning_profile: str | None = None
    retention_days: int | None = None
    min_keep_healthy: int | None = None
    max_total_mb: int | None = None
    diagnostics_history_limit: int | None = None


class MaintenanceTaskToggleRequest(BaseModel):
    task_id: str = Field(..., min_length=2, max_length=64)
    enabled: bool = False
    confirm: bool = False


class ScanRequest(BaseModel):
    path: str = "/home"
    max_depth: int = 3
    prefer_ncdu: bool = True


class RawRulesRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=250_000)


class RestoreRequest(BaseModel):
    snapshot: str | None = None
    dry_run: bool = True
    plan_token: str | None = None
    confirm_irreversible: bool = False


def get_worker_socket_path() -> Path:
    raw = os.environ.get("DEB_SLIM_WORKER_SOCKET", "").strip()
    return Path(raw) if raw else DEFAULT_SOCKET_PATH


def make_ipc_client(request: Request | None = None, session: SessionInfo | None = None) -> DebSlimIPCClient:
    remote_addr = request.client.host if (request is not None and request.client) else ""
    actor = {
        "channel": "web",
        "session_ref": session.session_ref if session is not None else "",
        "remote_addr": remote_addr[:64],
    }
    return DebSlimIPCClient(get_worker_socket_path(), actor=actor)


def ipc_error_to_http(err: IPCError) -> HTTPException:
    if err.code == ERR_INVALID_FRAME and err.retryable:
        return HTTPException(
            status_code=503,
            detail="Service privilégié deb-slim-worker indisponible. Vérifiez deb-slim-worker.socket.",
        )
    status = _IPC_HTTP_STATUS.get(err.code, 500)
    return HTTPException(status_code=status, detail=err.message)


def reset_rate_limiter() -> None:
    """Réinitialise les compteurs de limitation de débit (utile pour les tests)."""
    with _rate_lock:
        _rate_buckets.clear()


def check_rate_limit(
    key: str,
    *,
    limit: int | None = None,
    now: float | None = None,
) -> tuple[bool, int]:
    """Vérifie une fenêtre glissante de 60 s avec purge bornée des buckets expirés."""
    max_requests = RATE_LIMIT_MAX_REQUESTS if limit is None else limit
    current = now if now is not None else time.monotonic()
    cutoff = current - RATE_LIMIT_WINDOW_SECONDS
    with _rate_lock:
        stale = [k for k, dq in _rate_buckets.items() if not dq or dq[-1] <= cutoff]
        for k in stale:
            del _rate_buckets[k]
        if key not in _rate_buckets and len(_rate_buckets) >= _MAX_RATE_BUCKETS:
            return False, 10
        bucket = _rate_buckets.setdefault(key, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= max_requests:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (current - bucket[0])) + 1)
            return False, retry_after
        bucket.append(current)
        return True, 0


def validate_scan_path(raw_path: str) -> Path:
    """Valide strictement un chemin de scan (interdit `/`, `/etc`, `/root`, `..`, symlinks sortants)."""
    try:
        return validate_ipc_scan_path(raw_path)
    except IPCError as exc:
        raise ValueError(exc.message) from exc


def _is_same_origin(request: Request) -> bool:
    """Vérifie que l'en-tête Origin (s'il est présent) correspond au Host de la requête."""
    origin = request.headers.get("origin")
    if not origin:
        return True
    host = (request.headers.get("host") or "").strip().lower()
    if not host:
        return False
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https"):
        return False
    return parsed.netloc.strip().lower() == host


def _should_set_secure_cookie(request: Request) -> bool:
    if os.environ.get("DEB_SLIM_COOKIE_SECURE", "").strip() == "1":
        return True
    proto = request.headers.get("x-forwarded-proto", "").strip().lower()
    return proto == "https" or request.url.scheme == "https"


def _get_session_from_request(request: Request) -> SessionInfo | None:
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    return session_store.get(sid)


def _require_session(request: Request) -> SessionInfo:
    session = _get_session_from_request(request)
    if session is None:
        raise HTTPException(
            status_code=401,
            detail="Authentification requise. Connectez-vous avec le jeton d'administration local.",
        )
    return session


async def _ipc_call(
    request: Request | None,
    session: SessionInfo,
    fn_name: str,
    *args: Any,
    **kwargs: Any,
) -> Any:
    client = make_ipc_client(request, session)
    method = getattr(client, fn_name)
    try:
        return await asyncio.to_thread(method, *args, **kwargs)
    except IPCError as exc:
        raise ipc_error_to_http(exc) from exc


def _apply_security_headers(response, path: str) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _app.state.worker_socket = str(get_worker_socket_path())
    _app.state.os_version = "Debian 13 (trixie)"
    try:
        pong = await asyncio.to_thread(make_ipc_client().ping)
        if isinstance(pong, dict) and pong.get("os_detail"):
            _app.state.os_version = str(pong["os_detail"])
        _app.state.worker_available = True
    except IPCError:
        _app.state.worker_available = False
    yield


app = FastAPI(
    title="deb-slim",
    version=VERSION,
    description="Interface web non privilégiée pour Debian 13 (trixie) + GNOME (via worker IPC)",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    """Applique les en-têtes de sécurité, le rate limiting, la vérification Origin et le CSRF."""
    path = request.url.path
    method = request.method.upper()

    if path.startswith("/api/") and method in MUTATING_METHODS:
        if not _is_same_origin(request):
            resp = JSONResponse(
                status_code=403,
                content={"detail": "Origine de requête non autorisée."},
            )
            _apply_security_headers(resp, path)
            return resp

        client_ip = request.client.host if request.client else "unknown"
        if path == "/api/auth/login":
            allowed, retry_after = check_rate_limit(
                f"login:{client_ip}",
                limit=LOGIN_RATE_LIMIT_MAX_REQUESTS,
            )
            if not allowed:
                resp = JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                    content={
                        "detail": (
                            f"Trop de tentatives de connexion ({LOGIN_RATE_LIMIT_MAX_REQUESTS}/min max). "
                            f"Réessayez dans {retry_after}s."
                        )
                    },
                )
                _apply_security_headers(resp, path)
                return resp
            # Sur /api/auth/login, on exige l'en-tête personnalisé anti-CSRF.
            legacy = request.headers.get(LEGACY_CSRF_HEADER_NAME, "").strip().lower()
            if legacy != LEGACY_CSRF_HEADER_VALUE:
                resp = JSONResponse(
                    status_code=403,
                    content={"detail": "Protection CSRF : en-tête 'X-Requested-With: deb-slim' requis."},
                )
                _apply_security_headers(resp, path)
                return resp
        else:
            session = _get_session_from_request(request)
            if session is None:
                resp = JSONResponse(
                    status_code=401,
                    content={"detail": "Authentification requise."},
                )
                _apply_security_headers(resp, path)
                return resp

            csrf_val = request.headers.get(CSRF_HEADER_NAME)
            if not session_store.verify_csrf(session, csrf_val):
                resp = JSONResponse(
                    status_code=403,
                    content={"detail": "Protection CSRF : jeton 'X-CSRF-Token' manquant ou invalide."},
                )
                _apply_security_headers(resp, path)
                return resp

            allowed, retry_after = check_rate_limit(f"mut:{client_ip}:{session.session_ref}")
            if not allowed:
                resp = JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                    content={
                        "detail": (
                            f"Trop de requêtes ({RATE_LIMIT_MAX_REQUESTS}/min max). "
                            f"Réessayez dans {retry_after}s."
                        )
                    },
                )
                _apply_security_headers(resp, path)
                return resp

    response = await call_next(request)
    _apply_security_headers(response, path)
    return response


if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "version": VERSION,
            "os_version": getattr(request.app.state, "os_version", "Debian 13 (trixie)"),
            "rules_path": "/etc/deb-slim/rules.yaml",
            "rules_sha256": "—",
        },
    )


@app.get("/api/health")
async def api_health() -> dict[str, Any]:
    """Vérification de disponibilité minimale sans données sensibles."""
    return {"status": "ok", "version": VERSION}


@app.get("/api/auth/status")
async def api_auth_status(request: Request) -> dict[str, Any]:
    session = _get_session_from_request(request)
    return {
        "authenticated": session is not None,
        "auth_configured": auth_verifier.is_configured(),
        "csrf_token": session.csrf_token if session is not None else None,
        "expires_at": int(session.expires_at) if session is not None else None,
    }


@app.post("/api/auth/login")
async def api_auth_login(payload: LoginRequest, request: Request) -> JSONResponse:
    if not auth_verifier.is_configured():
        raise HTTPException(
            status_code=503,
            detail=(
                "Authentification non configurée : /etc/deb-slim/web-auth.hash est absent. "
                "Contactez l'administrateur local."
            ),
        )
    if not auth_verifier.verify(payload.token):
        raise HTTPException(status_code=401, detail="Jeton d'administration invalide.")

    old_sid = request.cookies.get(SESSION_COOKIE_NAME)
    if old_sid:
        session_store.revoke(old_sid)

    session = session_store.create()
    resp = JSONResponse(
        status_code=200,
        content={
            "authenticated": True,
            "csrf_token": session.csrf_token,
            "expires_at": int(session.expires_at),
        },
    )
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session.session_id,
        max_age=3600,
        httponly=True,
        samesite="strict",
        secure=_should_set_secure_cookie(request),
        path="/",
    )
    return resp


@app.post("/api/auth/logout")
async def api_auth_logout(request: Request) -> JSONResponse:
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    if sid:
        session_store.revoke(sid)
    resp = JSONResponse(status_code=200, content={"authenticated": False})
    resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return resp


@app.get("/api/config/status")
async def api_config_status(request: Request) -> dict[str, Any]:
    session = _require_session(request)
    worker_status: dict[str, Any]
    try:
        worker_status = await _ipc_call(request, session, "ping")
        available = True
    except HTTPException as exc:
        if exc.status_code != 503:
            raise
        worker_status = {"error": exc.detail}
        available = False
    return {
        "rules_read_only": True,
        "rules_edit_hint": "Modifiez /etc/deb-slim/rules.yaml via sudo sur la VM, puis rechargez la page.",
        "worker_available": available,
        "worker": worker_status,
    }


@app.get("/api/dashboard")
async def api_dashboard(request: Request) -> dict[str, Any]:
    session = _require_session(request)
    disk = await _ipc_call(request, session, "disk_usage")
    home_scan = await _ipc_call(request, session, "top_home", limit=10)
    rules_data = await _ipc_call(request, session, "list_rules")
    meta_data = await _ipc_call(request, session, "meta_packages_status")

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
    meta_installed = list(meta_data.get("installed") or [])
    return {
        "version": VERSION,
        "rules_path": rules_data.get("rules_path", "/etc/deb-slim/rules.yaml"),
        "rules_sha256": rules_data.get("rules_sha256", ""),
        "disk": disk,
        "top_home": home_scan.get("directories", []),
        "home_totals": home_totals,
        "home_summary": (
            f"Sur les dossiers du Top 10 (sans recompter les sous-dossiers) : "
            f"{home_totals['cleanable_human']} récupérables parmi les cibles présentes "
            f"selon les règles actuelles, "
            f"{home_totals['protected_human']} protégés et "
            f"{home_totals['neutral_human']} à analyser. Aucun nettoyage n'est lancé ici."
        ),
        "meta_packages_detected": meta_installed,
        "gnome_minimal_enabled": bool(meta_data.get("gnome_minimal_enabled", False)),
        "has_gnome_meta": any(
            m in {"gnome", "gnome-core", "task-gnome-desktop", "task-desktop"}
            for m in meta_installed
        ),
    }


@app.post("/api/scan")
async def api_scan(payload: ScanRequest, request: Request) -> dict[str, Any]:
    session = _require_session(request)
    try:
        target = validate_scan_path(payload.path)
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    max_depth = max(1, min(int(payload.max_depth), 4))
    return await _ipc_call(
        request,
        session,
        "scan",
        path=str(target),
        max_depth=max_depth,
        prefer_ncdu=bool(payload.prefer_ncdu),
    )


@app.get("/api/rules")
async def api_rules(request: Request) -> dict[str, Any]:
    session = _require_session(request)
    rules_data = await _ipc_call(request, session, "list_rules")
    meta_data = await _ipc_call(request, session, "meta_packages_status")
    return {
        **rules_data,
        "read_only": True,
        "meta_packages_detected": list(meta_data.get("installed") or []),
    }


@app.get("/api/rules/raw")
async def api_rules_raw_get(request: Request) -> dict[str, Any]:
    session = _require_session(request)
    raw = await _ipc_call(request, session, "get_rules_raw")
    return {
        **raw,
        "read_only": True,
    }


@app.post("/api/rules/raw")
async def api_rules_raw_save(payload: RawRulesRequest, request: Request) -> dict[str, Any]:
    _require_session(request)
    _ = payload
    raise HTTPException(
        status_code=403,
        detail=(
            "L'édition de rules.yaml est désactivée dans l'interface web. "
            "Modifiez /etc/deb-slim/rules.yaml en tant qu'administrateur (sudo)."
        ),
    )


@app.post("/api/apply")
async def api_apply(payload: ApplyRequest, request: Request) -> Any:
    session = _require_session(request)
    if payload.dry_run:
        if not payload.selected_ids:
            raise HTTPException(status_code=400, detail="Sélectionnez au moins une règle à simuler.")
        sim = await _ipc_call(request, session, "dry_run_apply", payload.selected_ids)
        report = dict(sim.get("report") or {})
        report["plan_token"] = sim.get("plan_token")
        report["expires_at"] = sim.get("expires_at")
        report["rules_sha256"] = sim.get("rules_sha256")
        return report

    if not payload.plan_token or payload.confirm_irreversible is not True:
        raise HTTPException(
            status_code=400,
            detail=(
                "Exécution réelle refusée : un dry-run préalable (plan_token) "
                "et une confirmation explicite (confirm_irreversible=true) sont obligatoires."
            ),
        )
    started = await _ipc_call(
        request,
        session,
        "execute_apply",
        payload.plan_token,
        confirm_irreversible=True,
    )
    return JSONResponse(status_code=202, content=started)


@app.get("/api/jobs/{job_id}")
async def api_job_status(job_id: str, request: Request) -> dict[str, Any]:
    session = _require_session(request)
    return await _ipc_call(request, session, "job_status", job_id)


@app.get("/api/history")
async def api_history(
    request: Request,
    limit: int = 50,
    mode: str = "",
    search: str = "",
) -> dict[str, Any]:
    session = _require_session(request)
    clamped = max(1, min(int(limit), 200))
    kwargs: dict[str, Any] = {"limit": clamped}
    if mode.strip():
        kwargs["mode"] = mode.strip().upper()
    if search.strip():
        kwargs["search"] = search.strip()[:64]
    return await _ipc_call(request, session, "list_history", **kwargs)


@app.get("/api/meta-packages")
async def api_meta_packages(request: Request) -> dict[str, Any]:
    session = _require_session(request)
    meta_data = await _ipc_call(request, session, "meta_packages_status")
    installed = list(meta_data.get("installed") or [])
    return {
        **meta_data,
        "has_gnome_meta": any(
            m in {"gnome", "gnome-core", "task-gnome-desktop", "task-desktop"}
            for m in installed
        ),
    }


@app.get("/api/snapshots")
async def api_snapshots(request: Request) -> dict[str, Any]:
    session = _require_session(request)
    return await _ipc_call(request, session, "list_snapshots")


@app.post("/api/restore")
async def api_restore(payload: RestoreRequest, request: Request) -> Any:
    session = _require_session(request)
    if payload.dry_run:
        # L'interface web n'autorise jamais allow_expired=True (réservé à root en CLI).
        sim = await _ipc_call(
            request,
            session,
            "dry_run_restore",
            timestamp=payload.snapshot,
            allow_expired=False,
        )
        report = dict(sim.get("report") or {})
        report["plan_token"] = sim.get("plan_token")
        report["expires_at"] = sim.get("expires_at")
        report["rules_sha256"] = sim.get("rules_sha256")
        return report

    if not payload.plan_token or payload.confirm_irreversible is not True:
        raise HTTPException(
            status_code=400,
            detail=(
                "Restauration réelle refusée : une simulation préalable (plan_token) "
                "et une confirmation explicite (confirm_irreversible=true) sont obligatoires."
            ),
        )
    started = await _ipc_call(
        request,
        session,
        "execute_restore",
        payload.plan_token,
        confirm_irreversible=True,
    )
    return JSONResponse(status_code=202, content=started)


def _parse_diagnostic_categories_param(raw: str | None) -> list[str] | None:
    if raw is None:
        return None
    stripped = raw.strip()
    if not stripped:
        raise HTTPException(
            status_code=400,
            detail=f"Paramètre 'categories' vide. Valides : {', '.join(DIAGNOSTIC_CATEGORIES)}.",
        )
    selected: list[str] = []
    seen: set[str] = set()
    for part in stripped.split(","):
        cat = part.strip().lower()
        if not cat or cat not in DIAGNOSTIC_CATEGORIES:
            raise HTTPException(
                status_code=400,
                detail=f"Catégorie de diagnostic inconnue : '{part.strip()}'. Valides : {', '.join(DIAGNOSTIC_CATEGORIES)}.",
            )
        if cat not in seen:
            seen.add(cat)
            selected.append(cat)
    return selected


@app.get("/api/diagnostics")
async def api_diagnostics_all(
    request: Request,
    refresh: bool = False,
    categories: str | None = None,
) -> dict[str, Any]:
    """Exécute ou lit le cache du diagnostic système complet via deb-slim-worker (lecture seule)."""
    session = _require_session(request)
    selected = _parse_diagnostic_categories_param(categories)
    return await _ipc_call(
        request,
        session,
        "run_diagnostics",
        categories=selected,
        refresh=bool(refresh),
    )


@app.get("/api/diagnostics/history")
async def api_diagnostics_history(request: Request, limit: int = 20) -> dict[str, Any]:
    """Retourne l'historique compact des diagnostics précédents (sans secrets ni logs bruts)."""
    session = _require_session(request)
    clamped = max(1, min(int(limit), MAX_DIAGNOSTICS_HISTORY_LIMIT))
    return await _ipc_call(request, session, "list_diagnostics_history", limit=clamped)


async def api_diagnostics_by_category(
    category: str,
    request: Request,
    *,
    refresh: bool = False,
) -> dict[str, Any]:
    """Exécute ou lit le cache d'une catégorie de diagnostic précise via deb-slim-worker."""
    session = _require_session(request)
    cleaned = category.strip().lower()
    if cleaned not in DIAGNOSTIC_CATEGORIES:
        raise HTTPException(
            status_code=400,
            detail=f"Catégorie de diagnostic inconnue : '{category}'. Valides : {', '.join(DIAGNOSTIC_CATEGORIES)}.",
        )
    return await _ipc_call(
        request,
        session,
        "run_diagnostic_category",
        category=cleaned,
        refresh=bool(refresh),
    )


async def api_diagnostics_by_id(check_id: str, request: Request) -> dict[str, Any]:
    """Retourne le résultat d'un contrôle précis (ex: storage.disk_usage) via deb-slim-worker."""
    session = _require_session(request)
    cleaned = check_id.strip()
    match = _DIAG_CHECK_ID_RE.match(cleaned)
    if not match or match.group(1) not in DIAGNOSTIC_CATEGORIES:
        raise HTTPException(
            status_code=400,
            detail=f"Identifiant de diagnostic invalide : '{check_id}'. Format attendu : <catégorie>.<contrôle>.",
        )
    return await _ipc_call(request, session, "get_diagnostic_check", check_id=cleaned)


@app.get("/api/diagnostics/{target}")
async def api_diagnostics_item(
    target: str,
    request: Request,
    refresh: bool = False,
) -> dict[str, Any]:
    """Route unique résolvant `/api/diagnostics/{category}` ou `/api/diagnostics/{id}` sans ambiguïté."""
    cleaned = target.strip()
    if cleaned.lower() in DIAGNOSTIC_CATEGORIES:
        return await api_diagnostics_by_category(cleaned.lower(), request, refresh=refresh)
    if "." in cleaned:
        return await api_diagnostics_by_id(cleaned, request)
    session = _require_session(request)
    _ = session
    raise HTTPException(
        status_code=400,
        detail=(
            f"Cible de diagnostic invalide : '{target}'. "
            f"Utilisez une catégorie ({', '.join(DIAGNOSTIC_CATEGORIES)}) ou un identifiant (<catégorie>.<contrôle>)."
        ),
    )


@app.get("/api/overview")
async def api_overview(request: Request) -> dict[str, Any]:
    """Agrège la vue d'ensemble Dashboard 2.0 via deb-slim-worker (lecture seule, sans données inventées)."""
    session = _require_session(request)
    return await _ipc_call(request, session, "get_overview")


@app.get("/api/maintenance/status")
async def api_maintenance_status(request: Request) -> dict[str, Any]:
    """Retourne l'état des tâches planifiées L5.2 et des alertes actives L5.3 via IPC."""
    session = _require_session(request)
    return await _ipc_call(request, session, "get_maintenance_status")


@app.get("/api/maintenance/history")
async def api_maintenance_history(
    request: Request,
    limit: int = 50,
    task_id: str = "",
    status: str = "",
) -> dict[str, Any]:
    """Retourne l'historique borné et filtrable des exécutions planifiées et notifications locales via IPC."""
    session = _require_session(request)
    clamped = max(1, min(int(limit), 200))
    kwargs: dict[str, Any] = {"limit": clamped}
    if task_id.strip():
        kwargs["task_id"] = task_id.strip()
    if status.strip():
        kwargs["status"] = status.strip().upper()
    return await _ipc_call(request, session, "list_maintenance_history", **kwargs)


@app.get("/api/snapshots/providers")
async def api_snapshot_providers(request: Request) -> dict[str, Any]:
    """Retourne l'état des fournisseurs natifs Btrfs/LVM (séparés des snapshots dpkg) via IPC."""
    session = _require_session(request)
    return await _ipc_call(request, session, "get_snapshot_providers")


@app.get("/api/security/status")
async def api_security_status(request: Request) -> dict[str, Any]:
    """Retourne les protections immuables et le modèle de séparation web/worker via IPC."""
    session = _require_session(request)
    return await _ipc_call(request, session, "get_security_status")


@app.get("/api/admin/settings")
async def api_admin_settings_get(request: Request) -> dict[str, Any]:
    """Retourne le profil de nettoyage et la politique de rétention (lecture via IPC)."""
    session = _require_session(request)
    return await _ipc_call(request, session, "get_admin_settings")


@app.post("/api/admin/settings")
async def api_admin_settings_update(
    payload: AdminSettingsUpdateRequest,
    request: Request,
) -> dict[str, Any]:
    """Met à jour de façon validée le profil et la rétention (préserve les autres clés)."""
    session = _require_session(request)
    patch: dict[str, Any] = {}
    for key in (
        "cleaning_profile",
        "retention_days",
        "min_keep_healthy",
        "max_total_mb",
        "diagnostics_history_limit",
    ):
        val = getattr(payload, key, None)
        if val is not None:
            patch[key] = val
    if not patch:
        raise HTTPException(status_code=400, detail="Aucun paramètre valide fourni.")
    return await _ipc_call(request, session, "update_admin_settings", patch)


@app.get("/api/admin/services")
async def api_admin_services_status(request: Request) -> dict[str, Any]:
    """Retourne l'état des services systemd et la matrice des autorisations via IPC."""
    session = _require_session(request)
    return await _ipc_call(request, session, "get_admin_services_status")


@app.post("/api/maintenance/tasks/toggle")
async def api_maintenance_task_toggle(
    payload: MaintenanceTaskToggleRequest,
    request: Request,
) -> dict[str, Any]:
    """Active ou désactive une tâche planifiée en déléguant le contrôle d'autorisation au worker."""
    session = _require_session(request)
    res = await _ipc_call(
        request,
        session,
        "toggle_maintenance_task",
        payload.task_id.strip(),
        bool(payload.enabled),
        confirm=bool(payload.confirm),
    )
    status = str(res.get("status") or "").upper()
    if status == "PERMISSION_DENIED":
        raise HTTPException(status_code=403, detail=str(res.get("reason") or "Permission refusée."))
    if status == "CONFIRMATION_REQUIRED":
        raise HTTPException(status_code=409, detail=str(res.get("reason") or "Confirmation requise."))
    return res


@app.get("/api/snapshots/verify")
async def api_snapshot_verify(request: Request, snapshot_id: str = "") -> dict[str, Any]:
    """Vérifie l'intégrité d'un snapshot logique dpkg via IPC."""
    session = _require_session(request)
    cleaned = snapshot_id.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Paramètre 'snapshot_id' requis.")
    return await _ipc_call(request, session, "verify_snapshot", cleaned)


@app.get("/api/snapshots/compare")
async def api_snapshot_compare(
    request: Request,
    base: str = "",
    target: str = "",
) -> dict[str, Any]:
    """Compare deux snapshots logiques dpkg (sans exposer le contenu des fichiers) via IPC."""
    session = _require_session(request)
    b = base.strip()
    t = target.strip()
    if not b or not t:
        raise HTTPException(status_code=400, detail="Paramètres 'base' et 'target' requis.")
    return await _ipc_call(request, session, "compare_snapshots", b, t)


@app.get("/api/reports/export")
async def api_reports_export(
    request: Request,
    format: str = "json",
    period_label: str | None = None,
) -> dict[str, Any]:
    """Exporte un rapport structuré JSON ou HTML (échappé, sans secrets) via IPC."""
    session = _require_session(request)
    fmt = format.strip().lower()
    if fmt not in ("json", "html"):
        raise HTTPException(status_code=400, detail="Format invalide (attendu : json ou html).")
    return await _ipc_call(request, session, "export_report", fmt, period_label=period_label)

