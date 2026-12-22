"""Serveur web FastAPI + Jinja2 pour deb-slim (http://localhost:8000).

Refuse strictement de démarrer si /etc/debian_version ne correspond pas à
Debian 13 (trixie).
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from deb_slim.executor import run_rules
from deb_slim.logger import load_history
from deb_slim.os_check import UnsupportedOSError, assert_debian_trixie
from deb_slim.rules_engine import (
    DEFAULT_PROTECTED_PACKAGES,
    DEFAULT_PROTECTED_PATHS,
    build_rules_list,
    load_rules_config,
)
from deb_slim.version import VERSION, resolve_rules_path, rules_checksum
from scanner.disk_scanner import get_disk_usage, scan_directory, top_home_directories

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = Path("/usr/share/deb-slim/templates")
if not TEMPLATES_DIR.is_dir():
    TEMPLATES_DIR = BASE_DIR / "templates"

STATIC_DIR = Path("/usr/share/deb-slim/static")
if not STATIC_DIR.is_dir():
    STATIC_DIR = BASE_DIR / "static"


class ApplyRequest(BaseModel):
    selected_ids: list[str] = Field(default_factory=list)
    dry_run: bool = True


class ScanRequest(BaseModel):
    path: str = "/home"
    max_depth: int = 3
    prefer_ncdu: bool = True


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
    return {
        "version": VERSION,
        "rules_path": str(resolve_rules_path()),
        "rules_sha256": rules_checksum(),
        "disk": get_disk_usage("/"),
        "top_home": top_home_directories("/home", limit=10),
    }


@app.post("/api/scan")
async def api_scan(payload: ScanRequest) -> dict[str, Any]:
    target = Path(payload.path).resolve()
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
    return {
        "rules_path": str(rules_path),
        "rules_sha256": rules_checksum(rules_path),
        "protected_paths": list(config.get("protected_paths") or DEFAULT_PROTECTED_PATHS),
        "protected_packages": list(config.get("protected_packages") or DEFAULT_PROTECTED_PACKAGES),
        "rules": [rule.to_dict() for rule in rules],
    }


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
