"""Exécution bornée et strictement en lecture seule pour deb_slim/diagnostics/."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

DEFAULT_CMD_TIMEOUT = 5.0
DEFAULT_MAX_OUTPUT_BYTES = 131_072  # 128 KiB
HARD_MAX_OUTPUT_BYTES = 524_288     # 512 KiB
SAFE_PATH_ENV = "/usr/sbin:/usr/bin:/sbin:/bin"


@dataclass(frozen=True)
class CommandResult:
    """Résultat normalisé d'une commande système en lecture seule."""

    ok: bool
    status: str           # OK | UNAVAILABLE | TIMEOUT | ERROR
    returncode: int | None
    stdout: str
    stderr: str
    truncated: bool
    duration_ms: int
    error: str | None
    command_name: str


def _safe_env() -> dict[str, str]:
    return {
        "PATH": SAFE_PATH_ENV,
        "LC_ALL": "C",
        "LANG": "C",
        "HOME": "/nonexistent",
    }


def _resolve_executable(cmd: str) -> str | None:
    if "/" in cmd:
        return cmd if os.path.isfile(cmd) and os.access(cmd, os.X_OK) else None
    return shutil.which(cmd, path=SAFE_PATH_ENV)


def run_readonly_command(
    argv: Sequence[str],
    *,
    timeout: float = DEFAULT_CMD_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> CommandResult:
    """Exécute une commande en liste d'arguments (shell=False) avec plafond mémoire et timeout."""
    start = time.monotonic()
    if not argv or not isinstance(argv, (list, tuple)):
        return CommandResult(
            ok=False, status="ERROR", returncode=None, stdout="", stderr="",
            truncated=False, duration_ms=0, error="Commande vide ou invalide.", command_name="",
        )
    args = [str(a) for a in argv]
    cmd_name = Path(args[0]).name
    if any("\x00" in a for a in args):
        return CommandResult(
            ok=False, status="ERROR", returncode=None, stdout="", stderr="",
            truncated=False, duration_ms=0, error="Octet nul interdit dans les arguments.", command_name=cmd_name,
        )

    executable = _resolve_executable(args[0])
    if executable is None:
        return CommandResult(
            ok=False, status="UNAVAILABLE", returncode=None, stdout="", stderr="",
            truncated=False, duration_ms=int((time.monotonic() - start) * 1000),
            error=f"Commande absente : {cmd_name}", command_name=cmd_name,
        )

    cap = max(1024, min(int(max_bytes), HARD_MAX_OUTPUT_BYTES))
    effective_timeout = max(0.5, min(float(timeout), 30.0))

    try:
        proc = subprocess.Popen(
            [executable, *args[1:]],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_safe_env(),
            close_fds=True,
        )
        try:
            raw_out, raw_err = proc.communicate(timeout=effective_timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.communicate(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
            return CommandResult(
                ok=False, status="TIMEOUT", returncode=None, stdout="", stderr="",
                truncated=False, duration_ms=int((time.monotonic() - start) * 1000),
                error=f"Délai dépassé ({effective_timeout:.1f}s) pour {cmd_name}",
                command_name=cmd_name,
            )
    except FileNotFoundError:
        return CommandResult(
            ok=False, status="UNAVAILABLE", returncode=None, stdout="", stderr="",
            truncated=False, duration_ms=int((time.monotonic() - start) * 1000),
            error=f"Commande absente : {cmd_name}", command_name=cmd_name,
        )
    except PermissionError:
        return CommandResult(
            ok=False, status="UNAVAILABLE", returncode=None, stdout="", stderr="",
            truncated=False, duration_ms=int((time.monotonic() - start) * 1000),
            error=f"Permission refusée pour {cmd_name}", command_name=cmd_name,
        )
    except OSError as exc:
        return CommandResult(
            ok=False, status="ERROR", returncode=None, stdout="", stderr="",
            truncated=False, duration_ms=int((time.monotonic() - start) * 1000),
            error=f"Erreur système ({cmd_name}) : {exc.strerror or type(exc).__name__}",
            command_name=cmd_name,
        )

    truncated = len(raw_out) > cap or len(raw_err) > cap
    stdout = raw_out[:cap].decode("utf-8", errors="replace")
    stderr = raw_err[:cap].decode("utf-8", errors="replace")
    rc = proc.returncode
    duration_ms = int((time.monotonic() - start) * 1000)

    if rc != 0:
        return CommandResult(
            ok=False, status="ERROR", returncode=rc, stdout=stdout, stderr=stderr,
            truncated=truncated, duration_ms=duration_ms,
            error=f"{cmd_name} a retourné le code {rc}", command_name=cmd_name,
        )

    return CommandResult(
        ok=True, status="OK", returncode=rc, stdout=stdout, stderr=stderr,
        truncated=truncated, duration_ms=duration_ms, error=None, command_name=cmd_name,
    )


def read_text_bounded(path: str | Path, *, max_bytes: int = DEFAULT_MAX_OUTPUT_BYTES) -> tuple[str | None, bool, str | None]:
    """Lit un fichier texte en lecture seule avec plafond d'octets."""
    p = Path(path)
    cap = max(256, min(int(max_bytes), HARD_MAX_OUTPUT_BYTES))
    try:
        with p.open("rb") as fh:
            raw = fh.read(cap + 1)
    except FileNotFoundError:
        return None, False, f"Fichier absent : {p}"
    except PermissionError:
        return None, False, f"Permission refusée : {p}"
    except OSError as exc:
        return None, False, f"Erreur de lecture ({p}) : {exc.strerror or type(exc).__name__}"
    truncated = len(raw) > cap
    return raw[:cap].decode("utf-8", errors="replace"), truncated, None
