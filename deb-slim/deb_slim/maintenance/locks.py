"""Verrouillage non bloquant et détection de conflits APT/dpkg/deb-slim (L5.2).

Ordre canonique des verrous pour éviter tout interblocage :
    scheduler.lock -> contrôle execution.lock / worker.lock -> contrôle APT/dpkg
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import struct
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from deb_slim.analysis.execution import (
    DEFAULT_EXECUTION_LOCK_PATH,
    FALLBACK_EXECUTION_LOCK_PATH,
)
from deb_slim.ipc_protocol import DEFAULT_LOCK_PATH as DEFAULT_WORKER_LOCK_PATH

DEFAULT_SCHEDULER_LOCK_PATH = Path("/run/deb-slim/scheduler.lock")
FALLBACK_SCHEDULER_LOCK_PATH = Path.home() / ".local" / "share" / "deb-slim" / "scheduler.lock"

APT_LOCK_FILES: tuple[Path, ...] = (
    Path("/var/lib/dpkg/lock"),
    Path("/var/lib/dpkg/lock-frontend"),
    Path("/var/lib/apt/lists/lock"),
    Path("/var/cache/apt/archives/lock"),
)
DPKG_UPDATES_DIR = Path("/var/lib/dpkg/updates")
APT_CONFLICT_UNITS: tuple[str, ...] = (
    "apt-daily.service",
    "apt-daily-upgrade.service",
    "unattended-upgrades.service",
    "packagekit.service",
)

_SANITIZED_ENV: dict[str, str] = {
    "LC_ALL": "C",
    "LANG": "C",
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
}


class MaintenanceLockError(RuntimeError):
    """Levée lorsqu'un verrou exclusif de maintenance est déjà détenu."""


def _select_lock_path(primary: Path, fallback: Path) -> Path:
    try:
        primary.parent.mkdir(parents=True, exist_ok=True)
        # Vérifie que le répertoire est inscriptible sans tronquer un verrou actif.
        if os.access(primary.parent, os.W_OK):
            return primary
    except OSError:
        pass
    fallback.parent.mkdir(parents=True, exist_ok=True)
    return fallback


class MaintenanceLock:
    """Verrou exclusif non bloquant ``fcntl.flock`` dédié à la planification."""

    def __init__(self, lock_path: Path | None = None, *, task_id: str = "") -> None:
        self.lock_path = (
            Path(lock_path)
            if lock_path is not None
            else _select_lock_path(DEFAULT_SCHEDULER_LOCK_PATH, FALLBACK_SCHEDULER_LOCK_PATH)
        )
        self.task_id = task_id
        self._fd: int | None = None

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o640)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise MaintenanceLockError(
                f"Une autre tâche de maintenance détient déjà {self.lock_path}."
            ) from exc
        except OSError as exc:
            os.close(fd)
            if exc.errno in (errno.EAGAIN, errno.EACCES):
                raise MaintenanceLockError(
                    f"Verrou de maintenance déjà actif ({self.lock_path})."
                ) from exc
            raise

        payload = json.dumps(
            {
                "pid": os.getpid(),
                "task_id": self.task_id,
                "acquired_at": datetime.now(timezone.utc).isoformat(),
            },
            ensure_ascii=False,
        )
        try:
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, payload.encode("utf-8"))
        except OSError:
            pass
        self._fd = fd

    def release(self) -> None:
        fd = self._fd
        self._fd = None
        if fd is None:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass

    def __enter__(self) -> MaintenanceLock:
        self.acquire()
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.release()


def _is_flock_held(path: Path) -> bool:
    """Teste sans bloquer ni créer si un verrou ``flock`` est détenu sur ``path``."""
    if not path.is_file():
        return False
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES):
                return True
            return False
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def _is_posix_lock_held(path: Path) -> bool:
    """Interroge ``fcntl(F_GETLK)`` en lecture seule (compatible verrous POSIX apt/dpkg)."""
    if not path.is_file():
        return False
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        # Si illisible, on reste conservateur uniquement si PermissionError ne masque pas un fichier absent.
        return False
    try:
        # struct flock sous Linux (64-bit, alignement natif) : l_type(h), l_whence(h), l_start(q), l_len(q), l_pid(i)
        flock_data = struct.pack("hhqqi", fcntl.F_RDLCK, os.SEEK_SET, 0, 0, 0)
        try:
            result = fcntl.fcntl(fd, fcntl.F_GETLK, flock_data)
            l_type = struct.unpack("hhqqi", result)[0]
            return l_type != fcntl.F_UNLCK
        except (OSError, struct.error):
            return False
    finally:
        os.close(fd)


@dataclass
class ConflictReport:
    """Synthèse non bloquante des conflits détectés avant exécution."""

    busy: bool = False
    apt_busy: bool = False
    deb_slim_busy: bool = False
    reasons: list[str] = field(default_factory=list)
    locked_files: list[str] = field(default_factory=list)
    active_units: list[str] = field(default_factory=list)
    dpkg_updates_pending: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _default_unit_active_checker(unit: str) -> bool:
    try:
        proc = subprocess.run(
            ["systemctl", "is-active", unit],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
            env=dict(_SANITIZED_ENV),
            check=False,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return False
    state = (proc.stdout or "").strip().lower()
    return state in ("active", "activating", "reloading")


def check_apt_conflicts(
    *,
    lock_files: Sequence[Path] = APT_LOCK_FILES,
    dpkg_updates_dir: Path = DPKG_UPDATES_DIR,
    conflict_units: Sequence[str] = APT_CONFLICT_UNITS,
    posix_lock_probe: Callable[[Path], bool] = _is_posix_lock_held,
    unit_active_probe: Callable[[str], bool] = _default_unit_active_checker,
) -> ConflictReport:
    """Détecte sans modification ni création les verrous APT/dpkg et services concurrents."""
    report = ConflictReport()

    if dpkg_updates_dir.is_dir():
        try:
            pending = sorted(
                p.name for p in dpkg_updates_dir.iterdir()
                if p.is_file() and not p.name.startswith(".")
            )
        except OSError:
            pending = []
        if pending:
            report.apt_busy = True
            report.busy = True
            report.dpkg_updates_pending = pending[:20]
            report.reasons.append(
                f"Journal dpkg interrompu ({len(pending)} fichier(s) dans {dpkg_updates_dir})."
            )

    for lf in lock_files:
        path = Path(lf)
        if posix_lock_probe(path):
            report.apt_busy = True
            report.busy = True
            report.locked_files.append(str(path))
            report.reasons.append(f"Verrou APT/dpkg actif : {path}.")

    for unit in conflict_units:
        if unit_active_probe(unit):
            report.apt_busy = True
            report.busy = True
            report.active_units.append(unit)
            report.reasons.append(f"Service APT concurrent actif : {unit}.")

    return report


def check_external_deb_slim_locks(
    *,
    lock_paths: Sequence[Path] = (
        DEFAULT_WORKER_LOCK_PATH,
        DEFAULT_EXECUTION_LOCK_PATH,
        FALLBACK_EXECUTION_LOCK_PATH,
    ),
    flock_probe: Callable[[Path], bool] = _is_flock_held,
) -> ConflictReport:
    """Vérifie sans bloquer si ``worker.lock`` ou ``execution.lock`` est déjà détenu."""
    report = ConflictReport()
    for lp in lock_paths:
        path = Path(lp)
        if flock_probe(path):
            report.deb_slim_busy = True
            report.busy = True
            report.locked_files.append(str(path))
            report.reasons.append(f"Opération deb-slim concurrente détectée : {path}.")
    return report
