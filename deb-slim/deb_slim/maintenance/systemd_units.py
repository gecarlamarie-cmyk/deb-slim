"""Génération et gestion sûre des unités systemd (.service / .timer) pour L5.2."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Sequence

from deb_slim.maintenance.models import (
    DEFAULT_STATE_DIR,
    EXIT_DEFERRED,
    KIND_CLEANUP,
    ScheduledTaskSpec,
)

DEFAULT_SYSTEMD_DIR = Path("/etc/systemd/system")
DEFAULT_CLEANUP_FLAG_PATH = Path(DEFAULT_STATE_DIR) / "cleanup-enabled.flag"
DEFAULT_CONFIG_PATH = Path("/etc/deb-slim/scheduler.json")

_SANITIZED_ENV: dict[str, str] = {
    "LC_ALL": "C",
    "LANG": "C",
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
}

CommandRunner = Callable[[Sequence[str], float], subprocess.CompletedProcess[str]]


def _default_runner(args: Sequence[str], timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(a) for a in args],
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=dict(_SANITIZED_ENV),
        check=False,
    )


def render_service_unit(
    task: ScheduledTaskSpec,
    *,
    state_dir: Path | str = DEFAULT_STATE_DIR,
    config_path: Path | str = DEFAULT_CONFIG_PATH,
    cleanup_flag_path: Path | str | None = None,
) -> str:
    """Génère le contenu durci d'une unité ``.service`` (``Type=oneshot``)."""
    task.validate()
    flag_path = (
        Path(cleanup_flag_path)
        if cleanup_flag_path is not None
        else Path(state_dir) / "cleanup-enabled.flag"
    )
    lines = [
        "[Unit]",
        f"Description=deb-slim maintenance ({task.id}) — {task.name}",
        "Documentation=file:///usr/share/doc/deb-slim/L5_1_SCHEDULER_DESIGN.md",
        "After=local-fs.target deb-slim-worker.socket",
    ]
    if task.execution.via_worker:
        lines.append("Wants=deb-slim-worker.socket")
    if task.conditions.require_ac_power:
        lines.append("ConditionACPower=true")
    if task.kind == KIND_CLEANUP:
        lines.append(f"ConditionPathExists={config_path}")
        lines.append(f"ConditionPathExists={flag_path}")

    exec_cmd = f"/usr/bin/deb-slim maintenance run {task.id} --trigger timer --state-dir {state_dir}"
    if task.kind == KIND_CLEANUP:
        # Même via timer, l'exécution réelle n'est déclenchée que si l'opt-in explicite
        # (config confirm_scheduled_cleanup + flag physique) est actif.
        exec_cmd = f"{exec_cmd} --scheduled"

    lines.extend([
        "",
        "[Service]",
        "Type=oneshot",
        f"User={task.execution.user}",
        f"Group={task.execution.group}",
        "Environment=PYTHONDONTWRITEBYTECODE=1",
        "Environment=PYTHONUNBUFFERED=1",
        "Environment=LC_ALL=C",
        f"ExecStart={exec_cmd}",
        f"SuccessExitStatus={EXIT_DEFERRED}",
        f"TimeoutStartSec={int(task.execution.timeout_sec)}",
        f"Nice={int(task.execution.nice)}",
        f"IOSchedulingClass={task.execution.io_class}",
        "StandardOutput=journal",
        "StandardError=journal",
        f"SyslogIdentifier=deb-slim-sched-{task.id}",
        "",
        "# Cloisonnement systemd strict (L5.1)",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "ProtectHostname=yes",
        "ProtectClock=yes",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "RestrictAddressFamilies=AF_UNIX",
    ])

    if task.kind == KIND_CLEANUP:
        lines.extend([
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            f"ReadWritePaths={state_dir}",
            "MemoryMax=512M",
            "TasksMax=64",
        ])
    else:
        lines.extend([
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            f"ReadWritePaths={state_dir}",
            "MemoryMax=256M",
            "TasksMax=32",
        ])

    return "\n".join(lines) + "\n"


def render_timer_unit(task: ScheduledTaskSpec) -> str:
    """Génère le contenu d'une unité ``.timer`` (jamais de Conflicts= avec apt-daily)."""
    task.validate()
    lines = [
        "[Unit]",
        f"Description=deb-slim timer ({task.id}) — {task.name}",
        "Documentation=file:///usr/share/doc/deb-slim/L5_1_SCHEDULER_DESIGN.md",
        "",
        "[Timer]",
        f"OnCalendar={task.schedule.on_calendar}",
        f"RandomizedDelaySec={task.schedule.randomized_delay_sec}",
        f"AccuracySec={task.schedule.accuracy_sec}",
        f"Persistent={'true' if task.schedule.persistent else 'false'}",
        f"Unit={task.unit_name}.service",
        "",
        "[Install]",
        "WantedBy=timers.target",
    ]
    return "\n".join(lines) + "\n"


class SystemdManager:
    """Enveloppe sûre autour de ``systemctl`` (sans shell, tolérante aux environnements sans systemd)."""

    def __init__(
        self,
        *,
        unit_dir: Path | str = DEFAULT_SYSTEMD_DIR,
        state_dir: Path | str = DEFAULT_STATE_DIR,
        config_path: Path | str = DEFAULT_CONFIG_PATH,
        which_fn: Callable[[str], str | None] = shutil.which,
        runner: CommandRunner = _default_runner,
    ) -> None:
        self.unit_dir = Path(unit_dir)
        self.state_dir = Path(state_dir)
        self.config_path = Path(config_path)
        self._which = which_fn
        self._runner = runner

    def is_available(self) -> bool:
        return bool(self._which("systemctl")) and Path("/run/systemd/system").is_dir()

    def _run_systemctl(self, args: Sequence[str]) -> tuple[bool, str]:
        systemctl = self._which("systemctl")
        if not systemctl:
            return False, "systemctl introuvable."
        try:
            proc = self._runner([systemctl, *args], 15.0)
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
            return False, str(exc)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout or f"code {proc.returncode}").strip()
        return True, (proc.stdout or "").strip()

    def install_units(
        self,
        task: ScheduledTaskSpec,
        *,
        reload_daemon: bool = True,
    ) -> dict[str, Any]:
        """Écrit ``<unit>.service`` et ``<unit>.timer`` sans jamais les activer implicitement."""
        self.unit_dir.mkdir(parents=True, exist_ok=True)
        service_path = self.unit_dir / f"{task.unit_name}.service"
        timer_path = self.unit_dir / f"{task.unit_name}.timer"

        service_content = render_service_unit(
            task,
            state_dir=self.state_dir,
            config_path=self.config_path,
        )
        timer_content = render_timer_unit(task)

        for path, content in ((service_path, service_content), (timer_path, timer_content)):
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_text(content, encoding="utf-8")
            try:
                os.chmod(tmp, 0o644)
            except OSError:
                pass
            os.replace(tmp, path)

        reloaded = False
        warning = ""
        if reload_daemon and self._which("systemctl"):
            ok, msg = self._run_systemctl(["daemon-reload"])
            reloaded = ok
            if not ok:
                warning = f"daemon-reload non exécuté : {msg}"

        return {
            "service_path": str(service_path),
            "timer_path": str(timer_path),
            "daemon_reloaded": reloaded,
            "enabled": False,
            "warning": warning,
        }

    def uninstall_units(
        self,
        task: ScheduledTaskSpec,
        *,
        reload_daemon: bool = True,
    ) -> dict[str, Any]:
        """Désactive le timer (si systemctl présent) et supprime les fichiers d'unités."""
        disabled = False
        if self._which("systemctl"):
            disabled, _ = self._run_systemctl(["disable", "--now", f"{task.unit_name}.timer"])

        removed: list[str] = []
        for suffix in (".timer", ".service"):
            p = self.unit_dir / f"{task.unit_name}{suffix}"
            if p.exists():
                p.unlink()
                removed.append(str(p))

        reloaded = False
        if reload_daemon and self._which("systemctl"):
            reloaded, _ = self._run_systemctl(["daemon-reload"])

        return {
            "disabled": disabled,
            "removed": removed,
            "daemon_reloaded": reloaded,
        }

    def enable_timer(self, task: ScheduledTaskSpec) -> tuple[bool, str]:
        return self._run_systemctl(["enable", "--now", f"{task.unit_name}.timer"])

    def disable_timer(self, task: ScheduledTaskSpec) -> tuple[bool, str]:
        return self._run_systemctl(["disable", "--now", f"{task.unit_name}.timer"])

    def timer_status(self, task: ScheduledTaskSpec) -> dict[str, Any]:
        unit = f"{task.unit_name}.timer"
        service_file = self.unit_dir / f"{task.unit_name}.service"
        timer_file = self.unit_dir / f"{task.unit_name}.timer"
        installed = service_file.is_file() and timer_file.is_file()
        if not self._which("systemctl"):
            return {
                "installed": installed,
                "systemd_available": False,
                "enabled": None,
                "active": None,
                "next_run": "",
            }
        ok_en, out_en = self._run_systemctl(["is-enabled", unit])
        ok_ac, out_ac = self._run_systemctl(["is-active", unit])
        next_run = ""
        ok_show, out_show = self._run_systemctl(["show", "-p", "NextElapseUSecRealtime", "--value", unit])
        if ok_show:
            next_run = out_show
        return {
            "installed": installed,
            "systemd_available": True,
            "enabled": out_en == "enabled" if ok_en or out_en else False,
            "active": out_ac == "active" if ok_ac or out_ac else False,
            "enabled_state": out_en or "unknown",
            "active_state": out_ac or "unknown",
            "next_run": next_run,
        }
