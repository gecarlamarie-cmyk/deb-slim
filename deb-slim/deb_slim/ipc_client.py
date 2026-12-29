"""Client IPC strict pour communiquer avec deb-slim-worker via socket Unix.

Ce module n'importe ni executor, ni restore, ni snapshot et ne dispose
d'aucun repli vers une exécution root locale.
"""

from __future__ import annotations

import socket
import stat
from pathlib import Path
from typing import Any

from deb_slim.ipc_protocol import (
    DEFAULT_CLIENT_TIMEOUT,
    DEFAULT_SOCKET_PATH,
    ERR_INVALID_FRAME,
    ERR_SCHEMA_VERSION,
    ERR_TIMEOUT,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    SCHEMA_VERSION,
    IPCError,
    make_request,
    read_frame,
    write_frame,
)


class DebSlimIPCClient:
    """Client léger et typé pour le protocole IPC v1.0 de deb-slim-worker."""

    def __init__(
        self,
        socket_path: str | Path = DEFAULT_SOCKET_PATH,
        *,
        timeout: float = DEFAULT_CLIENT_TIMEOUT,
        actor: dict[str, str] | None = None,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = timeout
        self.actor = actor

    def call(
        self,
        operation: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        """Envoie une requête IPC v1.0 et retourne `result` ou lève `IPCError`."""
        effective_timeout = self.timeout if timeout is None else timeout
        req = make_request(operation, params, actor=self.actor)

        try:
            st = self.socket_path.stat()
        except OSError as exc:
            raise IPCError(ERR_INVALID_FRAME, f"Socket worker indisponible : {self.socket_path}", retryable=True) from exc
        if not stat.S_ISSOCK(st.st_mode):
            raise IPCError(ERR_INVALID_FRAME, f"Le chemin {self.socket_path} n'est pas un socket Unix.")

        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(effective_timeout)
        try:
            try:
                conn.connect(str(self.socket_path))
            except socket.timeout as exc:
                raise IPCError(ERR_TIMEOUT, "Connexion au worker expirée.", retryable=True) from exc
            except OSError as exc:
                raise IPCError(ERR_INVALID_FRAME, f"Connexion au worker refusée : {exc}") from exc

            write_frame(conn, req, max_bytes=MAX_REQUEST_BYTES, timeout=effective_timeout)
            resp = read_frame(conn, max_bytes=MAX_RESPONSE_BYTES, timeout=effective_timeout)
        finally:
            try:
                conn.close()
            except OSError:
                pass

        if resp.get("schema_version") != SCHEMA_VERSION:
            raise IPCError(ERR_SCHEMA_VERSION, "Version de schéma invalide dans la réponse du worker.")

        if resp.get("request_id") not in (None, req["request_id"]):
            raise IPCError(ERR_INVALID_FRAME, "Identifiant de requête incohérent dans la réponse du worker.")

        if resp.get("ok") is True:
            return resp.get("result")

        err = resp.get("error")
        if isinstance(err, dict):
            raise IPCError(
                str(err.get("code", "ERR_INTERNAL")),
                str(err.get("message", "Erreur IPC.")),
                retryable=bool(err.get("retryable", False)),
            )
        raise IPCError(ERR_INVALID_FRAME, "Réponse d'erreur malformée du worker.")

    def ping(self) -> dict[str, Any]:
        return self.call("system.ping", {})

    def list_rules(self) -> dict[str, Any]:
        return self.call("rules.list", {})

    def get_rules_raw(self) -> dict[str, Any]:
        return self.call("rules.get_raw", {})

    def meta_packages_status(self) -> dict[str, Any]:
        return self.call("meta_packages.status", {})

    def list_snapshots(self) -> dict[str, Any]:
        return self.call("snapshots.list", {})

    def list_history(
        self,
        limit: int = 50,
        *,
        mode: str = "",
        search: str = "",
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if mode:
            params["mode"] = mode
        if search:
            params["search"] = search
        return self.call("history.list", params)

    def disk_usage(self) -> dict[str, Any]:
        return self.call("disk.usage", {})

    def top_home(self, limit: int = 10) -> dict[str, Any]:
        return self.call("disk.top_home", {"limit": limit}, timeout=45.0)

    def scan(self, path: str = "/home", max_depth: int = 3, prefer_ncdu: bool = True) -> dict[str, Any]:
        return self.call(
            "disk.scan",
            {"path": path, "max_depth": max_depth, "prefer_ncdu": prefer_ncdu},
            timeout=90.0,
        )

    def dry_run_apply(self, selected_ids: list[str]) -> dict[str, Any]:
        return self.call("apply.dry_run", {"selected_ids": selected_ids}, timeout=60.0)

    def execute_apply(self, plan_token: str, *, confirm_irreversible: bool = True) -> dict[str, Any]:
        return self.call(
            "apply.execute",
            {"plan_token": plan_token, "confirm_irreversible": confirm_irreversible},
            timeout=30.0,
        )

    def dry_run_restore(self, timestamp: str | None = None, *, allow_expired: bool = False) -> dict[str, Any]:
        return self.call(
            "restore.dry_run",
            {"timestamp": timestamp, "allow_expired": allow_expired},
            timeout=60.0,
        )

    def execute_restore(self, plan_token: str, *, confirm_irreversible: bool = True) -> dict[str, Any]:
        return self.call(
            "restore.execute",
            {"plan_token": plan_token, "confirm_irreversible": confirm_irreversible},
            timeout=30.0,
        )

    def job_status(self, job_id: str) -> dict[str, Any]:
        return self.call("job.status", {"job_id": job_id})

    def run_diagnostics(
        self,
        categories: list[str] | None = None,
        *,
        refresh: bool = False,
    ) -> dict[str, Any]:
        return self.call(
            "diagnostics.run",
            {"categories": categories, "refresh": refresh},
            timeout=70.0,
        )

    def run_diagnostic_category(
        self,
        category: str,
        *,
        refresh: bool = False,
    ) -> dict[str, Any]:
        return self.call(
            "diagnostics.category",
            {"category": category, "refresh": refresh},
            timeout=25.0,
        )

    def get_diagnostic_check(self, check_id: str) -> dict[str, Any]:
        return self.call("diagnostics.get_check", {"check_id": check_id}, timeout=25.0)

    def list_diagnostics_history(self, limit: int = 20) -> dict[str, Any]:
        return self.call("diagnostics.history", {"limit": limit})

    def get_overview(self) -> dict[str, Any]:
        return self.call("overview.get", {}, timeout=35.0)

    def get_maintenance_status(self) -> dict[str, Any]:
        return self.call("maintenance.status", {}, timeout=20.0)

    def list_maintenance_history(
        self,
        limit: int = 50,
        *,
        task_id: str = "",
        status: str = "",
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if task_id:
            params["task_id"] = task_id
        if status:
            params["status"] = status
        return self.call("maintenance.history", params, timeout=20.0)

    def get_snapshot_providers(self) -> dict[str, Any]:
        return self.call("snapshots.providers", {}, timeout=20.0)

    def get_security_status(self) -> dict[str, Any]:
        return self.call("security.status", {}, timeout=20.0)

    def get_admin_settings(self) -> dict[str, Any]:
        return self.call("admin.settings.get", {}, timeout=15.0)

    def update_admin_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        return self.call("admin.settings.update", patch, timeout=15.0)

    def get_admin_services_status(self) -> dict[str, Any]:
        return self.call("admin.services.status", {}, timeout=20.0)

    def toggle_maintenance_task(
        self,
        task_id: str,
        enabled: bool,
        *,
        confirm: bool = False,
    ) -> dict[str, Any]:
        return self.call(
            "maintenance.task.toggle",
            {"task_id": task_id, "enabled": enabled, "confirm": confirm},
            timeout=20.0,
        )

    def verify_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        return self.call("snapshots.verify", {"snapshot_id": snapshot_id}, timeout=25.0)

    def compare_snapshots(self, base_id: str, target_id: str) -> dict[str, Any]:
        return self.call(
            "snapshots.compare",
            {"base_id": base_id, "target_id": target_id},
            timeout=30.0,
        )

    def export_report(
        self,
        fmt: str = "json",
        *,
        period_label: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"format": fmt}
        if period_label is not None:
            params["period_label"] = period_label
        return self.call("report.export", params, timeout=30.0)

