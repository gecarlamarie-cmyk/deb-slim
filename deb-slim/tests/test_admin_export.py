"""Tests unitaires, IPC, worker, API et UI fonctionnels pour l'administration et l'export (L6.3)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from deb_slim.admin_settings import (
    SCHEMA_VERSION,
    default_admin_settings,
    load_admin_settings,
    save_admin_settings_patch,
    settings_constraints,
    validate_admin_settings_update,
)
from deb_slim.ipc_protocol import (
    ADMIN_OPERATIONS,
    READ_OPERATIONS,
    IPCError,
    validate_operation_params,
)
from deb_slim.snapshot import compare_snapshots, create_snapshot
from deb_slim.worker import DebSlimWorker, PeerIdentity
from tests.test_api import _fake_request, _load_main_module

REPO_ROOT = Path(__file__).resolve().parents[1]
INDEX_HTML = REPO_ROOT / "templates" / "index.html"
STYLE_CSS = REPO_ROOT / "static" / "style.css"
APP_JS = REPO_ROOT / "static" / "app.js"


def _mock_dpkg(packages: str, manual: str, auto: str, hold: str):
    def _check_output(cmd, **kwargs):
        if cmd[0] == "dpkg-query":
            return packages
        if cmd == ["apt-mark", "showmanual"]:
            return manual
        if cmd == ["apt-mark", "showauto"]:
            return auto
        if cmd == ["apt-mark", "showhold"]:
            return hold
        if cmd == ["dpkg", "--print-architecture"]:
            return "amd64\n"
        if cmd == ["dpkg", "--print-foreign-architectures"]:
            return ""
        return ""

    return _check_output


class TestAdminSettings(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.settings_path = self.tmp / "admin-settings.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_defaults_and_constraints(self) -> None:
        defaults = default_admin_settings()
        self.assertEqual(defaults["schema_version"], SCHEMA_VERSION)
        self.assertEqual(defaults["cleaning_profile"], "PRUDENT")
        self.assertEqual(defaults["retention_days"], 30)
        self.assertEqual(defaults["min_keep_healthy"], 2)
        self.assertIsNone(defaults["max_total_mb"])
        self.assertEqual(defaults["diagnostics_history_limit"], 200)

        constraints = settings_constraints()
        self.assertEqual(constraints["valid_profiles"], ["PRUDENT", "ÉQUILIBRÉ", "AVANCÉ"])
        self.assertIn("retention_days", constraints)

    def test_strict_validation_rejects_invalid_inputs(self) -> None:
        invalid_payloads = [
            {},
            {"unknown_key": 123},
            {"cleaning_profile": "AGGRESSIVE"},
            {"retention_days": True},
            {"retention_days": 3},
            {"retention_days": 999},
            {"min_keep_healthy": 0},
            {"min_keep_healthy": 25},
            {"max_total_mb": 10},
            {"max_total_mb": False},
            {"diagnostics_history_limit": 5},
            {"diagnostics_history_limit": 1000},
        ]
        for payload in invalid_payloads:
            with self.assertRaises(ValueError, msg=f"Should reject {payload!r}"):
                validate_admin_settings_update(payload)

    def test_atomic_update_preserves_unknown_and_existing_keys(self) -> None:
        self.settings_path.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "cleaning_profile": "BALANCED",
                    "retention_days": 45,
                    "future_custom_option": {"keep": True},
                }
            ),
            encoding="utf-8",
        )
        updated = save_admin_settings_patch(
            {"retention_days": 60, "cleaning_profile": "advanced"},
            actor_uid=1000,
            path=self.settings_path,
        )
        self.assertEqual(updated["cleaning_profile"], "AVANCÉ")
        self.assertEqual(updated["retention_days"], 60)
        self.assertEqual(updated["schema_version"], 2)
        self.assertEqual(updated["future_custom_option"], {"keep": True})
        self.assertEqual(updated["updated_by_uid"], 1000)
        self.assertIsNotNone(updated["updated_at"])

        reloaded = load_admin_settings(self.settings_path)
        self.assertEqual(reloaded["future_custom_option"], {"keep": True})
        self.assertEqual(reloaded["retention_days"], 60)

        mode = self.settings_path.stat().st_mode & 0o777
        self.assertEqual(mode, 0o640)


class TestSnapshotComparison(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.snap_dir = self.tmp / "snapshots"
        self.apt_dir = self.tmp / "apt"
        self.apt_dir.mkdir(parents=True)
        (self.apt_dir / "sources.list.d").mkdir()
        (self.apt_dir / "preferences.d").mkdir()
        (self.apt_dir / "sources.list").write_text("deb https://deb.debian.org/debian trixie main\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_compare_v2_snapshots_without_exposing_config_content(self) -> None:
        cfg_file = self.tmp / "app.conf"
        cfg_file.write_text("TOP_SECRET_VALUE=alpha\n", encoding="utf-8")

        with (
            patch(
                "subprocess.check_output",
                side_effect=_mock_dpkg(
                    packages=(
                        "bash\tamd64\t5.2.37-1\tinstall ok installed\trequired\tbash\n"
                        "oldpkg\tamd64\t1.0-1\tinstall ok installed\toptional\toldpkg\n"
                    ),
                    manual="bash\noldpkg\n",
                    auto="libc6\n",
                    hold="",
                ),
            ),
            patch("subprocess.run", return_value=MagicMock(returncode=1, stdout="")),
            patch("os.uname", return_value=MagicMock(release="6.12.1-amd64")),
        ):
            base_manifest = create_snapshot(
                snapshot_dir=self.snap_dir,
                apt_root=self.apt_dir,
                config_paths=[cfg_file],
                trigger_type="manual",
            )
        base_id = base_manifest.parent.name

        # Modifie le système simulé entre les deux snapshots
        cfg_file.write_text("TOP_SECRET_VALUE=beta\n", encoding="utf-8")
        (self.apt_dir / "sources.list.d" / "extra.list").write_text(
            "deb https://deb.debian.org/debian trixie-updates main\n",
            encoding="utf-8",
        )
        with (
            patch(
                "subprocess.check_output",
                side_effect=_mock_dpkg(
                    packages=(
                        "bash\tamd64\t5.2.37-2\tinstall ok installed\trequired\tbash\n"
                        "newpkg\tamd64\t2.0-1\tinstall ok installed\toptional\tnewpkg\n"
                    ),
                    manual="bash\nnewpkg\n",
                    auto="libc6\nzlib1g\n",
                    hold="bash\n",
                ),
            ),
            patch("subprocess.run", return_value=MagicMock(returncode=1, stdout="")),
            patch("os.uname", return_value=MagicMock(release="6.12.2-amd64")),
        ):
            target_manifest = create_snapshot(
                snapshot_dir=self.snap_dir,
                apt_root=self.apt_dir,
                config_paths=[cfg_file],
                trigger_type="manual",
            )
        target_id = target_manifest.parent.name

        diff = compare_snapshots(base_id, target_id, snapshot_dir=self.snap_dir)
        self.assertFalse(diff["full_system_restore_capable"])
        self.assertEqual(diff["packages"]["added_count"], 1)
        self.assertEqual(diff["packages"]["removed_count"], 1)
        self.assertEqual(diff["packages"]["changed_count"], 1)
        self.assertEqual(diff["packages"]["added"][0]["package"], "newpkg")
        self.assertEqual(diff["packages"]["removed"][0]["package"], "oldpkg")
        self.assertEqual(diff["packages"]["changed"][0]["to_version"], "5.2.37-2")

        self.assertIn("newpkg", diff["selections"]["manual_added"])
        self.assertIn("oldpkg", diff["selections"]["manual_removed"])
        self.assertIn("zlib1g", diff["selections"]["auto_added"])
        self.assertIn("bash", diff["selections"]["holds_added"])

        self.assertFalse(diff["configs"]["content_exposed"])
        self.assertNotIn("TOP_SECRET_VALUE", json.dumps(diff))
        self.assertTrue(diff["metadata_changes"]["kernel_changed"])
        self.assertEqual(diff["metadata_changes"]["apt_sources_delta"], 1)


class TestAdminExportIPCAndWorker(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.rules = self.tmp / "rules.yaml"
        self.rules.write_text("protected_paths: []\nprotected_packages: []\n", encoding="utf-8")
        self.history_path = self.tmp / "history.jsonl"
        self.admin_settings_path = self.tmp / "admin-settings.json"
        self.worker = DebSlimWorker(
            socket_path=self.tmp / "worker.sock",
            lock_path=self.tmp / "worker.lock",
            audit_log_path=self.tmp / "audit.jsonl",
            rules_path=self.rules,
            history_path=self.history_path,
            diagnostics_history_path=self.tmp / "diag-history.jsonl",
            maintenance_state_dir=self.tmp / "maintenance",
            admin_settings_path=self.admin_settings_path,
            allowed_uids=frozenset({os.getuid()}),
        )
        self.non_root_peer = PeerIdentity(pid=os.getpid(), uid=1000, gid=1000)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_ipc_operations_classification_and_validation(self) -> None:
        for op in (
            "admin.settings.get",
            "admin.services.status",
            "snapshots.compare",
            "snapshots.verify",
            "report.export",
        ):
            self.assertIn(op, READ_OPERATIONS)
        for op in ("admin.settings.update", "maintenance.task.toggle"):
            self.assertIn(op, ADMIN_OPERATIONS)

        self.assertEqual(validate_operation_params("admin.settings.get", {}), {})
        self.assertEqual(validate_operation_params("admin.services.status", {}), {})
        self.assertEqual(
            validate_operation_params("report.export", {"format": "html"}),
            {"format": "html", "period_label": None},
        )
        self.assertEqual(
            validate_operation_params("maintenance.task.toggle", {"task_id": "daily-diag", "enabled": True}),
            {"task_id": "daily-diag", "enabled": True, "confirm": False},
        )
        self.assertEqual(
            validate_operation_params("history.list", {"limit": 10, "mode": "dry_run", "search": "apt"}),
            {"limit": 10, "mode": "DRY_RUN", "search": "apt"},
        )
        self.assertEqual(
            validate_operation_params("maintenance.history", {"limit": 10, "task_id": "daily-diag", "status": "ok"}),
            {"limit": 10, "task_id": "daily-diag", "status": "OK"},
        )

        invalid_calls = [
            ("admin.settings.update", {}),
            ("admin.settings.update", {"forbidden": 1}),
            ("report.export", {"format": "xml"}),
            ("maintenance.task.toggle", {"task_id": "../bad", "enabled": True}),
            ("maintenance.task.toggle", {"task_id": "daily-diag", "enabled": "yes"}),
            ("snapshots.verify", {"snapshot_id": "../../etc/passwd"}),
            ("snapshots.compare", {"base_id": "bad", "target_id": "2026-12-01_120000"}),
            ("history.list", {"limit": 10, "mode": "DROP_TABLE"}),
            ("history.list", {"limit": 999}),
        ]
        for op, params in invalid_calls:
            with self.assertRaises(IPCError, msg=f"Should reject {op} {params!r}"):
                validate_operation_params(op, params)

    def test_worker_admin_settings_roundtrip_and_services_status(self) -> None:
        initial, *_ = self.worker._handle_operation("admin.settings.get", {}, self.non_root_peer)
        self.assertTrue(initial["read_only"])
        self.assertEqual(initial["settings"]["cleaning_profile"], "PRUDENT")

        updated, *_ = self.worker._handle_operation(
            "admin.settings.update",
            {"cleaning_profile": "BALANCED", "retention_days": 45},
            self.non_root_peer,
        )
        self.assertTrue(updated["ok"])
        self.assertEqual(updated["status"], "UPDATED")
        self.assertEqual(updated["settings"]["cleaning_profile"], "ÉQUILIBRÉ")
        self.assertEqual(updated["settings"]["retention_days"], 45)
        self.assertEqual(updated["settings"]["updated_by_uid"], 1000)

        with patch("deb_slim.maintenance.systemd_units.SystemdManager.is_available", return_value=False):
            svc, *_ = self.worker._handle_operation("admin.services.status", {}, self.non_root_peer)
        self.assertTrue(svc["read_only"])
        self.assertFalse(svc["multi_host_enabled"])
        self.assertFalse(svc["systemd_available"])
        self.assertTrue(all(s["active_state"] == "UNAVAILABLE" for s in svc["services"]))
        self.assertGreaterEqual(len(svc["permissions"]), 5)

    def test_worker_maintenance_task_toggle_enforces_root_for_destructive(self) -> None:
        ok_res, *_ = self.worker._handle_operation(
            "maintenance.task.toggle",
            {"task_id": "daily-diagnose", "enabled": True, "confirm": False},
            self.non_root_peer,
        )
        self.assertTrue(ok_res["ok"])

        deny_enable, *_ = self.worker._handle_operation(
            "maintenance.task.toggle",
            {"task_id": "cache-clean", "enabled": True, "confirm": True},
            self.non_root_peer,
        )
        self.assertFalse(deny_enable["ok"])
        self.assertEqual(deny_enable["status"], "PERMISSION_DENIED")

        deny_disable, *_ = self.worker._handle_operation(
            "maintenance.task.toggle",
            {"task_id": "cache-clean", "enabled": False, "confirm": True},
            self.non_root_peer,
        )
        self.assertFalse(deny_disable["ok"])
        self.assertEqual(deny_disable["status"], "PERMISSION_DENIED")

    def test_worker_history_filtering_and_report_export_escaping(self) -> None:
        entries = [
            {"mode": "DRY_RUN", "timestamp": "2026-12-01T10:00:00Z", "summary": "cache apt"},
            {"mode": "APPLY", "timestamp": "2026-12-01T11:00:00Z", "summary": "<script>alert(1)</script>"},
            {"mode": "RESTORE_DRY_RUN", "timestamp": "2026-12-01T12:00:00Z", "summary": "snapshot check"},
        ]
        self.history_path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")

        filtered, *_ = self.worker._handle_operation(
            "history.list",
            {"limit": 50, "mode": "DRY_RUN", "search": "apt"},
            self.non_root_peer,
        )
        self.assertEqual(filtered["count"], 1)
        self.assertEqual(filtered["entries"][0]["mode"], "DRY_RUN")

        json_exp, *_ = self.worker._handle_operation(
            "report.export",
            {"format": "json", "period_label": "2026-12"},
            self.non_root_peer,
        )
        self.assertEqual(json_exp["format"], "json")
        self.assertTrue(json_exp["privacy_redacted"])
        self.assertTrue(json_exp["filename"].endswith(".json"))
        self.assertEqual(json_exp["content_type"], "application/json; charset=utf-8")

        html_exp, *_ = self.worker._handle_operation(
            "report.export",
            {"format": "html", "period_label": "2026-12"},
            self.non_root_peer,
        )
        self.assertEqual(html_exp["format"], "html")
        self.assertTrue(html_exp["privacy_redacted"])
        self.assertTrue(html_exp["filename"].endswith(".html"))
        self.assertEqual(html_exp["content_type"], "text/html; charset=utf-8")
        self.assertNotIn("<script>alert(1)</script>", html_exp["content"])

        store = self.worker._maintenance_store()
        store.record_run({"task_id": "daily-diagnose", "status": "OK", "started_at": "2026-12-01T10:00:00Z"})
        store.record_run({"task_id": "weekly-storage", "status": "FAILED", "started_at": "2026-12-01T11:00:00Z"})
        mhist, *_ = self.worker._handle_operation(
            "maintenance.history",
            {"limit": 20, "task_id": "weekly-storage", "status": "FAILED"},
            self.non_root_peer,
        )
        self.assertEqual(len(mhist["runs"]), 1)
        self.assertEqual(mhist["runs"][0]["task_id"], "weekly-storage")


class TestAdminExportApiRoutes(unittest.TestCase):
    def setUp(self) -> None:
        self.main = _load_main_module()

    def test_all_l63_routes_require_session(self) -> None:
        checks = [
            (self.main.api_admin_settings_get, (_fake_request(path="/api/admin/settings"),)),
            (
                self.main.api_admin_settings_update,
                (self.main.AdminSettingsUpdateRequest(cleaning_profile="BALANCED"), _fake_request(path="/api/admin/settings")),
            ),
            (self.main.api_admin_services_status, (_fake_request(path="/api/admin/services"),)),
            (
                self.main.api_maintenance_task_toggle,
                (self.main.MaintenanceTaskToggleRequest(task_id="daily-diag", enabled=True), _fake_request(path="/api/maintenance/tasks/toggle")),
            ),
            (self.main.api_snapshot_verify, (_fake_request(path="/api/snapshots/verify"),)),
            (self.main.api_snapshot_compare, (_fake_request(path="/api/snapshots/compare"),)),
            (self.main.api_reports_export, (_fake_request(path="/api/reports/export"),)),
        ]
        for handler, args in checks:
            with self.assertRaises(self.main.HTTPException) as ctx:
                asyncio.run(handler(*args))
            self.assertEqual(ctx.exception.status_code, 401)

    def test_toggle_maps_permission_and_confirmation_errors(self) -> None:
        dummy_session = object()
        payload = self.main.MaintenanceTaskToggleRequest(task_id="cache-clean", enabled=True, confirm=False)

        with (
            patch.object(self.main, "_require_session", return_value=dummy_session),
            patch.object(
                self.main,
                "_ipc_call",
                return_value={"ok": False, "status": "PERMISSION_DENIED", "reason": "root requis"},
            ),
        ):
            with self.assertRaises(self.main.HTTPException) as ctx:
                asyncio.run(self.main.api_maintenance_task_toggle(payload, _fake_request()))
            self.assertEqual(ctx.exception.status_code, 403)

        with (
            patch.object(self.main, "_require_session", return_value=dummy_session),
            patch.object(
                self.main,
                "_ipc_call",
                return_value={"ok": False, "status": "CONFIRMATION_REQUIRED", "reason": "confirmez"},
            ),
        ):
            with self.assertRaises(self.main.HTTPException) as ctx:
                asyncio.run(self.main.api_maintenance_task_toggle(payload, _fake_request()))
            self.assertEqual(ctx.exception.status_code, 409)

    def test_export_rejects_invalid_format_and_delegates_valid(self) -> None:
        dummy_session = object()
        with patch.object(self.main, "_require_session", return_value=dummy_session):
            with self.assertRaises(self.main.HTTPException) as ctx:
                asyncio.run(self.main.api_reports_export(_fake_request(), format="csv"))
            self.assertEqual(ctx.exception.status_code, 400)

        calls: list[tuple[str, tuple, dict]] = []

        async def _fake_ipc(_req, _sess, method_name: str, *args, **kwargs):
            calls.append((method_name, args, kwargs))
            return {"ok": True}

        with (
            patch.object(self.main, "_require_session", return_value=dummy_session),
            patch.object(self.main, "_ipc_call", side_effect=_fake_ipc),
        ):
            asyncio.run(self.main.api_reports_export(_fake_request(), format="html", period_label="2026-12"))
            asyncio.run(self.main.api_snapshot_verify(_fake_request(), snapshot_id="2026-12-01_120000"))
            asyncio.run(
                self.main.api_snapshot_compare(
                    _fake_request(),
                    base="2026-12-01_120000",
                    target="2026-12-02_120000",
                )
            )
            asyncio.run(
                self.main.api_admin_settings_update(
                    self.main.AdminSettingsUpdateRequest(cleaning_profile="BALANCED", retention_days=60),
                    _fake_request(),
                )
            )

        self.assertEqual(calls[0][0], "export_report")
        self.assertEqual(calls[0][1], ("html",))
        self.assertEqual(calls[0][2], {"period_label": "2026-12"})
        self.assertEqual(calls[1][0], "verify_snapshot")
        self.assertEqual(calls[2][0], "compare_snapshots")
        self.assertEqual(calls[3][0], "update_admin_settings")


class TestAdminExportFunctionalUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = INDEX_HTML.read_text(encoding="utf-8")
        cls.css = STYLE_CSS.read_text(encoding="utf-8")
        cls.js = APP_JS.read_text(encoding="utf-8")

    def test_l63_controls_present_and_single_host(self) -> None:
        for el_id in (
            "snapshot-verify-result",
            "snap-compare-base",
            "snap-compare-target",
            "btn-compare-snapshots",
            "snap-compare-result",
            "hist-filter-mode",
            "hist-filter-search",
            "btn-hist-filter",
            "mhist-filter-task",
            "mhist-filter-status",
            "btn-mhist-filter",
            "btn-export-report-json",
            "btn-export-report-html",
            "admin-settings-form",
            "cfg-profile",
            "cfg-retention-days",
            "cfg-min-keep",
            "cfg-max-total-mb",
            "cfg-diag-limit",
            "btn-save-settings",
            "admin-services-body",
            "admin-permissions-body",
        ):
            self.assertIn(f'id="{el_id}"', self.html)

        self.assertNotIn("multi-machine", self.html.lower())
        self.assertNotIn("remote_host", self.html.lower())

    def test_ui_security_hygiene_preserved(self) -> None:
        self.assertNotRegex(self.html, re.compile(r"\son(click|change|submit|input)=", re.IGNORECASE))
        self.assertNotIn("style=", self.html)
        self.assertNotRegex(self.html, re.compile(r"https?://", re.IGNORECASE))
        self.assertNotRegex(self.css, re.compile(r"https?://", re.IGNORECASE))
        self.assertIn("escapeHtml(", self.js)
        self.assertIn("X-CSRF-Token", self.js)
        self.assertIn("triggerBlobDownload", self.js)
        self.assertNotIn("localStorage", self.js)
        self.assertNotIn("sessionStorage", self.js)


if __name__ == "__main__":
    unittest.main()
