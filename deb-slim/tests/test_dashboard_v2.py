"""Tests API et fonctionnels du Dashboard 2.0 (L6.2)."""

from __future__ import annotations

import asyncio
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deb_slim.ipc_protocol import READ_OPERATIONS, IPCError, validate_operation_params
from deb_slim.worker import DebSlimWorker, PeerIdentity
from tests.test_api import _fake_request, _load_main_module

REPO_ROOT = Path(__file__).resolve().parents[1]
INDEX_HTML = REPO_ROOT / "templates" / "index.html"
STYLE_CSS = REPO_ROOT / "static" / "style.css"
APP_JS = REPO_ROOT / "static" / "app.js"

EXPECTED_TABS = (
    "overview",
    "diagnostics",
    "storage",
    "packages",
    "security",
    "snapshots",
    "maintenance",
    "history",
    "config",
)


class TestDashboardV2IPCAndWorker(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.rules = self.tmp / "rules.yaml"
        self.rules.write_text("protected_paths: []\nprotected_packages: []\n", encoding="utf-8")
        self.worker = DebSlimWorker(
            socket_path=self.tmp / "worker.sock",
            lock_path=self.tmp / "worker.lock",
            audit_log_path=self.tmp / "audit.jsonl",
            rules_path=self.rules,
            history_path=self.tmp / "history.jsonl",
            diagnostics_history_path=self.tmp / "diag-history.jsonl",
            maintenance_state_dir=self.tmp / "maintenance",
            allowed_uids=frozenset({os.getuid()}),
        )
        self.peer = PeerIdentity(pid=os.getpid(), uid=os.getuid(), gid=os.getgid())

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_new_operations_are_read_only_and_validated(self) -> None:
        for op in (
            "overview.get",
            "maintenance.status",
            "maintenance.history",
            "snapshots.providers",
            "security.status",
        ):
            self.assertIn(op, READ_OPERATIONS)

        self.assertEqual(validate_operation_params("overview.get", {}), {})
        self.assertEqual(validate_operation_params("maintenance.status", {}), {})
        self.assertEqual(validate_operation_params("snapshots.providers", {}), {})
        self.assertEqual(validate_operation_params("security.status", {}), {})
        self.assertEqual(validate_operation_params("maintenance.history", {}), {"limit": 50})
        self.assertEqual(validate_operation_params("maintenance.history", {"limit": 10}), {"limit": 10})

        with self.assertRaises(IPCError):
            validate_operation_params("overview.get", {"extra": True})
        with self.assertRaises(IPCError):
            validate_operation_params("maintenance.history", {"limit": 999})
        with self.assertRaises(IPCError):
            validate_operation_params("maintenance.history", {"limit": True})

    def test_overview_honestly_reports_failing_collectors(self) -> None:
        with (
            patch("deb_slim.worker.get_disk_usage", side_effect=OSError("disk error")),
            patch("deb_slim.worker.top_home_directories", side_effect=OSError("home error")),
            patch("deb_slim.worker.list_snapshots", side_effect=OSError("snap error")),
            patch.object(self.worker, "_read_proc_memory", side_effect=OSError("mem error")),
        ):
            result, _sha, _jti, _job = self.worker._handle_operation("overview.get", {}, self.peer)

        self.assertTrue(result["read_only"])
        self.assertIn("collected_at", result)
        self.assertIsNone(result["disk"])
        self.assertIsNone(result["top_home"])
        self.assertIsNone(result["home_totals"])
        self.assertIsNone(result["memory"])
        self.assertIsNone(result["latest_snapshot"])
        self.assertIsNone(result["anomalies"])
        missing_sources = {m["source"] for m in result["missing_sources"]}
        self.assertTrue({"disk", "home_scan", "memory", "snapshots", "diagnostics"}.issubset(missing_sources))

    def test_overview_returns_real_structure_without_invented_anomalies(self) -> None:
        with patch("deb_slim.worker.list_snapshots", return_value=[]):
            result, _sha, _jti, _job = self.worker._handle_operation("overview.get", {}, self.peer)

        self.assertTrue(result["read_only"])
        self.assertIn(result["overall_health"], {"OK", "WARNING", "FAIL", "CRITICAL", "UNKNOWN"})
        self.assertEqual(result["snapshots_count"], 0)
        self.assertIsNone(result["latest_snapshot"])
        self.assertIsNone(result["anomalies"])
        self.assertIsNotNone(result["maintenance"])
        self.assertIn("total_tasks", result["maintenance"])

    def test_snapshots_providers_stays_separate_from_dpkg(self) -> None:
        result, _sha, _jti, _job = self.worker._handle_operation("snapshots.providers", {}, self.peer)
        self.assertTrue(result["read_only"])
        self.assertFalse(result["mixed_with_dpkg_snapshots"])
        self.assertFalse(result["default_enabled"])
        self.assertIn("btrfs", result["providers"])
        self.assertIn("lvm", result["providers"])

    def test_maintenance_status_and_history_read_only(self) -> None:
        st, *_ = self.worker._handle_operation("maintenance.status", {}, self.peer)
        self.assertTrue(st["read_only"])
        self.assertIn("collected_at", st)
        self.assertIn("status", st)
        self.assertEqual(st["status"]["tasks_count"], 6)

        hist, *_ = self.worker._handle_operation("maintenance.history", {"limit": 15}, self.peer)
        self.assertTrue(hist["read_only"])
        self.assertEqual(hist["limit"], 15)
        self.assertIsInstance(hist["runs"], list)
        self.assertIsInstance(hist["notifications"], list)

    def test_security_status_returns_immutable_protections(self) -> None:
        sec, *_ = self.worker._handle_operation("security.status", {}, self.peer)
        self.assertTrue(sec["read_only"])
        self.assertTrue(sec["web_read_only"])
        self.assertGreater(len(sec["protected_paths"]), 0)
        self.assertGreater(len(sec["protected_packages"]), 0)
        self.assertGreater(len(sec["gnome_critical_packages"]), 0)
        self.assertEqual(len(sec["privileges_model"]), 3)


class TestDashboardV2ApiRoutes(unittest.TestCase):
    def setUp(self) -> None:
        self.main = _load_main_module()

    def test_all_new_routes_require_session(self) -> None:
        checks = [
            (self.main.api_overview, _fake_request(path="/api/overview")),
            (self.main.api_maintenance_status, _fake_request(path="/api/maintenance/status")),
            (self.main.api_maintenance_history, _fake_request(path="/api/maintenance/history")),
            (self.main.api_snapshot_providers, _fake_request(path="/api/snapshots/providers")),
            (self.main.api_security_status, _fake_request(path="/api/security/status")),
        ]
        for handler, req in checks:
            with self.assertRaises(self.main.HTTPException) as ctx:
                asyncio.run(handler(req))
            self.assertEqual(ctx.exception.status_code, 401)

    def test_new_routes_delegate_strictly_to_ipc(self) -> None:
        dummy_session = object()
        calls: list[tuple[str, dict]] = []

        async def _fake_ipc(_req, _sess, method_name: str, **kwargs):
            calls.append((method_name, kwargs))
            return {"ok": True, "method": method_name}

        with (
            patch.object(self.main, "_require_session", return_value=dummy_session),
            patch.object(self.main, "_ipc_call", side_effect=_fake_ipc),
        ):
            asyncio.run(self.main.api_overview(_fake_request(path="/api/overview")))
            asyncio.run(self.main.api_maintenance_status(_fake_request(path="/api/maintenance/status")))
            asyncio.run(self.main.api_maintenance_history(_fake_request(path="/api/maintenance/history"), limit=999))
            asyncio.run(self.main.api_snapshot_providers(_fake_request(path="/api/snapshots/providers")))
            asyncio.run(self.main.api_security_status(_fake_request(path="/api/security/status")))

        self.assertEqual(
            calls,
            [
                ("get_overview", {}),
                ("get_maintenance_status", {}),
                ("list_maintenance_history", {"limit": 200}),
                ("get_snapshot_providers", {}),
                ("get_security_status", {}),
            ],
        )


class TestDashboardV2FunctionalUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = INDEX_HTML.read_text(encoding="utf-8")
        cls.css = STYLE_CSS.read_text(encoding="utf-8")
        cls.js = APP_JS.read_text(encoding="utf-8")

    def test_nine_views_and_panels_present(self) -> None:
        for tab in EXPECTED_TABS:
            self.assertIn(f'data-tab="{tab}"', self.html)
            self.assertIn(f'id="tab-{tab}"', self.html)

    def test_overview_kpis_and_missing_indicators_present(self) -> None:
        for kpi_id in (
            "overview-collected-at",
            "overview-missing",
            "kpi-health",
            "kpi-disk",
            "kpi-memory",
            "kpi-alerts",
            "kpi-anomalies",
            "kpi-reclaimable",
            "kpi-snapshot",
            "kpi-maintenance",
        ):
            self.assertIn(f'id="{kpi_id}"', self.html)

    def test_security_safeguards_preserved_in_ui(self) -> None:
        self.assertIn("escapeHtml(", self.js)
        self.assertIn("X-CSRF-Token", self.js)
        self.assertIn("X-Requested-With", self.js)
        self.assertNotIn("localStorage", self.js)
        self.assertNotIn("sessionStorage", self.js)
        self.assertIn('id="apply-modal"', self.html)
        self.assertIn('id="restore-modal"', self.html)
        self.assertNotRegex(self.html, re.compile(r"\son(click|change|submit|input)=", re.IGNORECASE))
        self.assertNotRegex(self.html, re.compile(r"https?://", re.IGNORECASE))
        self.assertNotRegex(self.css, re.compile(r"https?://", re.IGNORECASE))
        self.assertNotIn("style=", self.html)
        self.assertIn("full_system_restore_capable: false", self.html)
        self.assertIn("EXPERIMENTAL_DISABLED", self.html)

    def test_accessibility_and_responsive_features(self) -> None:
        self.assertIn("skip-link", self.html)
        self.assertIn('aria-current="page"', self.html)
        self.assertIn("btn-nav-toggle", self.html)
        self.assertIn("prefers-reduced-motion", self.css)
        self.assertIn(":focus-visible", self.css)
        self.assertIn("aria-busy", self.js)
        self.assertIn("Escape", self.js)
        self.assertIn("tabular-nums", self.css)


if __name__ == "__main__":
    unittest.main()
