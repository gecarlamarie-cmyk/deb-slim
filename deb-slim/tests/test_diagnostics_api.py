"""Tests d'intégration L2.3 : IPC worker, routes API, confidentialité, historique et CLI."""

from __future__ import annotations

import asyncio
import io
import json
import os
import stat
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from app.auth import AuthVerifier, hash_admin_token
from deb_slim import cli
from deb_slim.diagnostics.models import (
    CheckStatus,
    RemediationInfo,
    RemediationKind,
    Severity,
    build_dashboard_summary,
    make_check,
    summarize_module,
    summarize_report,
)
from deb_slim.diagnostics.redaction import sanitize_diagnostic_payload
from deb_slim.ipc_client import DebSlimIPCClient
from deb_slim.ipc_protocol import (
    ERR_INVALID_PARAMS,
    ERR_NOT_FOUND,
    ERR_RATE_LIMITED,
    IPCError,
    validate_operation_params,
)
from deb_slim.worker import DebSlimWorker
from tests.test_api import _fake_request, _load_main_module


def _fake_module(module: str, check_id: str, *, status=CheckStatus.OK, severity=Severity.INFO, metrics=None):
    return summarize_module(
        module,
        [
            make_check(
                check_id=check_id,
                module=module,
                title=f"Check {check_id}",
                description="desc",
                status=status,
                severity=severity,
                metrics=metrics if metrics is not None else {"value": 1},
                explanation=f"Explication {check_id}",
                recommendation="Aucune action.",
                remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
                source="mock",
            )
        ],
        duration_ms=2,
    )


class TestDiagnosticsSanitizationAndDashboard(unittest.TestCase):
    def test_sanitize_removes_sensitive_keys_and_secrets_in_strings(self) -> None:
        raw = {
            "ok": True,
            "count": 3,
            "env": {"SECRET_KEY": "do-not-leak"},
            "environ": "PATH=/bin",
            "api_key": "sk-123456789",
            "nested": {
                "auth_token": "tok-abc",
                "note": "Bearer xyz987654321 password=mysecret deb_slim_session=cookie123",
                "custom_password": "hidden",
            },
        }
        cleaned = sanitize_diagnostic_payload(raw)
        assert isinstance(cleaned, dict)
        self.assertEqual(cleaned["env"], "[REDACTED]")
        self.assertEqual(cleaned["environ"], "[REDACTED]")
        self.assertEqual(cleaned["api_key"], "[REDACTED]")
        self.assertEqual(cleaned["nested"]["auth_token"], "[REDACTED]")
        self.assertEqual(cleaned["nested"]["custom_password"], "[REDACTED]")
        note = cleaned["nested"]["note"]
        self.assertNotIn("mysecret", note)
        self.assertNotIn("xyz987654321", note)
        self.assertNotIn("cookie123", note)
        self.assertNotIn("do-not-leak", json.dumps(cleaned))

    def test_build_dashboard_summary_scores_and_highlights(self) -> None:
        mods = [
            _fake_module("storage", "storage.disk_usage", status=CheckStatus.WARNING, severity=Severity.WARNING, metrics={"max_used_percent": 82.5}),
            _fake_module("memory", "memory.ram_usage", metrics={"available_percent": 61.0}),
            _fake_module("kernel", "kernel.reboot_required", status=CheckStatus.WARNING, severity=Severity.WARNING, metrics={"reboot_required": True}),
            _fake_module("apt", "apt.pending_updates", status=CheckStatus.FAIL, severity=Severity.CRITICAL, metrics={"upgradable_count": 4, "security_count": 2}),
        ]
        rep = summarize_report(mods, os_supported=True, os_detail="13.0", duration_ms=15).to_dict()
        dash = build_dashboard_summary(rep)
        self.assertEqual(dash["health_score"], 70)  # 100 - 20 (1 FAIL) - 10 (2 WARNING)
        self.assertTrue(dash["highlights"]["reboot_required"])
        self.assertEqual(dash["highlights"]["pending_updates"], {"upgradable_count": 4, "security_count": 2})
        self.assertEqual(dash["highlights"]["disk_max_used_percent"], 82.5)
        self.assertEqual(dash["highlights"]["ram_available_percent"], 61.0)
        self.assertEqual(dash["alerts"][0]["id"], "apt.pending_updates")
        self.assertEqual(len(dash["modules"]), 4)


class TestDiagnosticsIPCProtocol(unittest.TestCase):
    def test_valid_and_invalid_params(self) -> None:
        self.assertEqual(validate_operation_params("diagnostics.run", {}), {"categories": None, "refresh": False})
        self.assertEqual(
            validate_operation_params("diagnostics.run", {"categories": ["storage", "storage", "cpu"], "refresh": True}),
            {"categories": ["storage", "cpu"], "refresh": True},
        )
        self.assertEqual(
            validate_operation_params("diagnostics.category", {"category": "storage", "refresh": True}),
            {"category": "storage", "refresh": True},
        )
        self.assertEqual(
            validate_operation_params("diagnostics.get_check", {"check_id": "storage.disk_usage"}),
            {"check_id": "storage.disk_usage"},
        )
        self.assertEqual(validate_operation_params("diagnostics.history", {"limit": 10}), {"limit": 10})

        bad_cases = [
            ("diagnostics.run", {"categories": []}),
            ("diagnostics.run", {"categories": ["bogus"]}),
            ("diagnostics.run", {"extra": 1}),
            ("diagnostics.category", {"category": "nope"}),
            ("diagnostics.category", {"category": "storage", "refresh": "yes"}),
            ("diagnostics.get_check", {"check_id": "../etc/shadow"}),
            ("diagnostics.get_check", {"check_id": "unknown.check"}),
            ("diagnostics.get_check", {"check_id": "storage"}),
            ("diagnostics.history", {"limit": 0}),
            ("diagnostics.history", {"limit": 101}),
            ("diagnostics.history", {"limit": True}),
        ]
        for op, params in bad_cases:
            with self.subTest(op=op, params=params):
                with self.assertRaises(IPCError) as ctx:
                    validate_operation_params(op, params)
                self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)


class TestDiagnosticsAPIAndWorkerIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.main = _load_main_module()
        self.main.reset_rate_limiter()
        self.main.session_store.clear()

        self._td = tempfile.TemporaryDirectory(prefix="deb-slim-diag-api-")
        self.tmpdir = Path(self._td.name)
        self.socket_path = self.tmpdir / "worker.sock"
        self.rules_path = self.tmpdir / "rules.yaml"
        self.diag_hist_path = self.tmpdir / "diagnostics-history.jsonl"
        self.hash_file = self.tmpdir / "web-auth.hash"
        self.rules_path.write_text("version: '1'\nprotected_paths: []\nprotected_packages: []\n", encoding="utf-8")
        self.admin_token = "admin-diag-secret-token-xyz"
        self.hash_file.write_text(hash_admin_token(self.admin_token) + "\n", encoding="utf-8")

        self.worker = DebSlimWorker(
            socket_path=self.socket_path,
            lock_path=self.tmpdir / "worker.lock",
            audit_log_path=self.tmpdir / "audit.jsonl",
            rules_path=self.rules_path,
            history_path=self.tmpdir / "history.jsonl",
            diagnostics_history_path=self.diag_hist_path,
            allowed_uids=frozenset({os.getuid()}),
            frame_timeout=2.0,
            idle_timeout=2.0,
            rate_limits={"read": 100, "diagnose": 5, "scan": 10, "simulate": 10, "execute": 5},
        )
        self.worker.start()
        self._thread = threading.Thread(target=self.worker.serve_forever, daemon=True)
        self._thread.start()

        self._env_patch = patch.dict(
            os.environ,
            {
                "DEB_SLIM_WORKER_SOCKET": str(self.socket_path),
                "DEB_SLIM_AUTH_HASH_FILE": str(self.hash_file),
                "DEB_SLIM_ADMIN_TOKEN": "",
                "SUPER_SECRET_ENV_PROBE": "ENV_PROBE_VALUE_NEVER_EXPOSED",
            },
            clear=False,
        )
        self._env_patch.start()
        self._verifier_patch = patch.object(self.main, "auth_verifier", AuthVerifier(hash_file=self.hash_file))
        self._verifier_patch.start()

    def tearDown(self) -> None:
        self._verifier_patch.stop()
        self._env_patch.stop()
        self.worker.stop()
        self._thread.join(timeout=3.0)
        self._td.cleanup()

    def _auth_req(self, path: str = "/api/diagnostics"):
        sess = self.main.session_store.create()
        return _fake_request(
            path=path,
            method="GET",
            cookies={self.main.SESSION_COOKIE_NAME: sess.session_id},
            headers={"host": "127.0.0.1:8000", "x-csrf-token": sess.csrf_token},
        )

    def test_diagnostic_routes_require_authentication(self) -> None:
        anon = _fake_request(path="/api/diagnostics", method="GET")
        for call in (
            lambda: self.main.api_diagnostics_all(anon),
            lambda: self.main.api_diagnostics_history(anon),
            lambda: self.main.api_diagnostics_item("storage", anon),
            lambda: self.main.api_diagnostics_item("storage.disk_usage", anon),
            lambda: self.main.api_diagnostics_item("invalid", anon),
        ):
            with self.assertRaises(self.main.HTTPException) as ctx:
                asyncio.run(call())
            self.assertEqual(ctx.exception.status_code, 401)

    def test_full_api_flow_privacy_cache_history_and_errors(self) -> None:
        req = self._auth_req()
        leaky_mod = _fake_module(
            "storage",
            "storage.disk_usage",
            status=CheckStatus.WARNING,
            severity=Severity.WARNING,
            metrics={
                "max_used_percent": 85.0,
                "password": "SHOULD_NOT_APPEAR_PASSWORD",
                "env": {"SECRET": "SHOULD_NOT_APPEAR_ENV"},
                "note": "token=SHOULD_NOT_APPEAR_TOKEN",
            },
        )
        fake_full = summarize_report([leaky_mod], os_supported=True, os_detail="13.0", duration_ms=5).to_dict()

        with (
            patch("deb_slim.worker.get_diagnostic_report", return_value=fake_full) as mock_get,
            patch("deb_slim.worker.run_diagnostic", return_value=leaky_mod) as mock_single,
            patch("deb_slim.worker.is_debian_trixie", return_value=(True, "13.0")),
        ):
            # 1. GET /api/diagnostics
            res = asyncio.run(self.main.api_diagnostics_all(req, refresh=False, categories=None))
            self.assertTrue(res["read_only"])
            self.assertIn("dashboard", res)
            self.assertEqual(res["dashboard"]["health_score"], 95)
            dumped = json.dumps(res)
            for forbidden in (
                "SHOULD_NOT_APPEAR_PASSWORD",
                "SHOULD_NOT_APPEAR_ENV",
                "SHOULD_NOT_APPEAR_TOKEN",
                "ENV_PROBE_VALUE_NEVER_EXPOSED",
                self.admin_token,
            ):
                self.assertNotIn(forbidden, dumped)
            mock_get.assert_called_once()

            # 2. Cache hit sur GET /api/diagnostics/{category}
            cat_res = asyncio.run(self.main.api_diagnostics_item("storage", req))
            self.assertEqual(cat_res["module"], "storage")
            mock_single.assert_not_called()

            # 3. GET /api/diagnostics/{id} (existant et inexistant)
            chk_res = asyncio.run(self.main.api_diagnostics_item("storage.disk_usage", req))
            self.assertEqual(chk_res["check"]["id"], "storage.disk_usage")

            with self.assertRaises(self.main.HTTPException) as ctx_404:
                asyncio.run(self.main.api_diagnostics_item("storage.unknown_check", req))
            self.assertEqual(ctx_404.exception.status_code, 404)

            # 4. Rejets de validation (400)
            for bad in ("bogus", "../etc/shadow", "bad.id.format"):
                with self.assertRaises(self.main.HTTPException) as ctx_400:
                    asyncio.run(self.main.api_diagnostics_item(bad, req))
                self.assertEqual(ctx_400.exception.status_code, 400)

            with self.assertRaises(self.main.HTTPException) as ctx_cat:
                asyncio.run(self.main.api_diagnostics_all(req, categories="storage,nope"))
            self.assertEqual(ctx_cat.exception.status_code, 400)

            # 5. Historique compact + permissions 0640
            hist = asyncio.run(self.main.api_diagnostics_history(req, limit=10))
            self.assertEqual(hist["count"], 1)
            self.assertEqual(hist["entries"][0]["trigger"], "web")
            hist_text = self.diag_hist_path.read_text(encoding="utf-8")
            self.assertNotIn("SHOULD_NOT_APPEAR", hist_text)
            mode = stat.S_IMODE(self.diag_hist_path.stat().st_mode)
            self.assertEqual(mode, 0o640)

            # 6. Worker indisponible -> HTTP 503
            with patch.dict(os.environ, {"DEB_SLIM_WORKER_SOCKET": str(self.tmpdir / "down.sock")}, clear=False):
                with self.assertRaises(self.main.HTTPException) as ctx_down:
                    asyncio.run(self.main.api_diagnostics_all(req))
                self.assertEqual(ctx_down.exception.status_code, 503)

    def test_worker_diagnose_rate_limit(self) -> None:
        client = DebSlimIPCClient(self.socket_path, actor={"channel": "web", "session_ref": "s1", "remote_addr": "127.0.0.1"})
        fake_mod = _fake_module("cpu", "cpu.uptime")
        with patch("deb_slim.worker.run_diagnostic", return_value=fake_mod), \
                patch("deb_slim.worker.is_debian_trixie", return_value=(True, "13.0")):
            for _ in range(5):
                client.run_diagnostic_category("cpu", refresh=False)
            with self.assertRaises(IPCError) as ctx:
                client.run_diagnostic_category("cpu", refresh=False)
            self.assertEqual(ctx.exception.code, ERR_RATE_LIMITED)

    def test_cli_uses_worker_ipc_and_falls_back_cleanly(self) -> None:
        fake_mod = _fake_module("storage", "storage.disk_usage")
        fake_rep = summarize_report([fake_mod], os_supported=True, os_detail="13.0", duration_ms=4).to_dict()
        buf = io.StringIO()
        with patch("deb_slim.worker.get_diagnostic_report", return_value=fake_rep), redirect_stdout(buf):
            rc = cli.main(["diagnose", "--category", "storage", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["collected_via"], "worker")
        self.assertNotIn("ENV_PROBE_VALUE_NEVER_EXPOSED", buf.getvalue())

        # Repli local propre si le socket n'existe pas
        buf_local = io.StringIO()
        with (
            patch.dict(os.environ, {"DEB_SLIM_WORKER_SOCKET": str(self.tmpdir / "missing.sock")}, clear=False),
            patch.object(cli, "run_all_diagnostics", return_value=summarize_report([fake_mod], os_supported=False, os_detail="12.15", duration_ms=2)),
            redirect_stdout(buf_local),
        ):
            rc_local = cli.main(["diagnose", "--category", "storage", "--json"])
        self.assertEqual(rc_local, 0)
        parsed_local = json.loads(buf_local.getvalue())
        self.assertEqual(parsed_local["collected_via"], "local")


if __name__ == "__main__":
    unittest.main()
