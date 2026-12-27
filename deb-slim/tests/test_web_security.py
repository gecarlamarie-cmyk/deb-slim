"""Tests d'intégration et de sécurité web L1.3 (auth, CSRF, IPC réel, isolation)."""

from __future__ import annotations

import ast
import asyncio
import json
import os
import tempfile
import threading
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app.auth import AuthVerifier, SessionStore, hash_admin_token, verify_admin_token_hash
from deb_slim.ipc_protocol import ERR_INVALID_FRAME, IPCError
from deb_slim.worker import DebSlimWorker
from tests.test_api import _fake_request, _load_main_module


class TestAuthModule(unittest.TestCase):
    def test_scrypt_hash_and_verify(self) -> None:
        encoded = hash_admin_token("local-secret-token-123")
        self.assertTrue(encoded.startswith("scrypt$"))
        self.assertTrue(verify_admin_token_hash("local-secret-token-123", encoded))
        self.assertFalse(verify_admin_token_hash("wrong-token", encoded))
        self.assertFalse(verify_admin_token_hash("local-secret-token-123", "plaintext$bad"))
        self.assertFalse(verify_admin_token_hash("", encoded))

    def test_auth_verifier_reads_hash_file_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="deb-slim-auth-") as td:
            missing = Path(td) / "missing.hash"
            v_missing = AuthVerifier(hash_file=missing)
            with patch.dict(os.environ, {"DEB_SLIM_ADMIN_TOKEN": ""}, clear=False):
                self.assertFalse(v_missing.is_configured())
                self.assertFalse(v_missing.verify("anything"))

            hash_file = Path(td) / "web-auth.hash"
            hash_file.write_text(hash_admin_token("tok-ok-999") + "\n", encoding="utf-8")
            v_ok = AuthVerifier(hash_file=hash_file)
            with patch.dict(os.environ, {"DEB_SLIM_ADMIN_TOKEN": ""}, clear=False):
                self.assertTrue(v_ok.is_configured())
                self.assertTrue(v_ok.verify("tok-ok-999"))
                self.assertFalse(v_ok.verify("tok-nope"))

    def test_session_store_ttl_csrf_and_cap(self) -> None:
        store = SessionStore(ttl_seconds=10.0, max_sessions=2)
        s1 = store.create(now=100.0)
        s2 = store.create(now=101.0)
        self.assertIsNotNone(store.get(s1.session_id, now=105.0))
        self.assertTrue(store.verify_csrf(s1, s1.csrf_token))
        self.assertFalse(store.verify_csrf(s1, s2.csrf_token))
        self.assertFalse(store.verify_csrf(s1, ""))
        self.assertIsNone(store.get(s1.session_id, now=115.0))

        # Plafond max_sessions=2 : la plus ancienne est évincée.
        s3 = store.create(now=102.0)
        s4 = store.create(now=103.0)
        self.assertIsNone(store.get(s2.session_id, now=104.0))
        self.assertIsNotNone(store.get(s3.session_id, now=104.0))
        self.assertIsNotNone(store.get(s4.session_id, now=104.0))


class TestWebNoDirectPrivilegedAccess(unittest.TestCase):
    def test_web_modules_import_no_privileged_modules(self) -> None:
        forbidden_prefixes = (
            "deb_slim.executor",
            "deb_slim.restore",
            "deb_slim.snapshot",
            "deb_slim.rules_engine",
            "deb_slim.meta_detector",
            "deb_slim.logger",
            "deb_slim.desktop_fixer",
            "deb_slim.os_check",
            "scanner",
            "subprocess",
            "shutil",
            "yaml",
        )
        for rel in ("deb-slim/app/main.py", "deb-slim/app/auth.py"):
            src = Path(rel).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    for pref in forbidden_prefixes:
                        self.assertFalse(
                            node.module == pref or node.module.startswith(pref + "."),
                            f"Import interdit '{node.module}' dans {rel}",
                        )
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        for pref in forbidden_prefixes:
                            self.assertFalse(
                                alias.name == pref or alias.name.startswith(pref + "."),
                                f"Import interdit '{alias.name}' dans {rel}",
                            )
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    self.assertNotIn(
                        node.func.attr,
                        ("system", "popen", "execv", "execve", "rmtree"),
                        f"Appel privilégié interdit '{node.func.attr}' dans {rel}",
                    )

    def test_systemd_web_binds_localhost_only(self) -> None:
        web_unit = Path("deb-slim/packaging/deb-slim-web.service").read_text(encoding="utf-8")
        self.assertIn("User=deb-slim-web", web_unit)
        self.assertIn("Group=deb-slim-ipc", web_unit)
        self.assertIn("--host 127.0.0.1", web_unit)
        self.assertNotIn("0.0.0.0", web_unit)
        self.assertIn("IPAddressDeny=any", web_unit)
        self.assertIn("IPAddressAllow=localhost", web_unit)
        self.assertIn("ProtectSystem=strict", web_unit)
        self.assertIn("ProtectHome=yes", web_unit)
        self.assertIn("NoNewPrivileges=yes", web_unit)


class TestWebRoutesWithRealWorker(unittest.TestCase):
    def setUp(self) -> None:
        self.main = _load_main_module()
        self.main.reset_rate_limiter()
        self.main.session_store.clear()

        self._td = tempfile.TemporaryDirectory(prefix="deb-slim-web-int-")
        self.tmpdir = Path(self._td.name)
        self.socket_path = self.tmpdir / "worker.sock"
        self.rules_path = self.tmpdir / "rules.yaml"
        self.history_path = self.tmpdir / "history.jsonl"
        self.hash_file = self.tmpdir / "web-auth.hash"
        self.rules_path.write_text("version: '1'\nprotected_paths: []\nprotected_packages: []\n", encoding="utf-8")
        self.history_path.write_text(json.dumps({"mode": "DRY_RUN", "removed_count": 0}) + "\n", encoding="utf-8")
        self.admin_token = "admin-test-token-very-secret"
        self.hash_file.write_text(hash_admin_token(self.admin_token) + "\n", encoding="utf-8")

        self.worker = DebSlimWorker(
            socket_path=self.socket_path,
            lock_path=self.tmpdir / "worker.lock",
            audit_log_path=self.tmpdir / "audit.jsonl",
            rules_path=self.rules_path,
            history_path=self.history_path,
            allowed_uids=frozenset({os.getuid()}),
            frame_timeout=2.0,
            idle_timeout=2.0,
            rate_limits={"read": 100, "scan": 10, "simulate": 20, "execute": 10},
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

    def _login(self) -> tuple[str, str]:
        login_req = _fake_request(
            path="/api/auth/login",
            method="POST",
            headers={"host": "127.0.0.1:8000", "x-requested-with": "deb-slim"},
        )
        resp = asyncio.run(self.main.api_auth_login(self.main.LoginRequest(token=self.admin_token), login_req))
        self.assertEqual(resp.status_code, 200)
        cookie_meta = resp.cookies_set[0]
        self.assertTrue(cookie_meta["httponly"])
        self.assertEqual(cookie_meta["samesite"], "strict")
        return cookie_meta["value"], resp.content["csrf_token"]

    def test_all_protected_routes_require_session(self) -> None:
        anon = _fake_request(path="/api/dashboard", method="GET")
        for call in (
            lambda: self.main.api_dashboard(anon),
            lambda: self.main.api_rules(anon),
            lambda: self.main.api_rules_raw_get(anon),
            lambda: self.main.api_rules_raw_save(self.main.RawRulesRequest(content="x: 1\n"), anon),
            lambda: self.main.api_history(anon),
            lambda: self.main.api_snapshots(anon),
            lambda: self.main.api_meta_packages(anon),
            lambda: self.main.api_config_status(anon),
            lambda: self.main.api_scan(self.main.ScanRequest(path="/home"), anon),
            lambda: self.main.api_apply(self.main.ApplyRequest(selected_ids=["apt-clean"], dry_run=True), anon),
            lambda: self.main.api_restore(self.main.RestoreRequest(snapshot=None, dry_run=True), anon),
            lambda: self.main.api_job_status("00000000-0000-4000-8000-000000000000", anon),
        ):
            with self.assertRaises(self.main.HTTPException) as ctx:
                asyncio.run(call())
            self.assertEqual(ctx.exception.status_code, 401)

    def test_security_middleware_csrf_origin_headers_and_login_rate_limit(self) -> None:
        async def _ok_next(_req):
            return self.main.JSONResponse(status_code=200, content={"ok": True})

        # Cross-origin rejected (403)
        evil_origin = _fake_request(
            path="/api/auth/login",
            method="POST",
            headers={"host": "127.0.0.1:8000", "origin": "https://evil.example", "x-requested-with": "deb-slim"},
        )
        r_origin = asyncio.run(self.main.security_middleware(evil_origin, _ok_next))
        self.assertEqual(r_origin.status_code, 403)
        self.assertEqual(r_origin.headers["X-Frame-Options"], "DENY")
        self.assertEqual(r_origin.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(r_origin.headers["Cache-Control"], "no-store")
        self.assertIn("default-src 'self'", r_origin.headers["Content-Security-Policy"])

        # Login missing custom header rejected (403)
        no_hdr = _fake_request(path="/api/auth/login", method="POST", headers={"host": "127.0.0.1:8000"})
        r_hdr = asyncio.run(self.main.security_middleware(no_hdr, _ok_next))
        self.assertEqual(r_hdr.status_code, 403)

        # Login rate limit (5/min)
        self.main.reset_rate_limiter()
        for _ in range(self.main.LOGIN_RATE_LIMIT_MAX_REQUESTS):
            req = _fake_request(
                path="/api/auth/login",
                method="POST",
                headers={"host": "127.0.0.1:8000", "x-requested-with": "deb-slim"},
            )
            self.assertEqual(asyncio.run(self.main.security_middleware(req, _ok_next)).status_code, 200)
        req_over = _fake_request(
            path="/api/auth/login",
            method="POST",
            headers={"host": "127.0.0.1:8000", "x-requested-with": "deb-slim"},
        )
        r_over = asyncio.run(self.main.security_middleware(req_over, _ok_next))
        self.assertEqual(r_over.status_code, 429)

        # Mutating route without matching X-CSRF-Token rejected (403)
        sid, csrf = self._login()
        bad_csrf = _fake_request(
            path="/api/scan",
            method="POST",
            cookies={self.main.SESSION_COOKIE_NAME: sid},
            headers={"host": "127.0.0.1:8000", "x-csrf-token": "wrong"},
        )
        self.assertEqual(asyncio.run(self.main.security_middleware(bad_csrf, _ok_next)).status_code, 403)

        good_csrf = _fake_request(
            path="/api/scan",
            method="POST",
            cookies={self.main.SESSION_COOKIE_NAME: sid},
            headers={"host": "127.0.0.1:8000", "x-csrf-token": csrf},
        )
        self.assertEqual(asyncio.run(self.main.security_middleware(good_csrf, _ok_next)).status_code, 200)

    def test_end_to_end_routes_over_unix_ipc_and_worker_unavailable(self) -> None:
        sid, csrf = self._login()
        req = _fake_request(
            path="/api/rules/raw",
            method="GET",
            cookies={self.main.SESSION_COOKIE_NAME: sid},
            headers={"host": "127.0.0.1:8000", "x-csrf-token": csrf},
        )

        # Configuration / rules.yaml lecture seule
        raw = asyncio.run(self.main.api_rules_raw_get(req))
        self.assertTrue(raw["read_only"])
        self.assertIn("version:", raw["content"])

        cfg = asyncio.run(self.main.api_config_status(req))
        self.assertTrue(cfg["rules_read_only"])
        self.assertTrue(cfg["worker_available"])

        # History
        hist = asyncio.run(self.main.api_history(req, limit=10))
        self.assertEqual(len(hist["entries"]), 1)

        # Scan blocks "/"
        with self.assertRaises(self.main.HTTPException) as ctx_scan:
            asyncio.run(self.main.api_scan(self.main.ScanRequest(path="/"), req))
        self.assertEqual(ctx_scan.exception.status_code, 403)

        # Apply dry_run -> execute -> job status through real worker
        fake_rule = SimpleNamespace(id="apt-clean", to_dict=lambda: {"id": "apt-clean"})
        with (
            patch("deb_slim.worker.load_rules_config", return_value={}),
            patch("deb_slim.worker.build_rules_list", return_value=[fake_rule]),
            patch("deb_slim.worker.run_rules", return_value={"status": "OK", "removed_count": 0, "skipped_count": 0, "reclaimed_human": "0 B", "items": []}),
            patch("deb_slim.worker.assert_debian_trixie", return_value=None),
        ):
            dry = asyncio.run(self.main.api_apply(self.main.ApplyRequest(selected_ids=["apt-clean"], dry_run=True), req))
            self.assertIn("plan_token", dry)
            started = asyncio.run(
                self.main.api_apply(
                    self.main.ApplyRequest(
                        selected_ids=["apt-clean"],
                        dry_run=False,
                        plan_token=dry["plan_token"],
                        confirm_irreversible=True,
                    ),
                    req,
                )
            )
            self.assertEqual(started.status_code, 202)
            job_id = started.content["job_id"]
            job = asyncio.run(self.main.api_job_status(job_id, req))
            self.assertIn(job["status"], ("RUNNING", "OK"))

        # Audit log records web channel & opaque session_ref (never raw session cookie or admin token)
        audit_text = (self.tmpdir / "audit.jsonl").read_text(encoding="utf-8")
        self.assertIn('"actor_channel":"web"', audit_text)
        self.assertNotIn(sid, audit_text)
        self.assertNotIn(self.admin_token, audit_text)

        # Worker unavailable maps to HTTP 503 cleanly
        with patch.dict(os.environ, {"DEB_SLIM_WORKER_SOCKET": str(self.tmpdir / "down.sock")}, clear=False):
            with self.assertRaises(self.main.HTTPException) as ctx_down:
                asyncio.run(self.main.api_history(req, limit=10))
            self.assertEqual(ctx_down.exception.status_code, 503)

            cfg_down = asyncio.run(self.main.api_config_status(req))
            self.assertFalse(cfg_down["worker_available"])

        # Logout revokes session
        logout_resp = asyncio.run(self.main.api_auth_logout(req))
        self.assertEqual(logout_resp.status_code, 200)
        self.assertIn(self.main.SESSION_COOKIE_NAME, logout_resp.cookies_deleted)
        with self.assertRaises(self.main.HTTPException) as ctx_after:
            asyncio.run(self.main.api_history(req, limit=10))
        self.assertEqual(ctx_after.exception.status_code, 401)


if __name__ == "__main__":
    unittest.main()
