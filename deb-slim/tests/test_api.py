"""Tests unitaires des helpers de sécurité et des routes IPC de app/main.py."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch


def _load_main_module():
    """Charge app.main, avec stubs minimaux si FastAPI n'est pas installé."""
    if "app.main" in sys.modules:
        return sys.modules["app.main"]

    if importlib.util.find_spec("fastapi") is not None:
        import app.main as main_mod  # type: ignore[import-not-found]
        return main_mod

    fastapi_mod = types.ModuleType("fastapi")

    class _DummyHTTPException(Exception):
        def __init__(self, status_code: int, detail: str = "") -> None:
            super().__init__(detail)
            self.status_code = status_code
            self.detail = detail

    class _DummyFastAPI:
        def __init__(self, *args, **kwargs) -> None:
            self.state = types.SimpleNamespace()

        def middleware(self, *_a, **_k):
            return lambda fn: fn

        def mount(self, *_a, **_k) -> None:
            pass

        def get(self, *_a, **_k):
            return lambda fn: fn

        def post(self, *_a, **_k):
            return lambda fn: fn

    fastapi_mod.FastAPI = _DummyFastAPI  # type: ignore[attr-defined]
    fastapi_mod.HTTPException = _DummyHTTPException  # type: ignore[attr-defined]
    fastapi_mod.Request = object  # type: ignore[attr-defined]

    class _DummyJSONResponse:
        def __init__(self, content=None, status_code: int = 200, headers: dict | None = None) -> None:
            self.content = content
            self.status_code = status_code
            self.headers = dict(headers or {})
            self.cookies_set: list[dict] = []
            self.cookies_deleted: list[str] = []

        def set_cookie(self, **kwargs) -> None:
            self.cookies_set.append(kwargs)

        def delete_cookie(self, key: str, **_kwargs) -> None:
            self.cookies_deleted.append(key)

    responses_mod = types.ModuleType("fastapi.responses")
    responses_mod.HTMLResponse = object  # type: ignore[attr-defined]
    responses_mod.JSONResponse = _DummyJSONResponse  # type: ignore[attr-defined]

    staticfiles_mod = types.ModuleType("fastapi.staticfiles")
    staticfiles_mod.StaticFiles = lambda **_k: None  # type: ignore[attr-defined]

    templating_mod = types.ModuleType("fastapi.templating")
    templating_mod.Jinja2Templates = lambda **_k: None  # type: ignore[attr-defined]

    pydantic_mod = types.ModuleType("pydantic")

    class _BaseModel:
        def __init__(self, **kwargs) -> None:
            for k, v in kwargs.items():
                setattr(self, k, v)

    pydantic_mod.BaseModel = _BaseModel  # type: ignore[attr-defined]
    pydantic_mod.Field = lambda default=None, **_k: default  # type: ignore[attr-defined]

    with patch.dict(
        sys.modules,
        {
            "fastapi": fastapi_mod,
            "fastapi.responses": responses_mod,
            "fastapi.staticfiles": staticfiles_mod,
            "fastapi.templating": templating_mod,
            "pydantic": pydantic_mod,
        },
    ):
        import app.main as main_mod  # type: ignore[import-not-found]
        return main_mod


def _fake_request(
    *,
    path: str = "/api/dashboard",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    client_host: str = "127.0.0.1",
    scheme: str = "http",
):
    return types.SimpleNamespace(
        url=types.SimpleNamespace(path=path, scheme=scheme),
        method=method,
        headers={k.lower(): v for k, v in (headers or {}).items()},
        cookies=dict(cookies or {}),
        client=types.SimpleNamespace(host=client_host),
        app=types.SimpleNamespace(state=types.SimpleNamespace(os_version="Debian 13 (trixie)")),
    )


class TestApiSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.main = _load_main_module()
        self.main.reset_rate_limiter()
        self.main.session_store.clear()

    def _make_auth_request(self, **kwargs):
        sess = self.main.session_store.create()
        cookies = dict(kwargs.pop("cookies", {}))
        cookies[self.main.SESSION_COOKIE_NAME] = sess.session_id
        headers = dict(kwargs.pop("headers", {}))
        headers.setdefault("x-csrf-token", sess.csrf_token)
        headers.setdefault("host", "127.0.0.1:8000")
        return _fake_request(cookies=cookies, headers=headers, **kwargs), sess

    def test_scan_blocks_root_and_path_traversal(self) -> None:
        dangerous_paths = [
            "/",
            "../../etc/passwd",
            "/home/../../etc/shadow",
            "/etc/passwd",
            "/root/.ssh",
            "/proc/self/environ",
            "relative/path",
            "/home/\x00evil",
        ]
        for bad in dangerous_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError, msg=f"Devrait être bloqué : {bad}"):
                    self.main.validate_scan_path(bad)

    def test_scan_allows_safe_roots_without_root_fs(self) -> None:
        for ok_path in ("/home", "/usr", "/var", "/opt"):
            resolved = self.main.validate_scan_path(ok_path)
            self.assertEqual(resolved, Path(ok_path).resolve())

    def test_rate_limiter_blocks_and_prunes_stale_buckets(self) -> None:
        limit = self.main.RATE_LIMIT_MAX_REQUESTS
        for _ in range(limit):
            allowed, retry = self.main.check_rate_limit("mut:127.0.0.1", now=100.0)
            self.assertTrue(allowed)
            self.assertEqual(retry, 0)
        allowed, retry = self.main.check_rate_limit("mut:127.0.0.1", now=100.5)
        self.assertFalse(allowed)
        self.assertGreater(retry, 0)
        allowed_later, _ = self.main.check_rate_limit("mut:127.0.0.1", now=161.0)
        self.assertTrue(allowed_later)

    def test_dashboard_returns_home_status_aggregates_via_ipc(self) -> None:
        req, _ = self._make_auth_request(path="/api/dashboard", method="GET")
        scan_result = {
            "directories": [
                {"path": "/home/alice/.cache/uv", "size_bytes": 2048},
                {"path": "/home/alice/.config", "size_bytes": 1024},
            ],
            "total_bytes": 3072,
            "cleanable_bytes": 2048,
            "protected_bytes": 1024,
            "neutral_bytes": 0,
            "total_human": "3.00 KiB",
            "cleanable_human": "2.00 KiB",
            "protected_human": "1.00 KiB",
            "neutral_human": "0 B",
        }

        class _FakeClient:
            def disk_usage(self):
                return {"total_bytes": 1000}

            def top_home(self, limit=10):
                assert limit == 10
                return scan_result

            def list_rules(self):
                return {"rules_path": "/etc/deb-slim/rules.yaml", "rules_sha256": "abc123"}

            def meta_packages_status(self):
                return {"installed": ["gnome"], "gnome_minimal_enabled": False}

        with patch.object(self.main, "make_ipc_client", return_value=_FakeClient()):
            result = asyncio.run(self.main.api_dashboard(req))

        self.assertEqual(result["top_home"], scan_result["directories"])
        self.assertEqual(result["home_totals"]["cleanable_bytes"], 2048)
        self.assertEqual(result["home_totals"]["protected_bytes"], 1024)
        self.assertTrue(result["has_gnome_meta"])
        self.assertIn("Aucun nettoyage", result["home_summary"])

    def test_home_scanner_summarizes_matching_paths_without_parent_double_count(self) -> None:
        from scanner.disk_scanner import top_home_directories

        with tempfile.TemporaryDirectory() as tmpdir:
            user_dir = Path(tmpdir) / "alice"
            uv_dir = user_dir / ".cache" / "uv"
            npm_dir = user_dir / ".npm"
            config_dir = user_dir / ".config"
            for directory in (uv_dir, npm_dir, config_dir, user_dir / "vibe", user_dir / "squashfs-root"):
                directory.mkdir(parents=True, exist_ok=True)
                (directory / "sample.dat").write_bytes(b"x" * 16384)

            result = top_home_directories(
                tmpdir,
                protected_paths=[f"{config_dir}/**"],
                cleanable_patterns=[str(uv_dir), str(npm_dir)],
                include_summary=True,
            )
            if not isinstance(result, dict):
                self.fail("Le scanner doit retourner son résumé demandé.")
            entries = {Path(item["path"]).name: item for item in result["directories"]}
            self.assertEqual(entries[".config"]["protection_status"], "PROTÉGÉ")
            self.assertEqual(entries["uv"]["protection_status"], "NETTOYABLE")
            self.assertEqual(entries[".npm"]["protection_status"], "NETTOYABLE")
            self.assertGreater(result["protected_bytes"], 0)
            self.assertGreater(result["cleanable_bytes"], 0)

    def test_home_scanner_survives_permission_error_on_subdir(self) -> None:
        from scanner.disk_scanner import top_home_directories

        with tempfile.TemporaryDirectory() as tmpdir:
            user_dir = Path(tmpdir) / "alice"
            ok_dir = user_dir / "docs"
            ok_dir.mkdir(parents=True)
            (ok_dir / "file.txt").write_bytes(b"hello")
            (user_dir / ".cache").mkdir()

            original_iterdir = Path.iterdir

            def flaky_iterdir(self_path: Path):
                if self_path == user_dir / ".cache":
                    raise PermissionError("Accès refusé")
                return original_iterdir(self_path)

            with patch.object(Path, "iterdir", autospec=True, side_effect=flaky_iterdir):
                rows = top_home_directories(tmpdir)

            self.assertIsInstance(rows, list)
            self.assertTrue(any(Path(item["path"]).name == "docs" for item in rows))

    def test_api_rules_raw_save_is_disabled_read_only(self) -> None:
        req, _ = self._make_auth_request(path="/api/rules/raw", method="POST")
        payload = self.main.RawRulesRequest(content="protected_paths: []\n")
        with self.assertRaises(self.main.HTTPException) as ctx:
            asyncio.run(self.main.api_rules_raw_save(payload, req))
        self.assertEqual(ctx.exception.status_code, 403)

    def test_api_apply_and_restore_require_plan_token_and_confirmation(self) -> None:
        req, _ = self._make_auth_request(path="/api/apply", method="POST")
        with self.assertRaises(self.main.HTTPException) as ctx1:
            asyncio.run(
                self.main.api_apply(
                    self.main.ApplyRequest(selected_ids=["cache-uv"], dry_run=False, plan_token=None, confirm_irreversible=True),
                    req,
                )
            )
        self.assertEqual(ctx1.exception.status_code, 400)

        with self.assertRaises(self.main.HTTPException) as ctx2:
            asyncio.run(
                self.main.api_apply(
                    self.main.ApplyRequest(selected_ids=["cache-uv"], dry_run=False, plan_token="a" * 32, confirm_irreversible=False),
                    req,
                )
            )
        self.assertEqual(ctx2.exception.status_code, 400)

        req_r, _ = self._make_auth_request(path="/api/restore", method="POST")
        with self.assertRaises(self.main.HTTPException) as ctx3:
            asyncio.run(
                self.main.api_restore(
                    self.main.RestoreRequest(snapshot="2026-12-24_120000", dry_run=False, plan_token="a" * 32, confirm_irreversible=False),
                    req_r,
                )
            )
        self.assertEqual(ctx3.exception.status_code, 400)


if __name__ == "__main__":
    unittest.main()
