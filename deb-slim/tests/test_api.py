"""Tests de sécurité et d'API pour app/main.py.

Les tests purs (validation path traversal, validation YAML, rate limiter,
écriture atomique) s'exécutent partout sans dépendance externe.
Les tests FastAPI TestClient s'exécutent automatiquement si FastAPI/PyYAML
sont installés.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch


def _load_security_helpers():
    """Charge app.main, avec stubs minimaux si FastAPI n'est pas installé."""
    if "app.main" in sys.modules:
        return sys.modules["app.main"]

    if importlib.util.find_spec("fastapi") is not None:
        import app.main as main_mod  # type: ignore[import-not-found]
        return main_mod

    # Stubs minimalistes pour tester les validateurs de sécurité sans venv FastAPI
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

    responses_mod = types.ModuleType("fastapi.responses")
    responses_mod.HTMLResponse = object  # type: ignore[attr-defined]
    responses_mod.JSONResponse = object  # type: ignore[attr-defined]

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


HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None
HAS_YAML = importlib.util.find_spec("yaml") is not None
HAS_HTTPX = importlib.util.find_spec("httpx") is not None


class TestApiSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.main = _load_security_helpers()
        self.main.reset_rate_limiter()

    def test_scan_blocks_path_traversal(self) -> None:
        dangerous_paths = [
            "../../etc/passwd",
            "/home/../../etc/shadow",
            "/etc/passwd",
            "/root/.ssh",
            "/proc/self/environ",
            "relative/path",
            "/home/\x00evil",
        ]
        for bad in dangerous_paths:
            with self.assertRaises(ValueError, msg=f"Devrait être bloqué : {bad}"):
                self.main.validate_scan_path(bad)

    def test_scan_allows_safe_roots(self) -> None:
        for ok_path in ("/", "/home", "/usr", "/var", "/opt"):
            resolved = self.main.validate_scan_path(ok_path)
            self.assertEqual(resolved, Path(ok_path).resolve())

    def test_rate_limiter_blocks_after_limit(self) -> None:
        limit = self.main.RATE_LIMIT_MAX_REQUESTS
        for _ in range(limit):
            allowed, retry = self.main.check_rate_limit("127.0.0.1", now=100.0)
            self.assertTrue(allowed)
            self.assertEqual(retry, 0)
        allowed, retry = self.main.check_rate_limit("127.0.0.1", now=100.5)
        self.assertFalse(allowed)
        self.assertGreater(retry, 0)
        # Après la fenêtre de 60s, la limite se réinitialise
        allowed_later, _ = self.main.check_rate_limit("127.0.0.1", now=161.0)
        self.assertTrue(allowed_later)

    def test_atomic_write_rules_updates_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_file = Path(tmpdir) / "rules.yaml"
            sha1 = self.main.atomic_write_rules(rules_file, "version: 1\n")
            sha2 = self.main.atomic_write_rules(rules_file, "version: 2\n")
            self.assertNotEqual(sha1, sha2)
            self.assertEqual(rules_file.read_text(encoding="utf-8"), "version: 2\n")

    def test_dashboard_returns_home_status_aggregates(self) -> None:
        config = {
            "protected_paths": ["/home/*/.config/**"],
            "caches_users": {
                "targets": [{"pattern": "/home/*/.cache/uv"}],
                "duplicate_apps": {"patterns": [{"pattern": "/home/*/.npm"}]},
            },
        }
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
        with (
            patch.object(self.main, "load_rules_config", return_value=config),
            patch.object(self.main, "top_home_directories", return_value=scan_result) as scan,
            patch.object(self.main, "get_disk_usage", return_value={}),
            patch.object(self.main, "rules_checksum", return_value="checksum"),
        ):
            result = asyncio.run(self.main.api_dashboard())

        self.assertEqual(result["top_home"], scan_result["directories"])
        self.assertEqual(result["home_totals"]["cleanable_bytes"], 2048)
        self.assertEqual(result["home_totals"]["protected_bytes"], 1024)
        self.assertIn("Aucun nettoyage", result["home_summary"])
        scan.assert_called_once_with(
            "/home",
            limit=10,
            protected_paths=["/home/*/.config/**"],
            cleanable_patterns=["/home/*/.cache/uv", "/home/*/.npm"],
            include_summary=True,
        )

    def test_home_scanner_summarizes_matching_paths_without_parent_double_count(self) -> None:
        from scanner.disk_scanner import top_home_directories

        with tempfile.TemporaryDirectory() as tmpdir:
            user_dir = Path(tmpdir) / "alice"
            uv_dir = user_dir / ".cache" / "uv"
            npm_dir = user_dir / ".npm"
            config_dir = user_dir / ".config"
            for directory in (
                uv_dir,
                npm_dir,
                config_dir,
                user_dir / "vibe",
                user_dir / "squashfs-root",
            ):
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
            self.assertIn("seule cette cible", entries[".cache"]["protection_reason"])
            self.assertEqual(entries["vibe"]["protection_status"], "NEUTRE")
            self.assertEqual(entries["squashfs-root"]["protection_status"], "NEUTRE")
            self.assertGreater(result["protected_bytes"], 0)
            self.assertGreater(result["cleanable_bytes"], 0)
            self.assertLess(result["cleanable_bytes"], result["total_bytes"])
            expected_cleanable = 0
            for sample in (uv_dir / "sample.dat", npm_dir / "sample.dat"):
                stat = sample.stat()
                blocks = getattr(stat, "st_blocks", 0)
                expected_cleanable += blocks * 512 if blocks else stat.st_size
            self.assertEqual(result["cleanable_bytes"], expected_cleanable)
            self.assertLess(
                result["total_bytes"],
                sum(item["size_bytes"] for item in result["directories"]),
            )
            for patterns in (None, []):
                neutral_result = top_home_directories(
                    tmpdir,
                    protected_paths=[f"{config_dir}/**"],
                    cleanable_patterns=patterns,
                )
                self.assertIsInstance(neutral_result, list)
                self.assertTrue(
                    all(item["protection_status"] == "NEUTRE" for item in neutral_result)
                )
            self.assertIsInstance(top_home_directories(tmpdir), list)

    @unittest.skipUnless(HAS_YAML, "PyYAML non installé dans cet environnement")
    def test_validate_rules_yaml_requires_protected_sections(self) -> None:
        with self.assertRaises(ValueError):
            self.main.validate_rules_yaml_content("caches_users: {}\n")
        with self.assertRaises(ValueError):
            self.main.validate_rules_yaml_content("protected_paths: []\nprotected_packages: ['gnome-shell']\n")
        valid = "protected_paths:\n  - '~/.config/**'\nprotected_packages:\n  - 'gnome-shell'\n"
        parsed = self.main.validate_rules_yaml_content(valid)
        self.assertIn("protected_paths", parsed)

    @unittest.skipUnless(HAS_FASTAPI and HAS_HTTPX, "FastAPI TestClient non installé")
    def test_fastapi_csrf_and_path_traversal_endpoints(self) -> None:
        from fastapi.testclient import TestClient  # type: ignore[import-not-found]

        with patch("app.main.assert_debian_trixie", return_value="13.0"):
            client = TestClient(self.main.app)
            # Sans en-tête X-Requested-With : bloqué (403)
            res_no_csrf = client.post("/api/scan", json={"path": "/home"})
            self.assertEqual(res_no_csrf.status_code, 403)

            # Path traversal bloqué (403) même avec en-tête CSRF
            res_trav = client.post(
                "/api/scan",
                json={"path": "../../etc/passwd"},
                headers={"X-Requested-With": "deb-slim"},
            )
            self.assertEqual(res_trav.status_code, 403)


if __name__ == "__main__":
    unittest.main()
