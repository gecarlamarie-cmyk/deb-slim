"""Tests de sécurité et d'API pour app/main.py.

Les tests purs (validation path traversal, validation YAML, rate limiter,
écriture atomique) s'exécutent partout sans dépendance externe.
Les tests FastAPI TestClient s'exécutent automatiquement si FastAPI/PyYAML
sont installés.
"""

from __future__ import annotations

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
