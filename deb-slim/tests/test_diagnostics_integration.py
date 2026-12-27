"""Tests d'intégration en lecture seule du moteur de diagnostic (Debian 13 / hôte local)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from deb_slim.diagnostics import (
    CATEGORIES,
    SCHEMA_VERSION,
    get_diagnostic_report,
    run_all_diagnostics,
)
from deb_slim.os_check import is_debian_trixie

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestDiagnosticsIntegration(unittest.TestCase):
    def test_live_safe_categories_schema_and_readonly(self) -> None:
        report = run_all_diagnostics(categories=["storage", "memory", "cpu", "kernel", "logs"])
        payload = get_diagnostic_report(report=report)

        self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
        self.assertTrue(payload["read_only"])
        self.assertTrue(payload["generated_at"])
        self.assertEqual([m["module"] for m in payload["modules"]], ["storage", "memory", "cpu", "kernel", "logs"])
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        self.assertIsInstance(json.loads(encoded), dict)

    def test_cli_diagnose_live_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "deb_slim.cli", "diagnose", "--category", "cpu,memory", "--json"],
            cwd=str(REPO_ROOT),
            env={"PYTHONPATH": str(REPO_ROOT), "PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["read_only"])
        self.assertEqual(len(data["modules"]), 2)

    @unittest.skipUnless(is_debian_trixie()[0], "Test complet réservé à une machine Debian 13 (trixie)")
    def test_full_diagnostics_on_debian_13(self) -> None:
        report = run_all_diagnostics(global_timeout=60.0)
        payload = get_diagnostic_report(report=report)
        self.assertTrue(payload["os_supported"])
        self.assertTrue(payload["read_only"])
        self.assertEqual([m["module"] for m in payload["modules"]], list(CATEGORIES))
        self.assertGreaterEqual(payload["summary"]["total_checks"], 35)


if __name__ == "__main__":
    unittest.main()
