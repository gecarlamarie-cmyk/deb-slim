"""Tests unitaires pour la CLI headless deb_slim.cli."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from deb_slim import cli
from deb_slim.os_check import UnsupportedOSError
from deb_slim.rules_engine import RISK_SAFE, RuleItem


class TestCli(unittest.TestCase):
    def test_version_prints_banner_and_sha256(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(["--version"])
        self.assertEqual(code, 0)
        out = buf.getvalue()
        self.assertIn("deb-slim", out)
        self.assertIn("sha256:", out)

    def test_scan_json_output(self) -> None:
        fake_disk = {
            "total_human": "64.00 GiB",
            "used_human": "20.00 GiB",
            "free_human": "44.00 GiB",
            "used_percent": 31.2,
        }
        fake_scan = {
            "engine": "python-threadpool",
            "root": "/home",
            "tree": {"name": "/home", "path": "/home", "size_bytes": 0, "children": []},
        }
        buf = io.StringIO()
        with (
            patch("deb_slim.cli.get_disk_usage", return_value=fake_disk),
            patch("deb_slim.cli.scan_directory", return_value=fake_scan),
            redirect_stdout(buf),
        ):
            code = cli.main(["scan", "--path", "/home", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["scan"]["engine"], "python-threadpool")

    def test_rules_command_lists_rules(self) -> None:
        fake_rules = [
            RuleItem(
                id="cache-uv",
                category="caches_users",
                action="dir",
                target="/home/*/.cache/uv",
                safe=True,
                description="uv cache",
                reclaim_estimate="850 MB",
                risk=RISK_SAFE,
            )
        ]
        buf = io.StringIO()
        with (
            patch("deb_slim.cli.load_rules_config", return_value={}),
            patch("deb_slim.cli.build_rules_list", return_value=fake_rules),
            redirect_stdout(buf),
        ):
            code = cli.main(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("cache-uv", buf.getvalue())

    def test_apply_execute_refuses_non_trixie_os(self) -> None:
        with patch(
            "deb_slim.cli.assert_debian_trixie",
            side_effect=UnsupportedOSError("Debian 12 refusé"),
        ):
            code = cli.main(["apply", "--execute", "--all-safe"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
