"""Tests unitaires pour deb_slim.executor (dry-run, suppression sûre, blocage protégé)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deb_slim.executor import run_rules
from deb_slim.rules_engine import RISK_BLOCKED, RISK_SAFE, RISK_WARN, RuleItem


class TestExecutor(unittest.TestCase):
    def test_dry_run_measures_without_deleting(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = Path(tmpdir) / "uv"
            cache_dir.mkdir()
            sample = cache_dir / "wheel.whl"
            sample.write_bytes(b"x" * 2048)

            rule = RuleItem(
                id="cache-uv-test",
                category="caches_users",
                action="dir",
                target=str(cache_dir),
                safe=True,
                description="Cache uv test",
                reclaim_estimate="2 KiB",
                risk=RISK_SAFE,
            )

            with patch("deb_slim.executor.record_run"), patch("deb_slim.executor.get_logger"):
                report = run_rules(
                    rules=[rule],
                    selected_ids={"cache-uv-test"},
                    dry_run=True,
                    protected_paths=[],
                    protected_packages=[],
                )

            self.assertTrue(sample.exists(), "Le mode dry-run ne doit rien supprimer.")
            self.assertEqual(report["mode"], "DRY-RUN")
            self.assertEqual(report["removed_count"], 1)
            self.assertEqual(report["reclaimed_bytes"], 2048)

    def test_execute_removes_unprotected_file_and_skips_unselected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "temp.cache"
            target.write_bytes(b"abc123")
            keep_rule = RuleItem(
                id="keep-me",
                category="caches_users",
                action="file",
                target=str(Path(tmpdir) / "keep.cache"),
                safe=True,
                description="Non cochée",
                reclaim_estimate="0 B",
                risk=RISK_SAFE,
            )
            rm_rule = RuleItem(
                id="rm-me",
                category="caches_users",
                action="file",
                target=str(target),
                safe=True,
                description="À supprimer",
                reclaim_estimate="6 B",
                risk=RISK_SAFE,
            )

            with patch("deb_slim.executor.record_run"), patch("deb_slim.executor.get_logger"):
                report = run_rules(
                    rules=[keep_rule, rm_rule],
                    selected_ids={"rm-me"},
                    dry_run=False,
                    protected_paths=[],
                    protected_packages=[],
                )

            self.assertFalse(target.exists())
            self.assertEqual(report["removed_count"], 1)
            self.assertEqual(report["kept_count"], 1)

    def test_blocked_rule_is_never_executed(self) -> None:
        rule = RuleItem(
            id="bad-config",
            category="caches_users",
            action="file",
            target="/home/alice/.config/gh/hosts.yml",
            safe=False,
            description="Token gh",
            reclaim_estimate="0 B",
            risk=RISK_BLOCKED,
            blocked_reason="Chemin protégé",
        )
        with patch("deb_slim.executor.record_run"), patch("deb_slim.executor.get_logger"):
            report = run_rules(
                rules=[rule],
                selected_ids={"bad-config"},
                dry_run=False,
            )
        self.assertEqual(report["skipped_count"], 1)
        self.assertEqual(report["removed_count"], 0)
        self.assertEqual(report["items"][0]["decision"], "BLOQUÉ")

    def test_apt_conflict_with_gnome_is_skipped(self) -> None:
        rule = RuleItem(
            id="apt-ibus-data",
            category="apt",
            action="apt",
            target="ibus-data",
            safe=True,
            description="Saisie CJK",
            reclaim_estimate="145 MB",
            risk=RISK_WARN,
        )
        mock_sim = {
            "package": "ibus-data",
            "status": "SKIPPED (protège GNOME)",
            "safe": False,
            "removed": ["gnome-shell", "ibus-data"],
            "conflicts": ["gnome-shell"],
            "reason": "La simulation menace : gnome-shell",
            "raw_output": "Remv gnome-shell",
        }
        with (
            patch("deb_slim.executor.simulate_apt_remove", return_value=mock_sim),
            patch("deb_slim.executor.record_run"),
            patch("deb_slim.executor.get_logger"),
        ):
            report = run_rules([rule], selected_ids={"apt-ibus-data"}, dry_run=False)

        self.assertEqual(report["skipped_count"], 1)
        self.assertEqual(report["items"][0]["decision"], "SKIPPED")


if __name__ == "__main__":
    unittest.main()
