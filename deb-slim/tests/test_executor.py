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

            with (
                patch("deb_slim.executor.create_snapshot", return_value=Path("/tmp/meta-test.json")) as mock_snap,
                patch("deb_slim.executor.rotate_snapshots", return_value=[]),
                patch("deb_slim.executor.record_run") as mock_record,
                patch("deb_slim.executor.get_logger"),
            ):
                report = run_rules(
                    rules=[keep_rule, rm_rule],
                    selected_ids={"rm-me"},
                    dry_run=False,
                    protected_paths=[],
                    protected_packages=[],
                )

            mock_snap.assert_called_once()
            self.assertFalse(target.exists())
            self.assertEqual(report["removed_count"], 1)
            self.assertEqual(report["kept_count"], 1)
            self.assertEqual(report["error_count"], 0)
            self.assertEqual(report["snapshot_path"], "/tmp/meta-test.json")
            self.assertEqual(mock_record.call_args[0][0]["snapshot_path"], "/tmp/meta-test.json")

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
        with (
            patch("deb_slim.executor.create_snapshot", return_value=Path("/tmp/meta-test.json")),
            patch("deb_slim.executor.rotate_snapshots", return_value=[]),
            patch("deb_slim.executor.record_run"),
            patch("deb_slim.executor.get_logger"),
        ):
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
            patch("deb_slim.executor.create_snapshot", return_value=Path("/tmp/meta-test.json")),
            patch("deb_slim.executor.rotate_snapshots", return_value=[]),
            patch("deb_slim.executor.simulate_apt_remove", return_value=mock_sim),
            patch("deb_slim.executor.record_run"),
            patch("deb_slim.executor.get_logger"),
        ):
            report = run_rules([rule], selected_ids={"apt-ibus-data"}, dry_run=False)

        self.assertEqual(report["skipped_count"], 1)
        self.assertEqual(report["items"][0]["decision"], "SKIPPED")

    def test_snapshot_failure_aborts_real_apply(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "temp.cache"
            target.write_bytes(b"keep")
            rule = RuleItem(
                id="rm-me",
                category="caches_users",
                action="file",
                target=str(target),
                safe=True,
                description="À supprimer",
                reclaim_estimate="4 B",
                risk=RISK_SAFE,
            )
            with (
                patch("deb_slim.executor.create_snapshot", side_effect=RuntimeError("dpkg cassé")),
                patch("deb_slim.executor.rotate_snapshots", return_value=[]),
                patch("deb_slim.executor.record_run") as mock_record,
                patch("deb_slim.executor.get_logger"),
            ):
                report = run_rules([rule], selected_ids={"rm-me"}, dry_run=False, protected_paths=[])

            self.assertTrue(target.exists(), "Aucune suppression ne doit avoir lieu sans snapshot.")
            self.assertEqual(report["status"], "ERROR")
            self.assertEqual(report["error_count"], 1)
            self.assertIsNone(report["snapshot_path"])
            self.assertEqual(mock_record.call_args[0][0]["error_count"], 1)

    def test_apt_remove_failure_reports_error_and_skips_replace(self) -> None:
        from unittest.mock import MagicMock

        rule = RuleItem(
            id="apt-replace",
            category="apt",
            action="apt",
            target="foo-pkg",
            safe=True,
            description="Remplacer",
            reclaim_estimate="10 MB",
            risk=RISK_WARN,
            extra={"replace_with": "bar-pkg"},
        )
        mock_sim = {
            "package": "foo-pkg",
            "status": "OK",
            "safe": True,
            "removed": ["foo-pkg"],
            "conflicts": [],
            "reason": "OK",
            "raw_output": "Remv foo-pkg",
        }
        with (
            patch("deb_slim.executor.create_snapshot", return_value=Path("/tmp/meta-test.json")),
            patch("deb_slim.executor.rotate_snapshots", return_value=[]),
            patch("deb_slim.executor.simulate_apt_remove", return_value=mock_sim),
            patch("deb_slim.executor.subprocess.run", return_value=MagicMock(returncode=100, stdout="", stderr="apt lock")) as mock_run,
            patch("deb_slim.executor.record_run"),
            patch("deb_slim.executor.get_logger"),
        ):
            report = run_rules([rule], selected_ids={"apt-replace"}, dry_run=False)

        self.assertEqual(mock_run.call_count, 1)
        self.assertEqual(mock_run.call_args.kwargs["env"]["DEBIAN_FRONTEND"], "noninteractive")
        self.assertEqual(report["status"], "ERROR")
        self.assertEqual(report["error_count"], 1)
        self.assertEqual(report["removed_count"], 0)
        self.assertEqual(report["items"][0]["decision"], "ERREUR")

    def test_apt_replace_install_failure_reports_error(self) -> None:
        from unittest.mock import MagicMock

        rule = RuleItem(
            id="apt-replace",
            category="apt",
            action="apt",
            target="foo-pkg",
            safe=True,
            description="Remplacer",
            reclaim_estimate="10 MB",
            risk=RISK_WARN,
            extra={"replace_with": "bar-pkg"},
        )
        mock_sim = {
            "package": "foo-pkg",
            "status": "OK",
            "safe": True,
            "removed": ["foo-pkg"],
            "conflicts": [],
            "reason": "OK",
            "raw_output": "Remv foo-pkg",
        }
        with (
            patch("deb_slim.executor.create_snapshot", return_value=Path("/tmp/meta-test.json")),
            patch("deb_slim.executor.rotate_snapshots", return_value=[]),
            patch("deb_slim.executor.simulate_apt_remove", return_value=mock_sim),
            patch(
                "deb_slim.executor.subprocess.run",
                side_effect=[
                    MagicMock(returncode=0, stdout="ok", stderr=""),
                    MagicMock(returncode=1, stdout="", stderr="install failed"),
                ],
            ),
            patch("deb_slim.executor.record_run"),
            patch("deb_slim.executor.get_logger"),
        ):
            report = run_rules([rule], selected_ids={"apt-replace"}, dry_run=False)

        self.assertEqual(report["error_count"], 1)
        self.assertEqual(report["removed_count"], 0)
        self.assertEqual(report["items"][0]["decision"], "ERREUR")
        self.assertIn("bar-pkg", report["items"][0]["status"])

    def test_gnome_minimal_kernel_and_system_failures_report_errors(self) -> None:
        from unittest.mock import MagicMock

        gnome_rule = RuleItem(
            id="gnome-minimal",
            category="gnome_minimal",
            action="gnome_minimal",
            target="gnome",
            safe=True,
            description="GNOME minimal",
            reclaim_estimate="1 GB",
            risk=RISK_WARN,
            extra={"meta_packages": ["gnome"], "preserve_always": ["gnome-shell"]},
        )
        kernel_rule = RuleItem(
            id="old-kernels",
            category="kernels",
            action="kernel",
            target="linux-image-*",
            safe=True,
            description="Noyaux",
            reclaim_estimate="200 MB",
            risk=RISK_WARN,
        )
        sys_fail = RuleItem(
            id="sys-clean",
            category="system",
            action="system",
            target="apt-get clean",
            safe=True,
            description="clean",
            reclaim_estimate="0 B",
            risk=RISK_SAFE,
        )
        sys_unknown = RuleItem(
            id="sys-unknown",
            category="system",
            action="system",
            target="echo nope",
            safe=True,
            description="inconnu",
            reclaim_estimate="0 B",
            risk=RISK_SAFE,
        )
        with (
            patch("deb_slim.executor.create_snapshot", return_value=Path("/tmp/meta-test.json")),
            patch("deb_slim.executor.rotate_snapshots", return_value=[]),
            patch(
                "deb_slim.executor.simulate_gnome_minimal",
                return_value={"safe": True, "blocked": False, "to_remove": ["gnome"], "reason": "OK", "raw_output": ""},
            ),
            patch("deb_slim.executor.list_installed_kernel_packages", return_value=["linux-image-6.12.1-amd64"]),
            patch(
                "deb_slim.executor.select_kernels_to_remove",
                return_value={"removable": ["linux-image-6.12.1-amd64"], "kept": ["linux-image-6.12.5-amd64"]},
            ),
            patch("deb_slim.executor.subprocess.run", return_value=MagicMock(returncode=1, stdout="", stderr="boom")),
            patch("deb_slim.executor.record_run"),
            patch("deb_slim.executor.get_logger"),
        ):
            report = run_rules(
                [gnome_rule, kernel_rule, sys_fail, sys_unknown],
                selected_ids={"gnome-minimal", "old-kernels", "sys-clean", "sys-unknown"},
                dry_run=False,
            )

        by_id = {item["id"]: item for item in report["items"]}
        self.assertEqual(report["error_count"], 4)
        self.assertEqual(report["removed_count"], 0)
        self.assertEqual(by_id["gnome-minimal"]["decision"], "ERREUR")
        self.assertEqual(by_id["old-kernels"]["decision"], "ERREUR")
        self.assertEqual(by_id["sys-clean"]["decision"], "ERREUR")
        self.assertEqual(by_id["sys-unknown"]["decision"], "BLOQUÉ")

    def test_file_rule_all_matches_protected_reports_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            protected_file = Path(tmpdir) / "secret.txt"
            protected_file.write_bytes(b"secret")
            rule = RuleItem(
                id="prot-match",
                category="caches_users",
                action="file",
                target=str(protected_file),
                safe=True,
                description="Match protégé",
                reclaim_estimate="6 B",
                risk=RISK_SAFE,
            )
            with (
                patch("deb_slim.executor.create_snapshot", return_value=Path("/tmp/meta-test.json")),
                patch("deb_slim.executor.rotate_snapshots", return_value=[]),
                patch("deb_slim.executor.record_run"),
                patch("deb_slim.executor.get_logger"),
            ):
                report = run_rules(
                    [rule],
                    selected_ids={"prot-match"},
                    dry_run=False,
                    protected_paths=[str(protected_file)],
                )

            self.assertTrue(protected_file.exists())
            self.assertEqual(report["removed_count"], 0)
            self.assertEqual(report["skipped_count"], 1)
            self.assertEqual(report["items"][0]["decision"], "BLOQUÉ")

    def test_desktop_unknown_rule_reports_error(self) -> None:
        rule = RuleItem(
            id="desktop-unknown",
            category="desktop",
            action="desktop",
            target="/usr/share/applications/unknown.desktop",
            safe=True,
            description="Inconnu",
            reclaim_estimate="0 B",
            risk=RISK_SAFE,
        )
        with (
            patch("deb_slim.executor.create_snapshot", return_value=Path("/tmp/meta-test.json")),
            patch("deb_slim.executor.rotate_snapshots", return_value=[]),
            patch("deb_slim.executor.record_run"),
            patch("deb_slim.executor.get_logger"),
        ):
            report = run_rules([rule], selected_ids={"desktop-unknown"}, dry_run=False)

        self.assertEqual(report["error_count"], 1)
        self.assertEqual(report["removed_count"], 0)
        self.assertEqual(report["items"][0]["decision"], "ERREUR")


if __name__ == "__main__":
    unittest.main()
