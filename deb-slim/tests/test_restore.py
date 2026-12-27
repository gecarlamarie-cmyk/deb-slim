"""Tests de la restauration depuis snapshot."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from deb_slim.restore import (
    compute_restore_diff,
    execute_restore,
    simulate_restore,
)


class TestRestore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()
        self.snapshot_dir = Path(self.tmpdir)

    def tearDown(self) -> None:
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _write_snapshot(self, content: str, name: str = "packages-test.tsv") -> Path:
        path = self.snapshot_dir / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_compute_restore_diff_basic(self) -> None:
        """Calcule la diff entre snapshot et état actuel."""
        snapshot = self._write_snapshot(
            "bash\t5.2-1\tinstall ok installed\n"
            "vim\t9.0-1\tinstall ok installed\n"
            "evolution\t3.44-1\tinstall ok installed\n"
        )

        def mock_check_output(cmd, **kwargs):
            if "dpkg-query" in cmd:
                # État actuel : bash et vim toujours installés, evolution supprimé
                return "bash\tinstall ok installed\nvim\tinstall ok installed\n"
            return ""

        with patch("subprocess.check_output", side_effect=mock_check_output):
            diff = compute_restore_diff(snapshot, protected_packages=[])

        self.assertIn("evolution", diff)
        self.assertNotIn("bash", diff)
        self.assertNotIn("vim", diff)

    def test_restore_excludes_protected_packages(self) -> None:
        """libc6 et gnome-shell sont exclus même s'ils manquent."""
        snapshot = self._write_snapshot(
            "libc6\t2.41-1\tinstall ok installed\n"
            "gnome-shell\t48.7-1\tinstall ok installed\n"
            "evolution\t3.44-1\tinstall ok installed\n"
        )

        def mock_check_output(cmd, **kwargs):
            if "dpkg-query" in cmd:
                # libc6 et gnome-shell sont supprimés, evolution aussi
                return "bash\tinstall ok installed\n"
            return ""

        protected = ["libc6", "gnome-shell", "systemd", "bash"]
        with patch("subprocess.check_output", side_effect=mock_check_output):
            diff = compute_restore_diff(snapshot, protected_packages=protected)

        self.assertNotIn("libc6", diff)
        self.assertNotIn("gnome-shell", diff)
        self.assertIn("evolution", diff)

    def test_simulate_restore_empty_list(self) -> None:
        """Simulation avec liste vide."""
        result = simulate_restore([], protected_packages=[])
        self.assertTrue(result["safe"])
        self.assertEqual(result["count"], 0)

    def test_simulate_restore_with_protected_package(self) -> None:
        """Bloque si un paquet protégé est dans la liste."""
        result = simulate_restore(
            ["evolution", "libc6"],
            protected_packages=["libc6", "gnome-shell"],
        )
        self.assertFalse(result["safe"])
        self.assertIn("libc6", result["reason"])

    def test_simulate_restore_apt_simulation(self) -> None:
        """Simule avec apt-get install --simulate."""
        def mock_run(cmd, **kwargs):
            if "apt-get" in cmd and "--simulate" in cmd:
                return MagicMock(
                    returncode=0,
                    stdout="Inst evolution (3.44-1 Debian:13) []\n",
                    stderr="",
                )
            return MagicMock(returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=mock_run):
            result = simulate_restore(["evolution"], protected_packages=["libc6"])

        self.assertTrue(result["safe"])
        self.assertEqual(result["count"], 1)

    def test_execute_restore_dry_run(self) -> None:
        """Dry-run ne réinstalle rien."""
        def mock_run(cmd, **kwargs):
            if "--simulate" in cmd:
                return MagicMock(returncode=0, stdout="Inst evolution\n", stderr="")
            # Ne doit JAMAIS être appelé en dry-run
            self.fail("apt-get install ne devrait pas être appelé en dry-run")

        with patch("subprocess.run", side_effect=mock_run):
            result = execute_restore(["evolution"], dry_run=True, protected_packages=[])

        self.assertEqual(result["status"], "DRY_RUN_OK")
        self.assertTrue(result["dry_run"])

    def test_execute_restore_apply(self) -> None:
        """Apply réinstalle les paquets."""
        call_count = {"simulate": 0, "install": 0}

        def mock_run(cmd, **kwargs):
            if "--simulate" in cmd:
                call_count["simulate"] += 1
                return MagicMock(returncode=0, stdout="Inst evolution\n", stderr="")
            if "install" in cmd and "-y" in cmd:
                call_count["install"] += 1
                return MagicMock(returncode=0, stdout="Setting up evolution...\n", stderr="")
            return MagicMock(returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=mock_run):
            result = execute_restore(["evolution"], dry_run=False, protected_packages=[])

        self.assertEqual(result["status"], "RESTORED")
        self.assertFalse(result["dry_run"])
        self.assertEqual(call_count["simulate"], 1)
        self.assertEqual(call_count["install"], 1)

    def test_execute_restore_blocked_by_protected(self) -> None:
        """Bloque l'exécution si la simulation révèle un danger."""
        def mock_run(cmd, **kwargs):
            if "--simulate" in cmd:
                # Simulation montre la suppression de libc6 (protégé)
                return MagicMock(
                    returncode=0,
                    stdout="Remv libc6 [2.41-1]\nInst evolution\n",
                    stderr="",
                )
            return MagicMock(returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=mock_run):
            result = execute_restore(
                ["evolution"],
                dry_run=False,
                protected_packages=["libc6"],
            )

        self.assertEqual(result["status"], "BLOCKED")

    def test_get_current_packages_failure_returns_error(self) -> None:
        """Échec dpkg-query lors du diff ne tente pas de tout réinstaller."""
        import json
        import subprocess
        from deb_slim.restore import restore_from_snapshot

        ts = "2026-12-24_120000"
        (self.snapshot_dir / f"meta-{ts}.json").write_text(
            json.dumps({"timestamp": ts, "deb_slim_version": "1.1.0"}),
            encoding="utf-8",
        )
        self._write_snapshot("evolution\t3.44-1\tinstall ok installed\n", name=f"packages-{ts}.tsv")

        with patch("subprocess.check_output", side_effect=subprocess.CalledProcessError(1, ["dpkg-query"])):
            res = restore_from_snapshot(timestamp=ts, snapshot_dir=self.snapshot_dir, dry_run=True)

        self.assertEqual(res["status"], "ERROR")
        self.assertEqual(res["packages"], [])

    def test_simulate_restore_fails_on_nonzero_and_purg(self) -> None:
        """Échec apt-get --simulate et Purg protégé bloquent la restauration."""
        with patch(
            "subprocess.run",
            return_value=MagicMock(returncode=100, stdout="", stderr="broken deps"),
        ):
            res_err = simulate_restore(["evolution"], protected_packages=["libc6"])
        self.assertFalse(res_err["safe"])

        with patch(
            "subprocess.run",
            return_value=MagicMock(returncode=0, stdout="Purg libc6 [2.41-1]\n", stderr=""),
        ):
            res_purg = simulate_restore(["evolution"], protected_packages=["libc6"])
        self.assertFalse(res_purg["safe"])
        self.assertIn("libc6", res_purg["reason"])

    def test_execute_restore_apply_uses_noninteractive_env(self) -> None:
        """L'installation réelle APT utilise DEBIAN_FRONTEND=noninteractive."""
        seen_envs = []

        def mock_run(cmd, **kwargs):
            seen_envs.append((cmd, kwargs.get("env", {})))
            if "--simulate" in cmd:
                return MagicMock(returncode=0, stdout="Inst evolution\n", stderr="")
            return MagicMock(returncode=0, stdout="ok", stderr="")

        with patch("subprocess.run", side_effect=mock_run):
            res = execute_restore(["evolution"], dry_run=False, protected_packages=[])

        self.assertEqual(res["status"], "RESTORED")
        install_calls = [(c, e) for c, e in seen_envs if "--simulate" not in c]
        self.assertEqual(len(install_calls), 1)
        self.assertEqual(install_calls[0][1].get("DEBIAN_FRONTEND"), "noninteractive")
        self.assertIn("Dpkg::Options::=--force-confold", install_calls[0][0])

    def test_restore_rejects_expired_and_empty_snapshots(self) -> None:
        """Refuse les snapshots expirés (sauf allow_expired) et les TSV vides."""
        import json
        from deb_slim.restore import restore_from_snapshot

        old_ts = "2020-01-01_000000"
        (self.snapshot_dir / f"meta-{old_ts}.json").write_text(
            json.dumps({"timestamp": old_ts, "deb_slim_version": "1.1.0"}),
            encoding="utf-8",
        )
        self._write_snapshot("evolution\t3.44-1\tinstall ok installed\n", name=f"packages-{old_ts}.tsv")

        res_exp = restore_from_snapshot(timestamp=old_ts, snapshot_dir=self.snapshot_dir, dry_run=True)
        self.assertEqual(res_exp["status"], "EXPIRED")

        with (
            patch("subprocess.check_output", return_value="bash\tinstall ok installed\nevolution\tinstall ok installed\n"),
            patch("deb_slim.restore._load_protected_packages", return_value=[]),
        ):
            res_allowed = restore_from_snapshot(
                timestamp=old_ts,
                snapshot_dir=self.snapshot_dir,
                dry_run=True,
                allow_expired=True,
            )
        self.assertEqual(res_allowed["status"], "DRY_RUN_OK")

        empty_ts = "2026-12-24_120001"
        (self.snapshot_dir / f"meta-{empty_ts}.json").write_text(
            json.dumps({"timestamp": empty_ts, "deb_slim_version": "1.1.0"}),
            encoding="utf-8",
        )
        self._write_snapshot("", name=f"packages-{empty_ts}.tsv")

        res_empty = restore_from_snapshot(timestamp=empty_ts, snapshot_dir=self.snapshot_dir, dry_run=True)
        self.assertEqual(res_empty["status"], "INVALID_SNAPSHOT")


if __name__ == "__main__":
    unittest.main()
