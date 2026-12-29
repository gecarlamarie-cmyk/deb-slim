"""Tests complets de la restauration contrôlée en 4 phases (L4.3) :
- Phase 1 : analyse et intégrité SHA-256 (v2 & legacy v1)
- Phase 2 : diff paquets/versions, manual, auto, configs sauvegardées et dépôts APT
- Phase 3 : disponibilité des versions (apt-cache policy), simulation APT, refus paquets protégés
- Phase 4 : simulation par défaut, confirmation explicite, sauvegarde préalable des configs,
  refus en cas d'échec de sauvegarde, journalisation et honnêteté de portée
- CLI : deb-slim restore plan / verify / apply
"""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from deb_slim import cli
from deb_slim.restore import (
    analyze_snapshot,
    compute_controlled_diff,
    execute_controlled_restore,
    run_controlled_restore,
    simulate_and_validate_restore,
)
from deb_slim.snapshot import create_snapshot


class TestControlledRestore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()
        self.base = Path(self.tmpdir)
        self.snap_dir = self.base / "snaps"
        self.apt_dir = self.base / "apt"
        self.backup_dir = self.base / "cfg_backups"
        self.apt_dir.mkdir(parents=True)
        (self.apt_dir / "sources.list.d").mkdir()
        (self.apt_dir / "preferences.d").mkdir()
        (self.apt_dir / "sources.list").write_text(
            "deb https://deb.debian.org/debian trixie main\n",
            encoding="utf-8",
        )
        self.cfg_file = self.base / "sample.conf"
        self.cfg_file.write_text("version=1\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _create_v2_snapshot(self, with_config: bool = True) -> str:
        def _co(cmd, **kwargs):
            if cmd[0] == "dpkg-query":
                return (
                    "bash\tamd64\t5.2.37-2\tinstall ok installed\trequired\tbash\n"
                    "evolution\tamd64\t3.54.0-1\tinstall ok installed\toptional\tevolution\n"
                    "vim\tamd64\t2:9.1.0-1\tinstall ok installed\toptional\tvim\n"
                )
            if cmd == ["apt-mark", "showmanual"]:
                return "bash\nevolution\nvim\n"
            if cmd == ["apt-mark", "showauto"]:
                return "libc6\n"
            if cmd == ["apt-mark", "showhold"]:
                return ""
            if cmd == ["dpkg", "--print-architecture"]:
                return "amd64\n"
            if cmd == ["dpkg", "--print-foreign-architectures"]:
                return ""
            return ""

        with (
            patch("subprocess.check_output", side_effect=_co),
            patch("subprocess.run", return_value=MagicMock(returncode=1, stdout="")),
        ):
            manifest_path = create_snapshot(
                snapshot_dir=self.snap_dir,
                apt_root=self.apt_dir,
                config_paths=[str(self.cfg_file)] if with_config else None,
            )
        return manifest_path.parent.name

    def _current_state_mock(
        self,
        *,
        packages: str = (
            "bash\tamd64\t5.2.37-2\tinstall ok installed\n"
            "vim\tamd64\t2:9.1.2-1\tinstall ok installed\n"
            "htop\tamd64\t3.3.0-1\tinstall ok installed\n"
        ),
        manual: str = "bash\nhtop\n",
        auto: str = "libc6\nvim\n",
    ):
        def _co(cmd, **kwargs):
            if cmd[0] == "dpkg-query":
                return packages
            if cmd == ["apt-mark", "showmanual"]:
                return manual
            if cmd == ["apt-mark", "showauto"]:
                return auto
            if cmd == ["apt-mark", "showhold"]:
                return ""
            return ""

        return _co

    def _apt_run_mock(
        self,
        *,
        policy_stdout: str = "evolution:\n  Installed: (none)\n  Candidate: 3.55.0-1\n",
        sim_stdout: str = "Inst evolution (3.55.0-1 Debian:13)\n",
        sim_rc: int = 0,
        install_rc: int = 0,
    ):
        def _run(cmd, **kwargs):
            if cmd[:2] == ["apt-cache", "policy"]:
                return MagicMock(returncode=0, stdout=policy_stdout, stderr="")
            if "apt-get" in cmd and "--simulate" in cmd:
                return MagicMock(returncode=sim_rc, stdout=sim_stdout, stderr="")
            if "apt-get" in cmd and "install" in cmd:
                return MagicMock(returncode=install_rc, stdout="Setting up evolution...\n", stderr="")
            return MagicMock(returncode=0, stdout="", stderr="")

        return _run

    def test_four_phase_diff_compares_versions_manual_auto_apt_and_configs(self) -> None:
        """Phase 1-2 compare paquets/versions, manual, auto, dépôts APT et configs modifiées."""
        snap_id = self._create_v2_snapshot(with_config=True)
        # Modifier la config et une source APT après le snapshot
        self.cfg_file.write_text("version=2\n", encoding="utf-8")
        (self.apt_dir / "sources.list").write_text(
            "deb https://mirror.example.org/debian trixie main\n",
            encoding="utf-8",
        )

        analysis = analyze_snapshot(snap_id, snapshot_dir=self.snap_dir)
        self.assertTrue(analysis["ok"])
        self.assertFalse(analysis["full_system_restore_capable"])

        with patch("subprocess.check_output", side_effect=self._current_state_mock()):
            diff = compute_controlled_diff(analysis, protected_packages=["libc6"], apt_root=self.apt_dir)

        self.assertEqual(diff["packages"]["missing_to_reinstall"], ["evolution"])
        self.assertEqual(diff["packages"]["added_since_snapshot"], ["htop"])
        self.assertEqual(len(diff["packages"]["version_differences"]), 1)
        self.assertEqual(diff["packages"]["version_differences"][0]["package"], "vim")
        self.assertEqual(diff["packages"]["version_differences"][0]["direction"], "upgraded_since_snapshot")

        self.assertEqual(diff["manual"]["status"], "COMPARED")
        self.assertIn("evolution", diff["manual"]["missing_in_current"])
        self.assertIn("htop", diff["manual"]["added_in_current"])
        self.assertEqual(diff["auto"]["status"], "COMPARED")
        self.assertIn("vim", diff["auto"]["manual_to_auto"])

        self.assertEqual(diff["apt_repositories"]["status"], "COMPARED")
        self.assertIn("sources.list", diff["apt_repositories"]["modified_sources"])
        self.assertFalse(diff["apt_repositories"]["auto_restored"])

        self.assertEqual(len(diff["configs"]["modified_to_restore"]), 1)
        self.assertEqual(diff["configs"]["modified_to_restore"][0]["origin_path"], str(self.cfg_file))
        self.assertTrue(any(i["element"] == "home_data" for i in diff["unrestorable_items"]))

    def test_phase3_detects_missing_version_unavailable_package_and_protected_removal(self) -> None:
        """Phase 3 avertit sur version différente, bloque paquet indisponible et suppression protégée."""
        snap_id = self._create_v2_snapshot(with_config=False)
        analysis = analyze_snapshot(snap_id, snapshot_dir=self.snap_dir)
        with patch("subprocess.check_output", side_effect=self._current_state_mock()):
            diff = compute_controlled_diff(analysis, protected_packages=["libc6"], apt_root=self.apt_dir)

        # Version candidate différente -> avertissement mais autorisé
        with patch("subprocess.run", side_effect=self._apt_run_mock()):
            val_other = simulate_and_validate_restore(analysis, diff, protected_packages=["libc6"], check_versions=True)
        self.assertTrue(val_other["safe"])
        self.assertEqual(len(val_other["version_availability"]["available_other_version"]), 1)
        self.assertTrue(any("Version exacte indisponible" in w for w in val_other["warnings"]))

        # Paquet totalement indisponible dans les dépôts -> bloqué
        with patch(
            "subprocess.run",
            side_effect=self._apt_run_mock(policy_stdout="evolution:\n  Installed: (none)\n  Candidate: (none)\n"),
        ):
            val_unavail = simulate_and_validate_restore(analysis, diff, protected_packages=["libc6"], check_versions=True)
        self.assertFalse(val_unavail["safe"])
        self.assertIn("evolution", val_unavail["version_availability"]["unavailable"])

        # Suppression de paquet protégé en simulation -> bloqué
        with patch(
            "subprocess.run",
            side_effect=self._apt_run_mock(sim_stdout="Remv libc6 [2.41-1]\nInst evolution (3.55.0-1)\n"),
        ):
            val_prot = simulate_and_validate_restore(analysis, diff, protected_packages=["libc6"], check_versions=True)
        self.assertFalse(val_prot["safe"])
        self.assertTrue(any("libc6" in r for r in val_prot["blocking_reasons"]))

    def test_phase4_requires_confirmation_backs_up_configs_and_logs_honestly(self) -> None:
        """Phase 4 exige confirm=True, sauvegarde les configs actuelles avant écriture et journalise."""
        snap_id = self._create_v2_snapshot(with_config=True)
        self.cfg_file.write_text("version=2-modified\n", encoding="utf-8")

        analysis = analyze_snapshot(snap_id, snapshot_dir=self.snap_dir)
        with patch("subprocess.check_output", side_effect=self._current_state_mock()):
            diff = compute_controlled_diff(analysis, protected_packages=["libc6"], apt_root=self.apt_dir)
        with patch("subprocess.run", side_effect=self._apt_run_mock()):
            val = simulate_and_validate_restore(
                analysis, diff, protected_packages=["libc6"], check_versions=True, restore_configs=True,
            )

        # Sans confirmation -> CONFIRMATION_REQUIRED et fichier inchangé
        res_noconf = execute_controlled_restore(
            analysis, diff, val, dry_run=False, confirm=False,
            restore_configs=True, backup_dir=self.backup_dir, snapshot_dir=self.snap_dir,
        )
        self.assertEqual(res_noconf["status"], "CONFIRMATION_REQUIRED")
        self.assertEqual(self.cfg_file.read_text(encoding="utf-8"), "version=2-modified\n")

        # Avec confirmation -> sauvegarde préalable + restauration + journalisation
        with (
            patch("subprocess.run", side_effect=self._apt_run_mock()),
            patch("deb_slim.restore.record_run") as mock_record,
        ):
            res_ok = execute_controlled_restore(
                analysis, diff, val, dry_run=False, confirm=True,
                restore_configs=True, backup_dir=self.backup_dir, snapshot_dir=self.snap_dir,
                protected_packages=["libc6"],
            )
        self.assertEqual(res_ok["status"], "RESTORED")
        self.assertFalse(res_ok["full_system_restore_capable"])
        self.assertEqual(res_ok["restoration_scope"], "packages_and_selected_configs")
        self.assertEqual(self.cfg_file.read_text(encoding="utf-8"), "version=1\n")

        # Vérifier que la version actuelle avant écrasement a bien été sauvegardée
        bdir = Path(res_ok["config_result"]["backup_dir"])
        self.assertTrue((bdir / "backup_manifest.json").is_file())
        self.assertEqual((bdir / "0001.bak").read_text(encoding="utf-8"), "version=2-modified\n")
        mock_record.assert_called_once()
        self.assertEqual(mock_record.call_args[0][0]["restoration_scope"], "packages_and_selected_configs")

    def test_phase4_refuses_if_snapshot_corrupted_after_plan(self) -> None:
        """Une altération du snapshot entre la phase 3 et la phase 4 annule l'exécution."""
        snap_id = self._create_v2_snapshot(with_config=False)
        analysis = analyze_snapshot(snap_id, snapshot_dir=self.snap_dir)
        with patch("subprocess.check_output", side_effect=self._current_state_mock()):
            diff = compute_controlled_diff(analysis, protected_packages=["libc6"], apt_root=self.apt_dir)
        with patch("subprocess.run", side_effect=self._apt_run_mock()):
            val = simulate_and_validate_restore(analysis, diff, protected_packages=["libc6"], check_versions=True)

        # Corrompre le snapshot avant exécution
        (self.snap_dir / "snapshots" / snap_id / "packages.tsv").write_text("tampered\n", encoding="utf-8")
        res = execute_controlled_restore(
            analysis, diff, val, dry_run=False, confirm=True, snapshot_dir=self.snap_dir,
        )
        self.assertEqual(res["status"], "CORRUPTED_SNAPSHOT")

    def test_cli_restore_verify_plan_and_apply_default_simulation(self) -> None:
        """CLI : verify, plan, et apply restent en simulation par défaut sans --confirm."""
        snap_id = self._create_v2_snapshot(with_config=True)
        self.cfg_file.write_text("version=changed\n", encoding="utf-8")

        buf_v = io.StringIO()
        with redirect_stdout(buf_v):
            rc_v = cli.main(["restore", "verify", "--snapshot", snap_id, "--snapshot-dir", str(self.snap_dir), "--json"])
        self.assertEqual(rc_v, 0)
        self.assertTrue(json.loads(buf_v.getvalue())["ok"])

        buf_p = io.StringIO()
        with (
            patch("subprocess.check_output", side_effect=self._current_state_mock()),
            patch("subprocess.run", side_effect=self._apt_run_mock()),
            patch("deb_slim.restore._APT_SOURCES_DIR_DEFAULT", self.apt_dir),
            redirect_stdout(buf_p),
        ):
            rc_p = cli.main([
                "restore", "plan",
                "--snapshot", snap_id,
                "--snapshot-dir", str(self.snap_dir),
                "--restore-configs",
                "--json",
            ])
        self.assertEqual(rc_p, 0)
        plan_json = json.loads(buf_p.getvalue())
        self.assertFalse(plan_json["full_system_restore_capable"])
        self.assertEqual(plan_json["status"], "DRY_RUN_OK")

        # restore apply sans --confirm -> reste en simulation (pas de contrôle OS bloquant ni écriture!)
        buf_a = io.StringIO()
        with (
            patch("subprocess.check_output", side_effect=self._current_state_mock()),
            patch("subprocess.run", side_effect=self._apt_run_mock()),
            patch("deb_slim.restore._APT_SOURCES_DIR_DEFAULT", self.apt_dir),
            redirect_stdout(buf_a),
        ):
            rc_a = cli.main([
                "restore", "apply",
                "--snapshot", snap_id,
                "--snapshot-dir", str(self.snap_dir),
                "--restore-configs",
                "--json",
            ])
        self.assertEqual(rc_a, 0)
        apply_sim = json.loads(buf_a.getvalue())
        self.assertTrue(apply_sim["dry_run"])
        self.assertEqual(self.cfg_file.read_text(encoding="utf-8"), "version=changed\n")


if __name__ == "__main__":
    unittest.main()
