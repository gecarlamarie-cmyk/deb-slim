"""Tests de création, listing et rotation des snapshots."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from deb_slim.snapshot import (
    create_snapshot,
    find_snapshot,
    get_latest_snapshot,
    list_snapshots,
    rotate_snapshots,
)


class TestSnapshot(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()
        self.snapshot_dir = Path(self.tmpdir)

    def tearDown(self) -> None:
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_create_snapshot_creates_three_files(self) -> None:
        """Snapshot crée packages.tsv, manual.txt, meta.json."""
        def mock_check_output(cmd, **kwargs):
            if "dpkg-query" in cmd:
                return "bash\t5.2-1\tinstall ok installed\n"
            if "apt-mark" in cmd:
                return "bash\nvim\n"
            return ""

        with patch("subprocess.check_output", side_effect=mock_check_output), \
             patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            meta_path = create_snapshot(snapshot_dir=self.snapshot_dir)

        self.assertTrue(meta_path.is_file())
        self.assertEqual(meta_path.name, "manifest.json")
        snap_dir = meta_path.parent
        self.assertTrue((snap_dir / "packages.tsv").is_file())
        self.assertTrue((snap_dir / "selections" / "manual.txt").is_file())
        self.assertTrue((snap_dir / "selections" / "holds.txt").is_file())
        self.assertTrue((snap_dir / "system" / "kernels.json").is_file())
        self.assertTrue((snap_dir / "manifest.sha256").is_file())

        # Vérifier le contenu du manifest.json v2
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema_version"], "2.0")
        self.assertFalse(data["full_system_restore_capable"])
        self.assertIn("timestamp", data)
        self.assertIn("deb_slim", data)
        self.assertIn("meta_packages_detected", data["system"])

    def test_list_snapshots_empty(self) -> None:
        """Liste vide quand aucun snapshot n'existe."""
        snapshots = list_snapshots(snapshot_dir=self.snapshot_dir)
        self.assertEqual(snapshots, [])

    def test_list_snapshots_with_data(self) -> None:
        """Liste un snapshot créé."""
        def mock_check_output(cmd, **kwargs):
            if "dpkg-query" in cmd:
                return "bash\t5.2-1\tinstall ok installed\n"
            if "apt-mark" in cmd:
                return "bash\n"
            return ""

        with patch("subprocess.check_output", side_effect=mock_check_output), \
             patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            create_snapshot(snapshot_dir=self.snapshot_dir)

        snapshots = list_snapshots(snapshot_dir=self.snapshot_dir)
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0]["badge"], "recent")
        self.assertEqual(snapshots[0]["age_days"], 0)

    def test_get_latest_snapshot(self) -> None:
        """Retourne le snapshot le plus récent."""
        self.assertIsNone(get_latest_snapshot(snapshot_dir=self.snapshot_dir))

        def mock_check_output(cmd, **kwargs):
            if "dpkg-query" in cmd:
                return "bash\t5.2-1\tinstall ok installed\n"
            return ""

        with patch("subprocess.check_output", side_effect=mock_check_output), \
             patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            create_snapshot(snapshot_dir=self.snapshot_dir)

        latest = get_latest_snapshot(snapshot_dir=self.snapshot_dir)
        self.assertIsNotNone(latest)
        self.assertEqual(latest["age_days"], 0)

    def test_find_snapshot_by_timestamp(self) -> None:
        """Trouve un snapshot par timestamp."""
        def mock_check_output(cmd, **kwargs):
            if "dpkg-query" in cmd:
                return "bash\t5.2-1\tinstall ok installed\n"
            return ""

        with patch("subprocess.check_output", side_effect=mock_check_output), \
             patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            meta_path = create_snapshot(snapshot_dir=self.snapshot_dir)

        snap_id = meta_path.parent.name
        found = find_snapshot(snap_id, snapshot_dir=self.snapshot_dir)
        self.assertIsNotNone(found)
        self.assertEqual(found["timestamp"], snap_id)
        self.assertEqual(found["snapshot_id"], snap_id)

        not_found = find_snapshot("2020-01-01_000000", snapshot_dir=self.snapshot_dir)
        self.assertIsNone(not_found)

    def test_rotate_snapshots_removes_old(self) -> None:
        """Supprime les snapshots de plus de 30 jours."""
        # Créer un snapshot avec un timestamp ancien
        old_timestamp = "2020-01-01_000000"
        (self.snapshot_dir / f"meta-{old_timestamp}.json").write_text(json.dumps({
            "timestamp": old_timestamp,
            "deb_slim_version": "1.0.0",
        }))
        (self.snapshot_dir / f"packages-{old_timestamp}.tsv").write_text("bash\t5.2\n")
        (self.snapshot_dir / f"manual-{old_timestamp}.txt").write_text("bash\n")

        # Créer un snapshot récent
        def mock_check_output(cmd, **kwargs):
            if "dpkg-query" in cmd:
                return "bash\t5.2-1\tinstall ok installed\n"
            return ""

        with patch("subprocess.check_output", side_effect=mock_check_output), \
             patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            create_snapshot(snapshot_dir=self.snapshot_dir)

        removed = rotate_snapshots(snapshot_dir=self.snapshot_dir, retention_days=30)
        self.assertIn(old_timestamp, removed)

        # Vérifier que le snapshot ancien a été supprimé
        self.assertFalse((self.snapshot_dir / f"meta-{old_timestamp}.json").exists())
        self.assertFalse((self.snapshot_dir / f"packages-{old_timestamp}.tsv").exists())
        self.assertFalse((self.snapshot_dir / f"manual-{old_timestamp}.txt").exists())

        # Le snapshot récent doit toujours exister
        snapshots = list_snapshots(snapshot_dir=self.snapshot_dir)
        self.assertEqual(len(snapshots), 1)

    def test_snapshot_badge_old(self) -> None:
        """Badge 'old' pour un snapshot de 7-30 jours."""
        # Créer un snapshot avec un timestamp de 15 jours
        from datetime import datetime, timedelta, timezone
        old_dt = datetime.now(timezone.utc) - timedelta(days=15)
        old_timestamp = old_dt.strftime("%Y-%m-%d_%H%M%S")
        (self.snapshot_dir / f"meta-{old_timestamp}.json").write_text(json.dumps({
            "timestamp": old_timestamp,
            "deb_slim_version": "1.0.0",
        }))

        snapshots = list_snapshots(snapshot_dir=self.snapshot_dir)
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0]["badge"], "old")

    def test_snapshot_badge_expired(self) -> None:
        """Badge 'expired' pour un snapshot de plus de 30 jours."""
        from datetime import datetime, timedelta, timezone
        old_dt = datetime.now(timezone.utc) - timedelta(days=45)
        old_timestamp = old_dt.strftime("%Y-%m-%d_%H%M%S")
        (self.snapshot_dir / f"meta-{old_timestamp}.json").write_text(json.dumps({
            "timestamp": old_timestamp,
            "deb_slim_version": "1.0.0",
        }))

        snapshots = list_snapshots(snapshot_dir=self.snapshot_dir)
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0]["badge"], "expired")

    def test_create_snapshot_raises_on_dpkg_query_failure(self) -> None:
        """Échec dpkg-query lève RuntimeError et n'écrit aucun fichier."""
        import subprocess

        with patch(
            "subprocess.check_output",
            side_effect=subprocess.CalledProcessError(1, ["dpkg-query"]),
        ):
            with self.assertRaises(RuntimeError):
                create_snapshot(snapshot_dir=self.snapshot_dir)

        self.assertEqual(list(self.snapshot_dir.iterdir()), [])

    def test_create_snapshot_raises_on_empty_dpkg_query(self) -> None:
        """Sortie dpkg-query vide lève RuntimeError sans fichier partiel."""
        with patch("subprocess.check_output", return_value="   \n"):
            with self.assertRaises(RuntimeError):
                create_snapshot(snapshot_dir=self.snapshot_dir)

        self.assertEqual(list(self.snapshot_dir.iterdir()), [])

    def test_create_snapshot_raises_on_apt_mark_failure(self) -> None:
        """Échec apt-mark showmanual lève RuntimeError sans fichier partiel."""
        import subprocess

        def mock_check_output(cmd, **kwargs):
            if "dpkg-query" in cmd:
                return "bash\t5.2-1\tinstall ok installed\n"
            if "apt-mark" in cmd:
                raise subprocess.CalledProcessError(2, cmd)
            return ""

        with patch("subprocess.check_output", side_effect=mock_check_output):
            with self.assertRaises(RuntimeError):
                create_snapshot(snapshot_dir=self.snapshot_dir)

        self.assertEqual(list(self.snapshot_dir.iterdir()), [])

    def test_create_snapshot_same_second_collision_gets_suffix(self) -> None:
        """Deux snapshots dans la même seconde reçoivent des timestamps distincts."""
        from datetime import datetime, timezone

        fixed_dt = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)

        def mock_check_output(cmd, **kwargs):
            if "dpkg-query" in cmd:
                return "bash\t5.2-1\tinstall ok installed\n"
            if "apt-mark" in cmd:
                return "bash\n"
            return ""

        with (
            patch("deb_slim.snapshot._utc_now", return_value=fixed_dt),
            patch("subprocess.check_output", side_effect=mock_check_output),
            patch("subprocess.run", return_value=MagicMock(returncode=1, stdout="")),
        ):
            meta1 = create_snapshot(snapshot_dir=self.snapshot_dir)
            meta2 = create_snapshot(snapshot_dir=self.snapshot_dir)

        self.assertNotEqual(meta1, meta2)
        self.assertTrue(meta1.parent.name.startswith("2026-12-24T120000Z-"))
        self.assertTrue(meta2.parent.name.startswith("2026-12-24T120000Z-"))
        self.assertNotEqual(meta1.parent.name, meta2.parent.name)

    def test_list_and_rotate_ignore_malformed_or_traversal_timestamp(self) -> None:
        """Un timestamp malformé ou de traversal dans meta-*.json est ignoré."""
        (self.snapshot_dir / "meta-bad.json").write_text(
            json.dumps({"timestamp": "../../etc/passwd", "deb_slim_version": "1.1.0"}),
            encoding="utf-8",
        )
        (self.snapshot_dir / "meta-nondict.json").write_text("[]", encoding="utf-8")

        self.assertEqual(list_snapshots(snapshot_dir=self.snapshot_dir), [])
        self.assertEqual(rotate_snapshots(snapshot_dir=self.snapshot_dir, retention_days=0), [])

    def test_list_snapshots_sets_packages_file_none_when_empty(self) -> None:
        """Un packages-*.tsv vide ne doit pas être exposé comme packages_file valide."""
        ts = "2026-12-24_120000"
        (self.snapshot_dir / f"meta-{ts}.json").write_text(
            json.dumps({"timestamp": ts, "deb_slim_version": "1.1.0"}),
            encoding="utf-8",
        )
        (self.snapshot_dir / f"packages-{ts}.tsv").write_text("", encoding="utf-8")

        snapshots = list_snapshots(snapshot_dir=self.snapshot_dir)
        self.assertEqual(len(snapshots), 1)
        self.assertIsNone(snapshots[0]["packages_file"])

    def test_get_snapshot_dir_returns_existing_path(self) -> None:
        """get_snapshot_dir() retourne un chemin utilisable."""
        from deb_slim.snapshot import get_snapshot_dir

        with patch("deb_slim.snapshot.DEFAULT_SNAPSHOT_DIR", self.snapshot_dir):
            self.assertEqual(get_snapshot_dir(), self.snapshot_dir)


if __name__ == "__main__":
    unittest.main()
