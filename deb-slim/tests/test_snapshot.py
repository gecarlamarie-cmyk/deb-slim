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
        timestamp = meta_path.stem.replace("meta-", "")
        self.assertTrue((self.snapshot_dir / f"packages-{timestamp}.tsv").is_file())
        self.assertTrue((self.snapshot_dir / f"manual-{timestamp}.txt").is_file())

        # Vérifier le contenu du meta.json
        data = json.loads(meta_path.read_text())
        self.assertIn("timestamp", data)
        self.assertIn("deb_slim_version", data)
        self.assertIn("meta_packages_detected", data)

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

        timestamp = meta_path.stem.replace("meta-", "")
        found = find_snapshot(timestamp, snapshot_dir=self.snapshot_dir)
        self.assertIsNotNone(found)
        self.assertEqual(found["timestamp"], timestamp)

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


if __name__ == "__main__":
    unittest.main()
