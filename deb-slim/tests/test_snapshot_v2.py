"""Tests complets du moteur de snapshot v2.0 (L4.2) :
manifeste versionné, SHA-256, APT expurgé, sauvegarde sélective de configs,
refus des secrets, erreurs disque, interruptions, corruption, fichiers manquants,
rotation protectrice, migration v1->v2, vérification avant restauration et CLI.
"""

from __future__ import annotations

import errno
import io
import json
import os
import shutil
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from deb_slim import cli
from deb_slim.ipc_protocol import IPCError, validate_operation_params
from deb_slim.restore import restore_from_snapshot
from deb_slim.snapshot import (
    SNAPSHOT_ID_RE,
    STATE_COMPLETE,
    STATE_CORRUPTED,
    STATE_INCOMPLETE,
    STATE_LEGACY_V1,
    create_snapshot,
    list_snapshots,
    migrate_legacy_snapshot,
    pin_snapshot,
    plan_rotation,
    rotate_snapshots_detailed,
    unpin_snapshot,
    verify_snapshot,
)


def _mock_dpkg_outputs(
    *,
    packages: str = (
        "bash\tamd64\t5.2.37-2\tinstall ok installed\trequired\tbash\n"
        "evolution\tamd64\t3.54.0-1\tinstall ok installed\toptional\tevolution\n"
        "linux-image-6.12.10-amd64\tamd64\t6.12.10-1\thold ok installed\toptional\tlinux\n"
    ),
    manual: str = "bash\nevolution\n",
    auto: str = "libc6\n",
    hold: str = "linux-image-6.12.10-amd64\n",
):
    def _check_output(cmd, **kwargs):
        if cmd[0] == "dpkg-query":
            return packages
        if cmd == ["apt-mark", "showmanual"]:
            return manual
        if cmd == ["apt-mark", "showauto"]:
            return auto
        if cmd == ["apt-mark", "showhold"]:
            return hold
        if cmd == ["dpkg", "--print-architecture"]:
            return "amd64\n"
        if cmd == ["dpkg", "--print-foreign-architectures"]:
            return "i386\n"
        return ""

    return _check_output


class TestSnapshotV2(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()
        self.base = Path(self.tmpdir)
        self.snap_dir = self.base / "snapshots_root"
        self.apt_dir = self.base / "apt"
        self.apt_dir.mkdir(parents=True)
        (self.apt_dir / "sources.list.d").mkdir()
        (self.apt_dir / "preferences.d").mkdir()
        (self.apt_dir / "sources.list").write_text(
            "deb https://alice:s3cr3t@deb.debian.org/debian trixie main\n",
            encoding="utf-8",
        )
        (self.apt_dir / "sources.list.d" / "debian.sources").write_text(
            "Types: deb\nURIs: https://bob:tok@mirror.example.org/debian\nSuites: trixie\n",
            encoding="utf-8",
        )
        # auth.conf ne doit JAMAIS être capturé
        (self.apt_dir / "auth.conf").write_text("machine secret login admin password hunter2\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _create_sample_v2(self, config_paths=None, **kwargs) -> Path:
        with (
            patch("subprocess.check_output", side_effect=_mock_dpkg_outputs()),
            patch("subprocess.run", return_value=MagicMock(returncode=1, stdout="")),
        ):
            return create_snapshot(
                snapshot_dir=self.snap_dir,
                apt_root=self.apt_dir,
                config_paths=config_paths,
                **kwargs,
            )

    def test_v2_manifest_apt_redaction_and_verify_ok(self) -> None:
        """Crée un snapshot v2 complet, vérifie SHA-256 et expurgation des identifiants APT."""
        manifest_path = self._create_sample_v2(
            trigger_type="manual",
            profile="PRUDENT",
            reason="Test L4.2",
        )
        snap_id = manifest_path.parent.name
        self.assertRegex(snap_id, SNAPSHOT_ID_RE)

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], "2.0")
        self.assertEqual(manifest["state"], "COMMITTED")
        self.assertFalse(manifest["full_system_restore_capable"])
        self.assertEqual(manifest["summary"]["packages_installed_count"], 2)
        self.assertEqual(manifest["summary"]["packages_hold_count"], 1)
        self.assertEqual(manifest["summary"]["apt_sources_count"], 2)
        self.assertEqual(manifest["system"]["architecture"], "amd64")
        self.assertEqual(manifest["system"]["foreign_architectures"], ["i386"])

        # Vérifier qu'aucun secret APT n'a été sauvegardé
        stored_sources = list((manifest_path.parent / "apt" / "sources").iterdir())
        joined = "\n".join(p.read_text(encoding="utf-8") for p in stored_sources)
        self.assertNotIn("s3cr3t", joined)
        self.assertNotIn("hunter2", joined)
        self.assertNotIn("bob:tok", joined)
        self.assertIn("[REDACTED]@", joined)
        self.assertFalse(any("auth.conf" in p.name for p in stored_sources))

        # Permissions restrictives
        mode_dir = stat.S_IMODE(os.lstat(manifest_path.parent).st_mode)
        mode_manifest = stat.S_IMODE(os.lstat(manifest_path).st_mode)
        self.assertEqual(mode_dir, 0o750)
        self.assertEqual(mode_manifest, 0o640)

        ver = verify_snapshot(snap_id, snapshot_dir=self.snap_dir, strict=True)
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["status"], STATE_COMPLETE)
        self.assertGreaterEqual(ver["checked_files"], 7)

    def test_selective_config_backup_refuses_secrets_symlinks_and_traversal(self) -> None:
        """Sauvegarde un fichier bénin (0700/0600) et refuse clés privées, symlinks et traversal."""
        ok_cfg = self.base / "custom.conf"
        ok_cfg.write_text("timeout=30\n", encoding="utf-8")

        key_cfg = self.base / "cert.pem"
        key_cfg.write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIB...\n", encoding="utf-8")

        env_cfg = self.base / ".env"
        env_cfg.write_text("SECRET=123\n", encoding="utf-8")

        link_cfg = self.base / "link.conf"
        link_cfg.symlink_to(ok_cfg)

        manifest_path = self._create_sample_v2(
            config_paths=[
                str(ok_cfg),
                str(key_cfg),
                str(env_cfg),
                str(link_cfg),
                "/etc/shadow",
                "/etc/../etc/passwd",
            ],
        )
        cfg_dir = manifest_path.parent / "configs"
        self.assertEqual(stat.S_IMODE(os.lstat(cfg_dir).st_mode), 0o700)
        index = json.loads((cfg_dir / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(index["captured_count"], 1)
        by_origin = {e["origin_path"]: e["status"] for e in index["entries"]}
        self.assertEqual(by_origin[str(ok_cfg)], "CAPTURED")
        self.assertEqual(by_origin[str(key_cfg)], "REFUSED_SECRET")
        self.assertEqual(by_origin[str(env_cfg)], "REFUSED_SECRET")
        self.assertEqual(by_origin[str(link_cfg)], "REFUSED_SYMLINK")
        self.assertEqual(by_origin["/etc/shadow"], "REFUSED_SECRET")
        self.assertEqual(by_origin["/etc/../etc/passwd"], "REFUSED_PATH")

        captured_file = cfg_dir / "files" / "0001.bin"
        self.assertEqual(stat.S_IMODE(os.lstat(captured_file).st_mode), 0o600)
        self.assertEqual(captured_file.read_text(encoding="utf-8"), "timeout=30\n")

    def test_disk_error_and_interruption_leave_no_committed_snapshot(self) -> None:
        """Une erreur disque (ENOSPC) ou KeyboardInterrupt ne laisse aucun snapshot partiel."""
        with (
            patch("subprocess.check_output", side_effect=_mock_dpkg_outputs()),
            patch("subprocess.run", return_value=MagicMock(returncode=1, stdout="")),
            patch("deb_slim.snapshot._atomic_write_bytes", side_effect=OSError(errno.ENOSPC, "No space left")),
        ):
            with self.assertRaises(RuntimeError):
                create_snapshot(snapshot_dir=self.snap_dir, apt_root=self.apt_dir)

        self.assertEqual(list_snapshots(self.snap_dir, include_invalid=True), [])
        staging = self.snap_dir / ".staging"
        self.assertEqual(list(staging.iterdir()) if staging.exists() else [], [])

        # Interruption en cours de capture
        orig_write = __import__("deb_slim.snapshot", fromlist=["_write_artifact"])._write_artifact
        calls = {"n": 0}

        def interrupt_on_second(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise KeyboardInterrupt("CTRL+C simulé")
            return orig_write(*args, **kwargs)

        with (
            patch("subprocess.check_output", side_effect=_mock_dpkg_outputs()),
            patch("subprocess.run", return_value=MagicMock(returncode=1, stdout="")),
            patch("deb_slim.snapshot._write_artifact", side_effect=interrupt_on_second),
        ):
            with self.assertRaises(KeyboardInterrupt):
                create_snapshot(snapshot_dir=self.snap_dir, apt_root=self.apt_dir)

        self.assertEqual(list_snapshots(self.snap_dir, include_invalid=True), [])
        self.assertEqual(list(staging.iterdir()) if staging.exists() else [], [])

    def test_corruption_missing_file_and_restore_refusal(self) -> None:
        """Toute corruption SHA-256 ou fichier requis manquant est détecté et refusé en restauration."""
        m1 = self._create_sample_v2()
        id1 = m1.parent.name
        # Corrompre un octet dans packages.tsv
        pkg_file = m1.parent / "packages.tsv"
        pkg_file.write_text(pkg_file.read_text(encoding="utf-8") + "evil\tamd64\t1.0\tinstall ok installed\n", encoding="utf-8")

        ver1 = verify_snapshot(id1, snapshot_dir=self.snap_dir)
        self.assertFalse(ver1["valid"])
        self.assertEqual(ver1["status"], STATE_CORRUPTED)
        self.assertIn("packages.tsv", ver1["mismatched_artifacts"])

        # Par défaut list_snapshots() exclut le corrompu ; include_invalid=True l'affiche
        self.assertEqual(list_snapshots(self.snap_dir, include_invalid=False), [])
        self.assertEqual(len(list_snapshots(self.snap_dir, include_invalid=True)), 1)

        # La restauration refuse immédiatement le snapshot corrompu
        res_corrupt = restore_from_snapshot(timestamp=id1, snapshot_dir=self.snap_dir, dry_run=True)
        self.assertEqual(res_corrupt["status"], "CORRUPTED_SNAPSHOT")

        # Fichier requis manquant -> INCOMPLETE
        m2 = self._create_sample_v2()
        id2 = m2.parent.name
        (m2.parent / "selections" / "manual.txt").unlink()
        ver2 = verify_snapshot(id2, snapshot_dir=self.snap_dir)
        self.assertFalse(ver2["valid"])
        self.assertEqual(ver2["status"], STATE_INCOMPLETE)
        self.assertIn("selections/manual.txt", ver2["missing_artifacts"])
        res_inc = restore_from_snapshot(timestamp=id2, snapshot_dir=self.snap_dir, dry_run=True)
        self.assertEqual(res_inc["status"], "INVALID_SNAPSHOT")

        # Fichier inattendu : warning en mode normal, CORRUPTED en mode strict
        m3 = self._create_sample_v2()
        id3 = m3.parent.name
        (m3.parent / "extra.txt").write_text("stray", encoding="utf-8")
        ver3_normal = verify_snapshot(id3, snapshot_dir=self.snap_dir, strict=False)
        self.assertTrue(ver3_normal["valid"])
        self.assertIn("extra.txt", ver3_normal["unexpected_files"])
        ver3_strict = verify_snapshot(id3, snapshot_dir=self.snap_dir, strict=True)
        self.assertFalse(ver3_strict["valid"])
        self.assertEqual(ver3_strict["status"], STATE_CORRUPTED)

    def test_rotation_never_removes_invalid_or_pinned_snapshots(self) -> None:
        """La rotation préserve toujours les snapshots INCOMPLETE, CORRUPTED et épinglés."""
        old_dt = datetime.now(timezone.utc) - timedelta(days=90)
        new_dt = datetime.now(timezone.utc)

        with patch("deb_slim.snapshot._utc_now", return_value=old_dt):
            m_pinned = self._create_sample_v2()
            id_pinned = m_pinned.parent.name
            m_expired = self._create_sample_v2()
            id_expired = m_expired.parent.name
            m_corrupt = self._create_sample_v2()
            id_corrupt = m_corrupt.parent.name

        # Corrompre un ancien snapshot
        (m_corrupt.parent / "manifest.json").write_text("{invalid json", encoding="utf-8")
        pin_snapshot(id_pinned, reason="Sauvegarde de référence", snapshot_dir=self.snap_dir)

        with patch("deb_slim.snapshot._utc_now", return_value=new_dt):
            m_recent = self._create_sample_v2()
            id_recent = m_recent.parent.name

        plan = plan_rotation(self.snap_dir, retention_days=30, min_keep_healthy=1)
        removed_plan_ids = {r["snapshot_id"] for r in plan["remove"]}
        skipped_ids = {s["snapshot_id"] for s in plan["skipped_invalid"]}
        self.assertIn(id_expired, removed_plan_ids)
        self.assertNotIn(id_pinned, removed_plan_ids)
        self.assertNotIn(id_recent, removed_plan_ids)
        self.assertIn(id_corrupt, skipped_ids)

        rep = rotate_snapshots_detailed(self.snap_dir, retention_days=30, min_keep_healthy=1)
        self.assertEqual(rep["removed"], [id_expired])
        self.assertTrue((self.snap_dir / "snapshots" / id_pinned).is_dir())
        self.assertTrue((self.snap_dir / "snapshots" / id_recent).is_dir())
        self.assertTrue((self.snap_dir / "snapshots" / id_corrupt).is_dir())
        self.assertTrue(unpin_snapshot(id_pinned, snapshot_dir=self.snap_dir))

    def test_migrate_legacy_v1_to_v2_and_ipc_validation(self) -> None:
        """Migre un snapshot legacy v1 vers v2.0 sans supprimer la source et valide les IDs IPC."""
        legacy_ts = "2026-12-20_101500"
        self.snap_dir.mkdir(parents=True, exist_ok=True)
        (self.snap_dir / f"meta-{legacy_ts}.json").write_text(
            json.dumps({"timestamp": legacy_ts, "deb_slim_version": "1.1.0", "hostname": "vm", "kernel": "6.12.8-amd64"}),
            encoding="utf-8",
        )
        (self.snap_dir / f"packages-{legacy_ts}.tsv").write_text(
            "bash\t5.2-1\tinstall ok installed\nevolution\t3.50-1\tinstall ok installed\n",
            encoding="utf-8",
        )
        (self.snap_dir / f"manual-{legacy_ts}.txt").write_text("bash\nevolution\n", encoding="utf-8")

        ver_v1 = verify_snapshot(legacy_ts, snapshot_dir=self.snap_dir)
        self.assertTrue(ver_v1["valid"])
        self.assertEqual(ver_v1["status"], STATE_LEGACY_V1)

        mig = migrate_legacy_snapshot(legacy_ts, snapshot_dir=self.snap_dir, keep_legacy=True)
        self.assertTrue(Path(mig["manifest_path"]).is_file())
        self.assertTrue((self.snap_dir / f"meta-{legacy_ts}.json").is_file())

        ver_v2 = verify_snapshot(mig["snapshot_id"], snapshot_dir=self.snap_dir)
        self.assertTrue(ver_v2["valid"])

        # Validation IPC accepte v2 et refuse le traversal
        validated = validate_operation_params("restore.dry_run", {"timestamp": mig["snapshot_id"]})
        self.assertEqual(validated["timestamp"], mig["snapshot_id"])
        with self.assertRaises(IPCError):
            validate_operation_params("restore.dry_run", {"timestamp": "../bad"})

    def test_cli_snapshot_create_list_verify(self) -> None:
        """Teste les commandes CLI deb-slim snapshot create / list / verify."""
        buf_create = io.StringIO()
        with (
            patch("subprocess.check_output", side_effect=_mock_dpkg_outputs()),
            patch("subprocess.run", return_value=MagicMock(returncode=1, stdout="")),
            patch("deb_slim.snapshot._APT_SOURCES_DIR_DEFAULT", self.apt_dir),
            redirect_stdout(buf_create),
        ):
            rc_c = cli.main(["snapshot", "create", "--snapshot-dir", str(self.snap_dir), "--json"])
        self.assertEqual(rc_c, 0)
        created = json.loads(buf_create.getvalue())
        self.assertEqual(created["schema_version"], "2.0")
        self.assertFalse(created["full_system_restore_capable"])
        snap_id = created["snapshot_id"]

        buf_list = io.StringIO()
        with redirect_stdout(buf_list):
            rc_l = cli.main(["snapshot", "list", "--snapshot-dir", str(self.snap_dir), "--json"])
        self.assertEqual(rc_l, 0)
        listed = json.loads(buf_list.getvalue())
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["snapshots"][0]["snapshot_id"], snap_id)

        buf_ver = io.StringIO()
        with redirect_stdout(buf_ver):
            rc_v = cli.main(["snapshot", "verify", snap_id, "--snapshot-dir", str(self.snap_dir), "--json"])
        self.assertEqual(rc_v, 0)
        self.assertTrue(json.loads(buf_ver.getvalue())["valid"])

        # Corrompre puis vérifier code retour 1
        (self.snap_dir / "snapshots" / snap_id / "packages.tsv").write_text("bad\n", encoding="utf-8")
        buf_bad = io.StringIO()
        with redirect_stdout(buf_bad), redirect_stderr(io.StringIO()):
            rc_bad = cli.main(["snapshot", "verify", snap_id, "--snapshot-dir", str(self.snap_dir), "--json"])
        self.assertEqual(rc_bad, 1)
        self.assertEqual(json.loads(buf_bad.getvalue())["status"], STATE_CORRUPTED)


if __name__ == "__main__":
    unittest.main()
