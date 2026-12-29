"""Tests unitaires isolés (mocks) pour les fournisseurs natifs L4.4 (Btrfs / LVM)."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from deb_slim import cli
from deb_slim.snapshot_providers import (
    FORBIDDEN_PARTITION_COMMANDS,
    STATUS_AVAILABLE,
    STATUS_DISABLED_BY_DEFAULT,
    STATUS_INSUFFICIENT_SPACE,
    STATUS_UNAVAILABLE,
    STATUS_UNSUPPORTED_LAYOUT,
    BtrfsSnapshotProvider,
    LvmSnapshotProvider,
    SnapshotProvider,
    ensure_not_dpkg_snapshot_path,
    get_provider,
    get_providers,
    probe_all_providers,
    validate_native_snapshot_name,
)
from deb_slim.snapshot_providers.base import run_safe_command


def _proc(args: list[str] | tuple[str, ...], returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(list(args), returncode=returncode, stdout=stdout, stderr=stderr)


class TestSnapshotProvidersRegistryAndGuards(unittest.TestCase):
    def test_providers_disabled_by_default_and_separated_from_dpkg(self) -> None:
        providers = get_providers()
        self.assertEqual(set(providers.keys()), {"btrfs", "lvm"})
        for pid, provider in providers.items():
            self.assertIsInstance(provider, SnapshotProvider)
            self.assertFalse(provider.enabled, f"{pid} ne doit pas être activé par défaut")
            self.assertFalse(provider.enabled_by_default)
            self.assertFalse(provider.live_tested)

        report = probe_all_providers()
        self.assertEqual(report["snapshot_category"], "native_system")
        self.assertEqual(report["logical_snapshot_category"], "logical_dpkg_v2")
        self.assertFalse(report["mixed_with_dpkg_snapshots"])
        self.assertFalse(report["default_enabled"])

    def test_unknown_provider_and_name_validation(self) -> None:
        with self.assertRaises(ValueError):
            get_provider("zfs")

        self.assertEqual(validate_native_snapshot_name("deb-slim-20261229-pre"), "deb-slim-20261229-pre")
        for bad in ("", "other-snap", "deb-slim-../bad", "deb-slim-a/b", "deb-slim-bad name"):
            with self.assertRaises(ValueError):
                validate_native_snapshot_name(bad)

    def test_dpkg_path_separation_and_partition_commands_forbidden(self) -> None:
        with self.assertRaises(ValueError):
            ensure_not_dpkg_snapshot_path("/var/backups/deb-slim/native")
        with self.assertRaises(ValueError):
            BtrfsSnapshotProvider(snapshot_root="/var/backups/deb-slim/btrfs")

        for cmd in sorted(FORBIDDEN_PARTITION_COMMANDS)[:5]:
            with self.assertRaises(PermissionError):
                run_safe_command([cmd, "/dev/sda"])

    def test_cli_snapshot_providers_json_is_read_only(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(["snapshot", "providers", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertFalse(payload["mixed_with_dpkg_snapshots"])
        self.assertIn("btrfs", payload["providers"])
        self.assertIn("lvm", payload["providers"])
        self.assertFalse(payload["providers"]["btrfs"]["enabled"])
        self.assertFalse(payload["providers"]["lvm"]["enabled"])


class TestBtrfsSnapshotProvider(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.snap_root = self.root / "snapshots_btrfs"
        self.snap_root.mkdir()
        self.mounts = self.root / "mounts"
        self.btrfs_usage_ok = (
            "Overall:\n"
            "    Device size:\t\t100000000000\n"
            "    Used:\t\t\t30000000000\n"
            "    Free (estimated):\t\t70000000000\n"
        )
        self.btrfs_usage_full = (
            "Overall:\n"
            "    Device size:\t\t100000000000\n"
            "    Used:\t\t\t92000000000\n"
            "    Free (estimated):\t\t8000000000\n"
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_mounts(self, content: str) -> None:
        self.mounts.write_text(content, encoding="utf-8")

    def _valid_mounts(self) -> str:
        return (
            f"/dev/sda2 / btrfs rw,relatime,subvol=/@ 0 0\n"
            f"/dev/sda2 /home btrfs rw,relatime,subvol=/@home 0 0\n"
            f"/dev/sda2 {self.snap_root} btrfs rw,relatime,subvol=/@snapshots 0 0\n"
            f"/dev/sda1 /boot/efi vfat rw,relatime 0 0\n"
            f"/dev/sda3 /boot ext4 rw,relatime 0 0\n"
        )

    def test_probe_missing_binary_and_unsupported_layouts(self) -> None:
        self._write_mounts(self._valid_mounts())
        p_missing = BtrfsSnapshotProvider(
            snapshot_root=self.snap_root,
            mounts_path=self.mounts,
            which_fn=lambda _: None,
        )
        self.assertEqual(p_missing.probe().status, STATUS_UNAVAILABLE)

        # Racine non Btrfs
        self._write_mounts("/dev/sda2 / ext4 rw,relatime 0 0\n")
        p_ext4 = BtrfsSnapshotProvider(
            snapshot_root=self.snap_root,
            mounts_path=self.mounts,
            which_fn=lambda name: "/usr/bin/btrfs" if name == "btrfs" else None,
        )
        self.assertEqual(p_ext4.probe().status, STATUS_UNSUPPORTED_LAYOUT)

        # Layout Btrfs à plat (sans subvolume dédié)
        self._write_mounts("/dev/sda2 / btrfs rw,relatime 0 0\n")
        p_flat = BtrfsSnapshotProvider(
            snapshot_root=self.snap_root,
            mounts_path=self.mounts,
            which_fn=lambda name: "/usr/bin/btrfs" if name == "btrfs" else None,
        )
        self.assertEqual(p_flat.probe().status, STATUS_UNSUPPORTED_LAYOUT)

    def test_probe_space_guard_and_disabled_by_default(self) -> None:
        self._write_mounts(self._valid_mounts())
        p_full = BtrfsSnapshotProvider(
            enabled=True,
            snapshot_root=self.snap_root,
            mounts_path=self.mounts,
            which_fn=lambda _: "/usr/bin/btrfs",
            runner=lambda args, _t: _proc(args, stdout=self.btrfs_usage_full),
        )
        res_full = p_full.probe()
        self.assertEqual(res_full.status, STATUS_INSUFFICIENT_SPACE)
        self.assertFalse(res_full.ready_for_create)

        p_disabled = BtrfsSnapshotProvider(
            enabled=False,
            snapshot_root=self.snap_root,
            mounts_path=self.mounts,
            which_fn=lambda _: "/usr/bin/btrfs",
            runner=lambda args, _t: _proc(args, stdout=self.btrfs_usage_ok),
        )
        res_disabled = p_disabled.probe()
        self.assertEqual(res_disabled.status, STATUS_DISABLED_BY_DEFAULT)
        self.assertTrue(res_disabled.available)
        self.assertFalse(res_disabled.ready_for_create)
        self.assertIn("/boot/efi", res_disabled.layout["excluded_mounts"])
        self.assertIn("/boot", res_disabled.layout["excluded_mounts"])
        self.assertIn("/home", res_disabled.layout["excluded_mounts"])

    def test_create_simulation_confirmation_and_confirmed_execution(self) -> None:
        self._write_mounts(self._valid_mounts())
        calls: list[list[str]] = []

        def fake_runner(args: list[str], _t: float) -> subprocess.CompletedProcess[str]:
            calls.append(list(args))
            if args[1:3] == ["filesystem", "usage"]:
                return _proc(args, stdout=self.btrfs_usage_ok)
            return _proc(args, stdout="Create a readonly snapshot\n")

        # Désactivé : refuse création réelle mais autorise simulation
        p_off = BtrfsSnapshotProvider(
            enabled=False,
            snapshot_root=self.snap_root,
            mounts_path=self.mounts,
            which_fn=lambda _: "/usr/bin/btrfs",
            runner=fake_runner,
        )
        sim = p_off.create("deb-slim-test1")
        self.assertTrue(sim.ok)
        self.assertTrue(sim.dry_run)
        self.assertEqual(sim.command_preview[:4], ["/usr/bin/btrfs", "subvolume", "snapshot", "-r"])
        denied_off = p_off.create("deb-slim-test1", dry_run=False, confirm=True)
        self.assertFalse(denied_off.ok)
        self.assertEqual(denied_off.status, STATUS_DISABLED_BY_DEFAULT)

        # Activé sans confirm=True : refusé
        p_on = BtrfsSnapshotProvider(
            enabled=True,
            snapshot_root=self.snap_root,
            mounts_path=self.mounts,
            which_fn=lambda _: "/usr/bin/btrfs",
            runner=fake_runner,
        )
        self.assertEqual(p_on.probe().status, STATUS_AVAILABLE)
        denied_conf = p_on.create("deb-slim-test1", dry_run=False, confirm=False)
        self.assertFalse(denied_conf.ok)
        self.assertEqual(denied_conf.status, "CONFIRMATION_REQUIRED")

        # Activé + confirm=True : exécuté avec -r
        created = p_on.create("deb-slim-test1", dry_run=False, confirm=True)
        self.assertTrue(created.ok)
        self.assertEqual(created.status, "CREATED")
        self.assertIn(
            ["/usr/bin/btrfs", "subvolume", "snapshot", "-r", "/", str(self.snap_root / "deb-slim-test1")],
            calls,
        )

    def test_list_verify_delete_and_restore_conditions(self) -> None:
        self._write_mounts(self._valid_mounts())
        owned = self.snap_root / "deb-slim-snap1"
        foreign = self.snap_root / "user-manual-snap"
        owned.mkdir()
        foreign.mkdir()

        def fake_runner(args: list[str], _t: float) -> subprocess.CompletedProcess[str]:
            if args[1:3] == ["property", "get"]:
                return _proc(args, stdout="ro=false\n")
            return _proc(args, stdout="Delete subvolume\n")

        provider = BtrfsSnapshotProvider(
            enabled=True,
            snapshot_root=self.snap_root,
            mounts_path=self.mounts,
            which_fn=lambda _: "/usr/bin/btrfs",
            runner=fake_runner,
        )
        listed = provider.list()
        self.assertEqual([s.name for s in listed], ["deb-slim-snap1"])

        ver = provider.verify("deb-slim-snap1")
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["status"], "WRITABLE_WARNING")

        # Refuse suppression d'un snapshot non deb-slim-
        refused_foreign = provider.delete("user-manual-snap", dry_run=False, confirm=True)
        self.assertFalse(refused_foreign.ok)
        self.assertEqual(refused_foreign.status, "INVALID_REF")

        # Refuse suppression sans confirm=True
        refused_conf = provider.delete("deb-slim-snap1", dry_run=False, confirm=False)
        self.assertFalse(refused_conf.ok)
        self.assertEqual(refused_conf.status, "CONFIRMATION_REQUIRED")

        # Simulation puis suppression confirmée
        self.assertTrue(provider.delete("deb-slim-snap1", dry_run=True).ok)
        deleted = provider.delete("deb-slim-snap1", dry_run=False, confirm=True)
        self.assertTrue(deleted.ok)
        self.assertEqual(deleted.status, "DELETED")

        # Conditions de restauration
        cond = provider.check_restore_conditions("deb-slim-snap1")
        self.assertTrue(cond.eligible)
        self.assertFalse(cond.safe_to_auto_restore)
        self.assertTrue(cond.requires_reboot)
        self.assertIn("/boot/efi", cond.excluded_mounts)
        self.assertTrue(any("grub-btrfs" in step for step in cond.rollback_steps))


class TestLvmSnapshotProvider(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.mounts = self.root / "mounts"
        self.mounts.write_text(
            "/dev/mapper/debvg-root / ext4 rw,relatime 0 0\n"
            "/dev/mapper/debvg-home /home ext4 rw,relatime 0 0\n"
            "/dev/sda2 /boot ext4 rw,relatime 0 0\n"
            "/dev/sda1 /boot/efi vfat rw,relatime 0 0\n",
            encoding="utf-8",
        )
        self.bins = {name: f"/sbin/{name}" for name in ("lvs", "vgs", "lvcreate", "lvremove")}

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _lvs_json(self, rows: list[dict[str, str]]) -> str:
        return json.dumps({"report": [{"lv": rows}]})

    def _vgs_json(self, vg_free: int) -> str:
        return json.dumps({"report": [{"vg": [{"vg_name": "debvg", "vg_free": str(vg_free), "vg_size": "100000000000"}]}]})

    def test_probe_missing_binaries_and_non_lvm_root(self) -> None:
        p_missing = LvmSnapshotProvider(mounts_path=self.mounts, which_fn=lambda _: None)
        self.assertEqual(p_missing.probe().status, STATUS_UNAVAILABLE)

        self.mounts.write_text("/dev/sda2 / ext4 rw,relatime 0 0\n", encoding="utf-8")
        p_non_lvm = LvmSnapshotProvider(mounts_path=self.mounts, which_fn=lambda n: self.bins.get(n))
        self.assertEqual(p_non_lvm.probe().status, STATUS_UNSUPPORTED_LAYOUT)

    def test_thin_pool_healthy_vs_saturated_and_create(self) -> None:
        def runner_factory(data_pct: str, meta_pct: str):
            calls: list[list[str]] = []

            def fake_runner(args: list[str], _t: float) -> subprocess.CompletedProcess[str]:
                calls.append(list(args))
                if args[0].endswith("lvs"):
                    return _proc(args, stdout=self._lvs_json([
                        {"vg_name": "debvg", "lv_name": "root", "lv_attr": "Vwi-aotz--", "segtype": "thin", "pool_lv": "thinpool", "origin": "", "lv_size": "30000000000", "data_percent": data_pct, "metadata_percent": meta_pct, "snap_percent": ""},
                        {"vg_name": "debvg", "lv_name": "thinpool", "lv_attr": "twi-aotz--", "segtype": "thin-pool", "pool_lv": "", "origin": "", "lv_size": "80000000000", "data_percent": data_pct, "metadata_percent": meta_pct, "snap_percent": ""},
                    ]))
                return _proc(args, stdout="Logical volume created.\n")

            return fake_runner, calls

        # Saturé data >= 80%
        sat_runner, _ = runner_factory("85.0", "20.0")
        p_sat = LvmSnapshotProvider(enabled=True, mounts_path=self.mounts, which_fn=lambda n: self.bins.get(n), runner=sat_runner)
        self.assertEqual(p_sat.probe().status, STATUS_INSUFFICIENT_SPACE)

        # Saturé metadata >= 80%
        msat_runner, _ = runner_factory("30.0", "82.0")
        p_msat = LvmSnapshotProvider(enabled=True, mounts_path=self.mounts, which_fn=lambda n: self.bins.get(n), runner=msat_runner)
        self.assertEqual(p_msat.probe().status, STATUS_INSUFFICIENT_SPACE)

        # Sain mais désactivé par défaut
        ok_runner, calls = runner_factory("40.0", "15.0")
        p_off = LvmSnapshotProvider(enabled=False, mounts_path=self.mounts, which_fn=lambda n: self.bins.get(n), runner=ok_runner)
        self.assertEqual(p_off.probe().status, STATUS_DISABLED_BY_DEFAULT)
        self.assertFalse(p_off.create("deb-slim-thin1", dry_run=False, confirm=True).ok)

        # Sain, activé, simulation puis exécution confirmée
        p_on = LvmSnapshotProvider(enabled=True, mounts_path=self.mounts, which_fn=lambda n: self.bins.get(n), runner=ok_runner)
        sim = p_on.create("deb-slim-thin1")
        self.assertTrue(sim.ok)
        self.assertEqual(sim.command_preview, ["/sbin/lvcreate", "-s", "--name", "deb-slim-thin1", "debvg/root"])
        self.assertEqual(p_on.create("deb-slim-thin1", dry_run=False, confirm=False).status, "CONFIRMATION_REQUIRED")
        res = p_on.create("deb-slim-thin1", dry_run=False, confirm=True)
        self.assertTrue(res.ok)
        self.assertIn(["/sbin/lvcreate", "-s", "--name", "deb-slim-thin1", "debvg/root"], calls)

    def test_thick_space_invalid_snapshot_delete_and_rollback(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(args: list[str], _t: float) -> subprocess.CompletedProcess[str]:
            calls.append(list(args))
            if args[0].endswith("lvs"):
                return _proc(args, stdout=self._lvs_json([
                    {"vg_name": "debvg", "lv_name": "root", "lv_attr": "owi-aos---", "segtype": "linear", "pool_lv": "", "origin": "", "lv_size": "30000000000", "data_percent": "", "metadata_percent": "", "snap_percent": ""},
                    {"vg_name": "debvg", "lv_name": "deb-slim-bad", "lv_attr": "swi-I-s---", "segtype": "linear", "pool_lv": "", "origin": "root", "lv_size": "2147483648", "data_percent": "", "metadata_percent": "", "snap_percent": "100.0"},
                    {"vg_name": "debvg", "lv_name": "other-snap", "lv_attr": "swi-a-s---", "segtype": "linear", "pool_lv": "", "origin": "root", "lv_size": "2147483648", "data_percent": "", "metadata_percent": "", "snap_percent": "12.0"},
                ]))
            if args[0].endswith("vgs"):
                return _proc(args, stdout=self._vgs_json(4 * 1024 * 1024 * 1024))
            return _proc(args, stdout="OK\n")

        provider = LvmSnapshotProvider(
            enabled=True,
            thick_snapshot_size_mb=2048,
            mounts_path=self.mounts,
            which_fn=lambda n: self.bins.get(n),
            runner=fake_runner,
        )
        probe_res = provider.probe()
        self.assertEqual(probe_res.status, STATUS_AVAILABLE)
        self.assertEqual(probe_res.layout["lvm_mode"], "thick")

        created = provider.create("deb-slim-thick1", dry_run=False, confirm=True)
        self.assertTrue(created.ok)
        self.assertIn(["/sbin/lvcreate", "-s", "-L", "2048M", "-n", "deb-slim-thick1", "debvg/root"], calls)

        # list() exclut other-snap
        listed = provider.list()
        self.assertEqual([s.name for s in listed], ["deb-slim-bad"])
        self.assertEqual(listed[0].status, "INVALID")

        # verify() et check_restore_conditions() bloquent un snapshot invalidé
        ver = provider.verify("deb-slim-bad")
        self.assertFalse(ver["valid"])
        self.assertEqual(ver["status"], "INVALID")
        cond = provider.check_restore_conditions("deb-slim-bad")
        self.assertFalse(cond.eligible)
        self.assertFalse(cond.safe_to_auto_restore)
        self.assertTrue(any("lvconvert --merge" in s for s in cond.rollback_steps))
        self.assertIn("/boot/efi", cond.excluded_mounts)

        # delete() refuse un LV non deb-slim- et exige confirm=True
        self.assertEqual(provider.delete("debvg/other-snap", dry_run=False, confirm=True).status, "INVALID_REF")
        self.assertEqual(provider.delete("deb-slim-bad", dry_run=False, confirm=False).status, "CONFIRMATION_REQUIRED")
        self.assertTrue(provider.delete("deb-slim-bad", dry_run=False, confirm=True).ok)

        # Aucune commande de partitionnement exécutée
        for call in calls:
            self.assertNotIn(Path(call[0]).name, FORBIDDEN_PARTITION_COMMANDS)

        # Espace VG insuffisant
        p_low = LvmSnapshotProvider(
            enabled=True,
            thick_snapshot_size_mb=8192,
            mounts_path=self.mounts,
            which_fn=lambda n: self.bins.get(n),
            runner=fake_runner,
        )
        self.assertEqual(p_low.probe().status, STATUS_INSUFFICIENT_SPACE)


if __name__ == "__main__":
    unittest.main()
