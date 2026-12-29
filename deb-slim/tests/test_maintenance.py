"""Tests unitaires complets pour le moteur de maintenance L5.2."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from deb_slim import cli
from deb_slim.maintenance import (
    EXIT_BLOCKED,
    EXIT_DEFERRED,
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_PARTIAL,
    EXIT_TIMEOUT,
    KIND_CLEANUP,
    KIND_READ_ONLY,
    ConflictReport,
    MaintenanceEngine,
    MaintenanceLock,
    MaintenanceLockError,
    ScheduledTaskSpec,
    SystemdManager,
    build_default_tasks,
    check_apt_conflicts,
    check_external_deb_slim_locks,
    render_service_unit,
    render_timer_unit,
)
from deb_slim.maintenance.models import (
    ExecutionConfig,
    FailurePolicyConfig,
    ScheduleConfig,
)
from deb_slim.rules_engine import RISK_BLOCKED, RISK_SAFE


def _proc(args: list[str] | tuple[str, ...], returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(list(args), returncode=returncode, stdout=stdout, stderr=stderr)


def _fake_statvfs(used_pct: float, inode_pct: float = 10.0) -> SimpleNamespace:
    total = 1_000_000
    avail = int(total * (1.0 - used_pct / 100.0))
    ifiles = 100_000
    ifavail = int(ifiles * (1.0 - inode_pct / 100.0))
    return SimpleNamespace(f_blocks=total, f_frsize=4096, f_bavail=avail, f_files=ifiles, f_favail=ifavail)


class TestMaintenanceModelsAndCRUD(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name) / "state"
        self.engine = MaintenanceEngine(
            state_dir=self.state_dir,
            lock_path=Path(self._tmp.name) / "sched.lock",
            systemd_manager=SystemdManager(unit_dir=Path(self._tmp.name) / "units", which_fn=lambda _: None),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_defaults_and_validation_rules(self) -> None:
        tasks = build_default_tasks()
        by_id = {t.id: t for t in tasks}
        self.assertEqual(
            set(by_id.keys()),
            {"daily-diagnose", "weekly-storage", "monthly-report", "package-check", "disk-thresholds", "cache-clean"},
        )
        self.assertEqual(by_id["cache-clean"].kind, KIND_CLEANUP)
        self.assertFalse(by_id["cache-clean"].enabled)
        self.assertFalse(by_id["cache-clean"].enabled_by_default)
        for tid in ("daily-diagnose", "weekly-storage", "monthly-report", "package-check", "disk-thresholds"):
            self.assertEqual(by_id[tid].kind, KIND_READ_ONLY)
            self.assertFalse(by_id[tid].destructive)

        # Refuse règle interdite / wildcard / enabled_by_default sur cleanup / injection OnCalendar
        for bad_action in ("rule:apt-autoremove", "rule:apt-lists", "rule:dup-*", "rule:user-trash", "rule:cache-mozilla"):
            spec = ScheduledTaskSpec(
                id="bad-clean",
                name="Bad",
                kind=KIND_CLEANUP,
                unit_name="deb-slim-bad-clean",
                schedule=ScheduleConfig(on_calendar="Sun *-*-* 11:00:00"),
                execution=ExecutionConfig(user="root", via_worker=True, nice=19),
                allowed_actions=[bad_action],
                destructive=True,
            )
            with self.assertRaises(ValueError):
                spec.validate()

        bad_cal = ScheduledTaskSpec(
            id="bad-cal",
            name="BadCal",
            kind=KIND_READ_ONLY,
            unit_name="deb-slim-bad-cal",
            schedule=ScheduleConfig(on_calendar="*-*-* 09:00:00\nExecStart=/bin/sh"),
            execution=ExecutionConfig(),
            allowed_actions=["disk.usage"],
        )
        with self.assertRaises(ValueError):
            bad_cal.validate()

        bad_retry = ScheduledTaskSpec(
            id="bad-retry",
            name="BadRetry",
            kind=KIND_CLEANUP,
            unit_name="deb-slim-bad-retry",
            schedule=ScheduleConfig(on_calendar="Sun *-*-* 11:00:00"),
            execution=ExecutionConfig(user="root"),
            allowed_actions=["rule:cache-thumbnails"],
            destructive=True,
            failure_policy=FailurePolicyConfig(max_retries=2),
        )
        with self.assertRaises(ValueError):
            bad_retry.validate()

    def test_create_and_update_tasks_immutability(self) -> None:
        custom = ScheduledTaskSpec(
            id="custom-diag",
            name="Diag personnalisé",
            kind=KIND_READ_ONLY,
            unit_name="deb-slim-custom-diag",
            schedule=ScheduleConfig(on_calendar="Fri *-*-* 10:00:00"),
            execution=ExecutionConfig(),
            allowed_actions=["disk.usage", "meta_packages.status"],
        )
        created = self.engine.create_task(custom)
        self.assertTrue(created["ok"])
        updated = self.engine.update_task("custom-diag", {"schedule": {"on_calendar": "Sat *-*-* 11:00:00"}})
        self.assertEqual(updated["task"]["schedule"]["on_calendar"], "Sat *-*-* 11:00:00")

        with self.assertRaises(ValueError):
            self.engine.update_task("custom-diag", {"kind": KIND_CLEANUP})


class TestMaintenanceAuthorizationAndExecution(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.lock_path = self.root / "sched.lock"
        self.unit_dir = self.root / "units"
        self.systemd = SystemdManager(unit_dir=self.unit_dir, state_dir=self.state_dir, which_fn=lambda _: None)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_engine(self, **kwargs) -> MaintenanceEngine:
        defaults = dict(
            state_dir=self.state_dir,
            lock_path=self.lock_path,
            systemd_manager=self.systemd,
            ac_power_probe=lambda: True,
            apt_conflict_probe=lambda: ConflictReport(),
            external_lock_probe=lambda: ConflictReport(),
            uid_fn=lambda: 0,
        )
        defaults.update(kwargs)
        return MaintenanceEngine(**defaults)

    def test_diagnostic_tasks_available_immediately_and_redacted(self) -> None:
        eng = self._make_engine(
            uid_fn=lambda: 1000,
            diagnostics_fn=lambda categories=None: {
                "overall_status": "OK",
                "highest_severity": "info",
                "incomplete": False,
                "summary": {"total_checks": 10, "token": "SECRET_TOKEN_VALUE"},
            },
        )
        res = eng.run_task("daily-diagnose")
        self.assertEqual(res["exit_code"], EXIT_OK)
        self.assertEqual(res["status"], "OK")
        raw_runs = (self.state_dir / "runs.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("SECRET_TOKEN_VALUE", raw_runs)

        # Monthly report works without root
        rep = eng.run_task("monthly-report")
        self.assertEqual(rep["exit_code"], EXIT_OK)
        self.assertTrue(Path(rep["summary"]["json_path"]).is_file())
        self.assertTrue(Path(rep["summary"]["md_path"]).is_file())

    def test_cleanup_requires_root_double_opt_in_and_allowlisted_safe_rules(self) -> None:
        calls: list[dict] = []

        def fake_runner(**kwargs):
            calls.append(kwargs)
            return {"mode": "DRY-RUN" if kwargs["dry_run"] else "APPLY", "removed_count": 1, "skipped_count": 0, "error_count": 0, "reclaimed_human": "12 Mo"}

        safe_rules = [
            SimpleNamespace(id="cache-thumbnails", category="cache", target="/home/u/.cache/thumbnails", description="Thumbnails", risk=RISK_SAFE, safe=True, reclaim_estimate="10 Mo", blocked_reason=""),
            SimpleNamespace(id="apt-clean", category="apt", target="apt-get clean", description="APT", risk=RISK_BLOCKED, safe=False, reclaim_estimate="0 Mo", blocked_reason="Bloqué test"),
        ]

        eng = self._make_engine(rules_runner_fn=fake_runner, uid_fn=lambda: 1000)
        # Non-root cannot enable or execute cleanup
        self.assertEqual(eng.enable_task("cache-clean", confirm=True)["status"], "PERMISSION_DENIED")
        self.assertEqual(eng.run_task("cache-clean", dry_run=False, confirm=True)["status"], "PERMISSION_DENIED")

        # Root without confirm cannot enable
        eng_root = self._make_engine(rules_runner_fn=fake_runner, uid_fn=lambda: 0)
        self.assertEqual(eng_root.enable_task("cache-clean", confirm=False)["status"], "CONFIRMATION_REQUIRED")

        # Simulation works by default
        with mock.patch("deb_slim.maintenance.engine.load_rules_config", return_value={}), \
             mock.patch("deb_slim.maintenance.engine.build_rules_list", return_value=safe_rules), \
             mock.patch("deb_slim.maintenance.engine.rules_checksum", return_value="abc"):
            sim = eng_root.run_task("cache-clean")
            self.assertEqual(sim["status"], "SIMULATED")
            self.assertEqual(calls[-1]["selected_ids"], {"cache-thumbnails"})
            self.assertTrue(calls[-1]["dry_run"])

            # Scheduled execution without opt-in flag is skipped
            skipped = eng_root.run_task("cache-clean", dry_run=False, scheduled=True)
            self.assertEqual(skipped["status"], "SKIPPED_NOT_OPTED_IN")
            self.assertEqual(skipped["exit_code"], EXIT_DEFERRED)

            # Enable with confirm creates flag, then scheduled real run executes safely
            en = eng_root.enable_task("cache-clean", confirm=True)
            self.assertTrue(en["ok"])
            self.assertTrue(en["cleanup_flag_present"])
            applied = eng_root.run_task("cache-clean", dry_run=False, scheduled=True)
            self.assertEqual(applied["status"], "OK")
            self.assertEqual(applied["exit_code"], EXIT_OK)
            self.assertFalse(calls[-1]["dry_run"])
            self.assertEqual(calls[-1]["selected_ids"], {"cache-thumbnails"})

            # Disable removes flag and blocks subsequent scheduled execution
            dis = eng_root.disable_task("cache-clean")
            self.assertTrue(dis["ok"])
            self.assertFalse(dis["cleanup_flag_present"])
            self.assertEqual(
                eng_root.run_task("cache-clean", dry_run=False, scheduled=True)["status"],
                "SKIPPED_NOT_OPTED_IN",
            )


class TestMaintenanceLocksConflictsFailuresAndTimers(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.lock_path = self.root / "sched.lock"
        self.unit_dir = self.root / "units"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_concurrent_lock_and_external_deb_slim_lock(self) -> None:
        eng = MaintenanceEngine(
            state_dir=self.state_dir,
            lock_path=self.lock_path,
            systemd_manager=SystemdManager(unit_dir=self.unit_dir, which_fn=lambda _: None),
            ac_power_probe=lambda: True,
            apt_conflict_probe=lambda: ConflictReport(),
            uid_fn=lambda: 0,
        )
        # Verrou scheduler concurrent
        with MaintenanceLock(lock_path=self.lock_path, task_id="other"):
            with self.assertRaises(MaintenanceLockError):
                MaintenanceLock(lock_path=self.lock_path, task_id="dup").acquire()
            res = eng.run_task("daily-diagnose")
            self.assertEqual(res["status"], "DEFERRED_DEB_SLIM_BUSY")
            self.assertEqual(res["exit_code"], EXIT_DEFERRED)

        # Verrou externe worker.lock / execution.lock
        eng_ext = MaintenanceEngine(
            state_dir=self.state_dir,
            lock_path=self.lock_path,
            systemd_manager=SystemdManager(unit_dir=self.unit_dir, which_fn=lambda _: None),
            ac_power_probe=lambda: True,
            apt_conflict_probe=lambda: ConflictReport(),
            external_lock_probe=lambda: ConflictReport(busy=True, deb_slim_busy=True, reasons=["worker.lock actif"]),
            uid_fn=lambda: 0,
        )
        ext_res = eng_ext.run_task("weekly-storage")
        self.assertEqual(ext_res["status"], "DEFERRED_DEB_SLIM_BUSY")
        self.assertEqual(ext_res["exit_code"], EXIT_DEFERRED)

        # Vérifie le helper check_external_deb_slim_locks
        fake_lock = self.root / "ext.lock"
        fake_lock.write_text("", encoding="utf-8")
        rep = check_external_deb_slim_locks(lock_paths=(fake_lock,), flock_probe=lambda _p: True)
        self.assertTrue(rep.deb_slim_busy)

    def test_apt_conflicts_and_battery_deferral(self) -> None:
        updates_dir = self.root / "dpkg_updates"
        updates_dir.mkdir()
        (updates_dir / "0001").write_text("pending", encoding="utf-8")
        lock_file = self.root / "dpkg_lock"
        lock_file.write_text("", encoding="utf-8")

        conf = check_apt_conflicts(
            lock_files=(lock_file,),
            dpkg_updates_dir=updates_dir,
            conflict_units=("apt-daily-upgrade.service",),
            posix_lock_probe=lambda _p: True,
            unit_active_probe=lambda u: u == "apt-daily-upgrade.service",
        )
        self.assertTrue(conf.apt_busy)
        self.assertEqual(conf.dpkg_updates_pending, ["0001"])
        self.assertEqual(conf.active_units, ["apt-daily-upgrade.service"])

        eng = MaintenanceEngine(
            state_dir=self.state_dir,
            lock_path=self.lock_path,
            systemd_manager=SystemdManager(unit_dir=self.unit_dir, which_fn=lambda _: None),
            ac_power_probe=lambda: False,
            apt_conflict_probe=lambda: conf,
            external_lock_probe=lambda: ConflictReport(),
            uid_fn=lambda: 0,
        )
        # Sur batterie : reporté
        bat = eng.run_task("cache-clean", dry_run=False, confirm=True)
        self.assertEqual(bat["status"], "DEFERRED_ON_BATTERY")
        self.assertEqual(bat["exit_code"], EXIT_DEFERRED)

        # Sur secteur mais APT occupé : cleanup reporté, package-check PARTIAL
        eng._ac_power_probe = lambda: True
        apt_def = eng.run_task("cache-clean", dry_run=False, confirm=True)
        self.assertEqual(apt_def["status"], "DEFERRED_APT_BUSY")
        self.assertEqual(apt_def["exit_code"], EXIT_DEFERRED)

        pkg = eng.run_task("package-check")
        self.assertEqual(pkg["status"], "PARTIAL")
        self.assertEqual(pkg["exit_code"], EXIT_PARTIAL)
        self.assertTrue(pkg["summary"]["incomplete"])

    def test_interrupt_timeout_error_and_circuit_breaker(self) -> None:
        eng = MaintenanceEngine(
            state_dir=self.state_dir,
            lock_path=self.lock_path,
            systemd_manager=SystemdManager(unit_dir=self.unit_dir, which_fn=lambda _: None),
            ac_power_probe=lambda: True,
            apt_conflict_probe=lambda: ConflictReport(),
            external_lock_probe=lambda: ConflictReport(),
            uid_fn=lambda: 0,
            diagnostics_fn=mock.Mock(side_effect=KeyboardInterrupt()),
        )
        self.assertEqual(eng.run_task("daily-diagnose")["exit_code"], EXIT_INTERRUPTED)

        eng._diagnostics_fn = mock.Mock(side_effect=TimeoutError("trop long"))
        self.assertEqual(eng.run_task("daily-diagnose")["exit_code"], EXIT_TIMEOUT)

        # 3 échecs consécutifs sur cache-clean déclenchent le disjoncteur
        eng._rules_runner = mock.Mock(side_effect=RuntimeError("boom"))
        safe_rules = [SimpleNamespace(id="cache-thumbnails", category="cache", target="/tmp/t", description="t", risk=RISK_SAFE, safe=True, reclaim_estimate="1 Mo", blocked_reason="")]
        with mock.patch("deb_slim.maintenance.engine.load_rules_config", return_value={}), \
             mock.patch("deb_slim.maintenance.engine.build_rules_list", return_value=safe_rules), \
             mock.patch("deb_slim.maintenance.engine.rules_checksum", return_value="abc"):
            for _ in range(3):
                r = eng.run_task("cache-clean", dry_run=False, confirm=True)
                self.assertEqual(r["exit_code"], EXIT_ERROR)
            paused = eng.run_task("cache-clean", dry_run=False, confirm=True)
            self.assertEqual(paused["status"], "PAUSED_AFTER_FAILURES")
            self.assertEqual(paused["exit_code"], EXIT_BLOCKED)

            # Réarmement explicite
            eng._rules_runner = lambda **_kw: {"mode": "DRY-RUN", "removed_count": 0, "skipped_count": 0, "error_count": 0, "reclaimed_human": "0 B"}
            resumed = eng.run_task("cache-clean", dry_run=True, reset_breaker=True)
            self.assertEqual(resumed["status"], "SIMULATED")

    def test_disk_thresholds_hysteresis_and_notification_cooldown(self) -> None:
        now = [1_000_000.0]
        pct = [82.0]
        eng = MaintenanceEngine(
            state_dir=self.state_dir,
            lock_path=self.lock_path,
            systemd_manager=SystemdManager(unit_dir=self.unit_dir, which_fn=lambda _: None),
            statvfs_fn=lambda _p: _fake_statvfs(pct[0]),
            clock_fn=lambda: now[0],
        )
        # 82% -> warning + notification émise pour chaque point de montage existant
        r1 = eng.run_task("disk-thresholds")
        first_count = len(eng.store.load_notifications())
        self.assertGreater(first_count, 0)
        self.assertEqual(first_count, len(r1["summary"]["mounts"]))

        # 77% (dans la bande d'hystérésis 75-80%) : alerte maintenue, cooldown bloque le doublon
        pct[0] = 77.0
        now[0] += 600.0
        r2 = eng.run_task("disk-thresholds")
        self.assertTrue(any(a["level"] == "warning" for a in r2["summary"]["active_alerts"]))
        self.assertEqual(len(eng.store.load_notifications()), first_count)

        # 92% -> aggravation vers critical contourne le cooldown !
        pct[0] = 92.0
        r3 = eng.run_task("disk-thresholds")
        self.assertTrue(any(a["level"] == "critical" for a in r3["summary"]["active_alerts"]))
        self.assertGreater(len(eng.store.load_notifications()), first_count)

        # 74% -> sous 75%, alertes réinitialisées
        pct[0] = 74.0
        r4 = eng.run_task("disk-thresholds")
        self.assertEqual(r4["summary"]["active_alerts"], [])

    def test_systemd_units_rendering_and_lifecycle_mocks(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(args, _t):
            calls.append(list(args))
            if "is-enabled" in args:
                return _proc(args, stdout="disabled\n")
            if "is-active" in args:
                return _proc(args, stdout="inactive\n")
            return _proc(args, stdout="ok\n")

        mgr = SystemdManager(
            unit_dir=self.unit_dir,
            state_dir=self.state_dir,
            which_fn=lambda n: "/bin/systemctl" if n == "systemctl" else None,
            runner=fake_runner,
        )
        tasks = {t.id: t for t in build_default_tasks()}
        svc_diag = render_service_unit(tasks["daily-diagnose"], state_dir=self.state_dir)
        tmr_diag = render_timer_unit(tasks["daily-diagnose"])
        self.assertIn("SuccessExitStatus=75", svc_diag)
        self.assertIn("ProtectSystem=strict", svc_diag)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", svc_diag)
        self.assertIn("Persistent=true", tmr_diag)
        self.assertNotIn("Conflicts=apt-daily", tmr_diag)

        svc_clean = render_service_unit(tasks["cache-clean"], state_dir=self.state_dir)
        tmr_clean = render_timer_unit(tasks["cache-clean"])
        self.assertIn("ConditionACPower=true", svc_clean)
        self.assertIn("cleanup-enabled.flag", svc_clean)
        self.assertIn("Persistent=false", tmr_clean)

        inst = mgr.install_units(tasks["daily-diagnose"])
        self.assertTrue(Path(inst["service_path"]).is_file())
        self.assertTrue(Path(inst["timer_path"]).is_file())
        self.assertFalse(inst["enabled"])

        ok_en, _ = mgr.enable_timer(tasks["daily-diagnose"])
        self.assertTrue(ok_en)
        status = mgr.timer_status(tasks["daily-diagnose"])
        self.assertTrue(status["installed"])
        ok_dis, _ = mgr.disable_timer(tasks["daily-diagnose"])
        self.assertTrue(ok_dis)
        uninst = mgr.uninstall_units(tasks["daily-diagnose"])
        self.assertEqual(len(uninst["removed"]), 2)
        self.assertFalse(Path(inst["timer_path"]).exists())

    def test_cli_maintenance_commands(self) -> None:
        base_args = ["--state-dir", str(self.state_dir), "--json"]

        def run_cli(argv: list[str]) -> tuple[int, dict]:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli.main(["maintenance", *argv])
            return code, json.loads(buf.getvalue())

        code, listed = run_cli(["list", *base_args])
        self.assertEqual(code, 0)
        self.assertEqual(listed["count"], 6)

        code, st = run_cli(["status", "daily-diagnose", *base_args])
        self.assertEqual(code, 0)
        self.assertEqual(st["task"]["id"], "daily-diagnose")

        code, en = run_cli(["enable", "daily-diagnose", *base_args])
        self.assertEqual(code, 0)
        self.assertTrue(en["ok"])

        code, dis = run_cli(["disable", "daily-diagnose", *base_args])
        self.assertEqual(code, 0)
        self.assertTrue(dis["ok"])

        out_units = self.root / "rendered"
        code, rnd = run_cli(["render-units", "--output-dir", str(out_units), *base_args])
        self.assertEqual(code, 0)
        self.assertEqual(len(rnd["written"]), 12)


if __name__ == "__main__":
    unittest.main()
