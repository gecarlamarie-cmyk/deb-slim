"""Tests unitaires (avec mocks) du moteur de diagnostic Debian 13 (L2.2)."""

from __future__ import annotations

import ast
import io
import json
import os
import stat
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from deb_slim import cli
from deb_slim.diagnostics import (
    CATEGORIES,
    SCHEMA_VERSION,
    CheckStatus,
    Severity,
    get_diagnostic_report,
    list_categories,
    run_all_diagnostics,
    run_diagnostic,
)
from deb_slim.diagnostics import (
    apt as apt_mod,
    boot as boot_mod,
    cpu as cpu_mod,
    exec_utils,
    kernel as kernel_mod,
    logs as logs_mod,
    memory as memory_mod,
    redaction,
    runner as runner_mod,
    security as security_mod,
    services as services_mod,
    storage as storage_mod,
)


def _cmd_res(
    *,
    ok: bool = True,
    status: str = "OK",
    returncode: int | None = 0,
    stdout: str = "",
    stderr: str = "",
    truncated: bool = False,
    duration_ms: int = 5,
    error: str | None = None,
    command_name: str = "mock",
) -> exec_utils.CommandResult:
    return exec_utils.CommandResult(
        ok=ok,
        status=status,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        truncated=truncated,
        duration_ms=duration_ms,
        error=error,
        command_name=command_name,
    )


def _fake_stat(mode: int, uid: int = 0, gid: int = 0, size: int = 128) -> SimpleNamespace:
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid, st_size=size)


def _fake_statvfs(
    *,
    total: int = 100 * 1024**3,
    free: int = 70 * 1024**3,
    avail: int = 68 * 1024**3,
    files: int = 1_000_000,
    ffree: int = 900_000,
) -> SimpleNamespace:
    fr = 4096
    return SimpleNamespace(
        f_frsize=fr,
        f_blocks=total // fr,
        f_bfree=free // fr,
        f_bavail=avail // fr,
        f_files=files,
        f_ffree=ffree,
    )


class TestRedaction(unittest.TestCase):
    def test_masks_secrets_and_control_chars(self) -> None:
        raw = (
            "auth\x07 error Bearer abcDEF123456.token "
            "password=supersecret api_key: xyz123 "
            "deb_slim_session=cookieval999"
        )
        out = redaction.redact_text(raw, max_len=240)
        self.assertNotIn("supersecret", out)
        self.assertNotIn("abcDEF123456", out)
        self.assertNotIn("xyz123", out)
        self.assertNotIn("cookieval999", out)
        self.assertNotIn("\x07", out)
        self.assertIn("[REDACTED]", out)

    def test_masks_pem_and_truncates(self) -> None:
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
        out = redaction.redact_text(pem)
        self.assertEqual(out, "[REDACTED_PRIVATE_KEY]")
        long_out = redaction.redact_text("a" * 300, max_len=50)
        self.assertEqual(len(long_out), 50)
        self.assertTrue(long_out.endswith("…"))


class TestExecUtils(unittest.TestCase):
    def test_rejects_empty_and_null_byte(self) -> None:
        empty = exec_utils.run_readonly_command([])
        self.assertFalse(empty.ok)
        self.assertEqual(empty.status, "ERROR")
        nul = exec_utils.run_readonly_command(["echo", "a\x00b"])
        self.assertFalse(nul.ok)
        self.assertEqual(nul.status, "ERROR")

    def test_missing_command_is_unavailable(self) -> None:
        with patch.object(exec_utils, "_resolve_executable", return_value=None):
            res = exec_utils.run_readonly_command(["nonexistent_tool_xyz"])
        self.assertFalse(res.ok)
        self.assertEqual(res.status, "UNAVAILABLE")

    def test_timeout_kills_process_and_returns_timeout(self) -> None:
        proc = unittest.mock.MagicMock()
        proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd="sleep", timeout=0.5),
            (b"", b""),
        ]
        with patch.object(exec_utils, "_resolve_executable", return_value="/bin/sleep"), \
                patch("subprocess.Popen", return_value=proc) as popen_mock:
            res = exec_utils.run_readonly_command(["sleep", "9"], timeout=0.5)
        self.assertFalse(res.ok)
        self.assertEqual(res.status, "TIMEOUT")
        proc.kill.assert_called_once()
        self.assertIs(popen_mock.call_args.kwargs["shell"], False)

    def test_nonzero_and_truncation(self) -> None:
        proc = unittest.mock.MagicMock()
        proc.communicate.return_value = (b"X" * 2048, b"err")
        proc.returncode = 3
        with patch.object(exec_utils, "_resolve_executable", return_value="/bin/cat"), \
                patch("subprocess.Popen", return_value=proc):
            res = exec_utils.run_readonly_command(["cat"], max_bytes=1024)
        self.assertFalse(res.ok)
        self.assertEqual(res.status, "ERROR")
        self.assertEqual(res.returncode, 3)
        self.assertTrue(res.truncated)
        self.assertEqual(len(res.stdout), 1024)

    def test_read_text_bounded_missing_and_truncation(self) -> None:
        txt, trunc, err = exec_utils.read_text_bounded("/definitely/missing/file/xyz")
        self.assertIsNone(txt)
        self.assertFalse(trunc)
        self.assertIsNotNone(err)

        this_file = Path(__file__)
        txt2, trunc2, err2 = exec_utils.read_text_bounded(this_file, max_bytes=256)
        self.assertIsNone(err2)
        self.assertIsNotNone(txt2)
        self.assertTrue(trunc2)


class TestDiagnosticsSubmodules(unittest.TestCase):
    def _assert_report_schema(self, report, expected_module: str) -> None:
        self.assertEqual(report.module, expected_module)
        self.assertTrue(report.checks)
        ids = [c.id for c in report.checks]
        self.assertEqual(len(ids), len(set(ids)), f"IDs dupliqués dans {expected_module}")
        for chk in report.checks:
            self.assertEqual(chk.module, expected_module)
            self.assertTrue(chk.id.startswith(f"{expected_module}."))
            self.assertIn(chk.severity, tuple(Severity))
            self.assertIn(chk.status, tuple(CheckStatus))
            self.assertTrue(chk.collected_at)
        # Sérialisation JSON stricte (aucun NaN/Infinity)
        json.dumps(report.to_dict(), allow_nan=False)

    def test_storage_normal_and_critical(self) -> None:
        lsblk_json = json.dumps({
            "blockdevices": [
                {
                    "name": "sda",
                    "type": "disk",
                    "size": "107374182400",
                    "fstype": None,
                    "mountpoint": None,
                    "model": "QEMU",
                    "ro": False,
                    "children": [
                        {"name": "sda1", "type": "part", "size": "107374182400", "fstype": "ext4", "mountpoint": "/", "ro": False}
                    ],
                }
            ]
        })
        mounts_ro = "/dev/sda1 / ext4 ro,relatime 0 0\n"
        with patch.object(storage_mod, "run_readonly_command", return_value=_cmd_res(stdout=lsblk_json)), \
                patch.object(storage_mod, "read_text_bounded", return_value=(mounts_ro, False, None)), \
                patch("os.statvfs", return_value=_fake_statvfs(total=100 * 4096, free=3 * 4096, avail=2 * 4096, files=100, ffree=2)):
            rep = storage_mod.run_storage_diagnostics()
        self._assert_report_schema(rep, "storage")
        by_id = {c.id: c for c in rep.checks}
        self.assertEqual(by_id["storage.block_devices"].status, CheckStatus.OK)
        self.assertEqual(by_id["storage.disk_usage"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["storage.inodes_usage"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["storage.mount_options"].severity, Severity.CRITICAL)

    def test_storage_fallback_and_incomplete(self) -> None:
        with patch.object(storage_mod, "run_readonly_command", return_value=_cmd_res(ok=False, status="UNAVAILABLE", error="lsblk absent")), \
                patch.object(storage_mod, "read_text_bounded", side_effect=[(None, False, "no proc"), (None, False, "no mounts")]):
            rep = storage_mod.run_storage_diagnostics()
        self._assert_report_schema(rep, "storage")
        self.assertTrue(rep.incomplete)
        self.assertEqual(len(rep.incomplete_checks), 4)

    def test_memory_thresholds_and_oom_redaction(self) -> None:
        meminfo = (
            "MemTotal:       10000000 kB\n"
            "MemAvailable:     200000 kB\n"
            "Buffers:          100000 kB\n"
            "Cached:           500000 kB\n"
            "SwapTotal:       2000000 kB\n"
            "SwapFree:         200000 kB\n"
        )
        swaps = "Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t2000000\t1800000\t-2\n"
        psi = "some avg10=10.0 avg60=8.0 avg300=4.0 total=1\nfull avg10=6.0 avg60=6.5 avg300=2.0 total=1\n"
        oom_log = "Out of memory: Killed process 42 (app) token=mysecret123\n"

        def _fake_read(path, **_kw):
            if path == "/proc/meminfo":
                return meminfo, False, None
            if path == "/proc/swaps":
                return swaps, False, None
            if path == "/proc/pressure/memory":
                return psi, False, None
            return None, False, "absent"

        with patch.object(memory_mod, "read_text_bounded", side_effect=_fake_read), \
                patch.object(memory_mod, "run_readonly_command", return_value=_cmd_res(stdout=oom_log)):
            rep = memory_mod.run_memory_diagnostics()
        self._assert_report_schema(rep, "memory")
        by_id = {c.id: c for c in rep.checks}
        self.assertEqual(by_id["memory.ram_usage"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["memory.swap_usage"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["memory.pressure_psi"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["memory.oom_events"].metrics["oom_lines_7d"], 1)
        self.assertNotIn("mysecret123", by_id["memory.oom_events"].metrics["samples_redacted"][0])

    def test_cpu_diagnostics_and_psi_unavailable(self) -> None:
        def _fake_read(path, **_kw):
            if path == "/proc/cpuinfo":
                return "model name\t: Test CPU\ncore id\t: 0\nflags\t: fpu hypervisor\n", False, None
            if path == "/proc/loadavg":
                return "10.0 9.5 9.0 4/200 123\n", False, None
            if path == "/proc/pressure/cpu":
                return None, False, "no psi"
            if path == "/proc/uptime":
                return "90061.5 180000.0\n", False, None
            return None, False, "absent"

        with patch.object(cpu_mod, "read_text_bounded", side_effect=_fake_read), \
                patch("os.cpu_count", return_value=2):
            rep = cpu_mod.run_cpu_diagnostics()
        self._assert_report_schema(rep, "cpu")
        by_id = {c.id: c for c in rep.checks}
        self.assertEqual(by_id["cpu.info"].metrics["virtualization_hint"], "virtual_machine")
        self.assertEqual(by_id["cpu.load_average"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["cpu.pressure_psi"].status, CheckStatus.UNAVAILABLE)
        self.assertTrue(rep.incomplete)
        self.assertIn("1j", by_id["cpu.uptime"].metrics["uptime_human"])

    def test_boot_degraded_and_slow_units(self) -> None:
        def _fake_cmd(argv, **_kw):
            if argv[:2] == ["systemctl", "is-system-running"]:
                return _cmd_res(ok=False, status="ERROR", returncode=1, stdout="degraded\n")
            if argv[:2] == ["systemd-analyze", "time"]:
                return _cmd_res(stdout="Startup finished in 2.0s (kernel) + 1min 10.0s (userspace) = 1min 12.0s\n")
            if argv[:2] == ["systemd-analyze", "blame"]:
                return _cmd_res(stdout="50.2s NetworkManager-wait-online.service\n200ms ssh.service\n")
            if argv[:2] == ["systemd-analyze", "critical-chain"]:
                return _cmd_res(stdout="graphical.target @1min 12.0s\n")
            return _cmd_res(ok=False, status="UNAVAILABLE", error="unknown")

        with patch.object(boot_mod, "run_readonly_command", side_effect=_fake_cmd):
            rep = boot_mod.run_boot_diagnostics()
        self._assert_report_schema(rep, "boot")
        by_id = {c.id: c for c in rep.checks}
        self.assertEqual(by_id["boot.system_state"].status, CheckStatus.WARNING)
        self.assertEqual(by_id["boot.startup_time"].metrics["total_s"], 72.0)
        self.assertEqual(by_id["boot.startup_time"].severity, Severity.WARNING)
        self.assertEqual(by_id["boot.slow_units"].severity, Severity.WARNING)
        self.assertEqual(by_id["boot.critical_chain"].status, CheckStatus.OK)

    def test_apt_broken_updates_and_never_runs_update(self) -> None:
        called_cmds: list[list[str]] = []

        def _fake_cmd(argv, **_kw):
            called_cmds.append(list(argv))
            if argv[0] == "dpkg-query":
                return _cmd_res(
                    stdout=(
                        "coreutils\tinstall ok installed\n"
                        "badpkg\tinstall ok half-configured\n"
                        "oldpkg\tdeinstall ok config-files\n"
                    )
                )
            if argv[:2] == ["apt-get", "check"]:
                return _cmd_res(ok=False, status="ERROR", returncode=100, stderr="Unmet dependencies token=secretval")
            if argv[:2] == ["apt-get", "-s"]:
                return _cmd_res(
                    stdout=(
                        "Inst openssl [3.0.1] (3.0.2 Debian-Security:13/trixie-security [amd64])\n"
                        "Inst curl [8.1] (8.2 Debian:13/trixie [amd64])\n"
                    )
                )
            if argv[:2] == ["apt-mark", "showhold"]:
                return _cmd_res(stdout="linux-image-amd64\n")
            return _cmd_res(ok=False, status="UNAVAILABLE")

        with patch.object(apt_mod, "run_readonly_command", side_effect=_fake_cmd), \
                patch.object(apt_mod, "detect_meta_packages_with_versions", return_value=[{"name": "gnome-core", "version": "1:48+1"}]), \
                patch.object(apt_mod, "_apt_cache_age_days", return_value=2.0):
            rep = apt_mod.run_apt_diagnostics()
        self._assert_report_schema(rep, "apt")
        by_id = {c.id: c for c in rep.checks}
        self.assertEqual(by_id["apt.broken_packages"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["apt.dependency_health"].severity, Severity.CRITICAL)
        self.assertNotIn("secretval", by_id["apt.dependency_health"].metrics["issue_summary"])
        self.assertEqual(by_id["apt.pending_updates"].metrics["upgradable_count"], 2)
        self.assertEqual(by_id["apt.pending_updates"].metrics["security_count"], 1)
        self.assertEqual(by_id["apt.pending_updates"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["apt.held_packages"].metrics["count"], 1)
        self.assertTrue(by_id["apt.meta_packages"].metrics["has_gnome_meta"])
        for cmd in called_cmds:
            self.assertNotIn("update", cmd)
            self.assertNotIn("install", cmd)
            self.assertNotIn("remove", cmd)
            self.assertNotIn("purge", cmd)

    def test_kernel_multiple_images_and_reboot_required(self) -> None:
        dpkg_out = "\n".join([
            "linux-image-6.12.10-amd64\t6.12.10-1\tinstall ok installed",
            "linux-image-6.12.9-amd64\t6.12.9-1\tinstall ok installed",
            "linux-image-6.12.8-amd64\t6.12.8-1\tinstall ok installed",
            "linux-image-6.12.7-amd64\t6.12.7-1\tinstall ok installed",
            "linux-image-6.12.6-amd64\t6.12.6-1\tinstall ok installed",
            "linux-headers-6.12.9-amd64\t6.12.9-1\tinstall ok installed",
        ])
        with patch.object(kernel_mod, "run_readonly_command", return_value=_cmd_res(stdout=dpkg_out)), \
                patch("platform.release", return_value="6.12.9-amd64"), \
                patch.object(Path, "exists", return_value=False), \
                patch.object(Path, "is_dir", return_value=True), \
                patch.object(Path, "is_file", return_value=True):
            rep = kernel_mod.run_kernel_diagnostics()
        self._assert_report_schema(rep, "kernel")
        by_id = {c.id: c for c in rep.checks}
        self.assertEqual(by_id["kernel.installed_images"].metrics["images_count"], 5)
        self.assertEqual(by_id["kernel.installed_images"].severity, Severity.WARNING)
        self.assertTrue(by_id["kernel.reboot_required"].metrics["reboot_required"])
        self.assertEqual(by_id["kernel.modules_present"].status, CheckStatus.OK)

    def test_services_failed_deb_slim_and_desktop(self) -> None:
        def _fake_cmd(argv, **_kw):
            if "--state=failed" in argv:
                return _cmd_res(stdout=json.dumps([{"unit": "deb-slim-worker.service", "load": "loaded", "active": "failed", "sub": "failed", "description": "worker"}]))
            if "--type=service" in argv:
                return _cmd_res(stdout="ssh.service loaded active running SSH\nfoo.service loaded inactive dead Foo\n")
            if argv[:2] == ["systemctl", "show"]:
                return _cmd_res(stdout="LoadState=loaded\nActiveState=active\nSubState=running\n")
            if argv[:2] == ["systemctl", "is-active"]:
                unit = argv[2]
                return _cmd_res(stdout="inactive\n" if unit == "gdm" else "active\n")
            return _cmd_res(ok=False, status="UNAVAILABLE")

        with patch.object(services_mod, "run_readonly_command", side_effect=_fake_cmd):
            rep = services_mod.run_services_diagnostics()
        self._assert_report_schema(rep, "services")
        by_id = {c.id: c for c in rep.checks}
        self.assertEqual(by_id["services.failed"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["services.summary"].metrics["active_count"], 1)
        self.assertEqual(by_id["services.deb_slim_health"].status, CheckStatus.OK)
        self.assertEqual(by_id["services.desktop_session"].status, CheckStatus.WARNING)

    def test_logs_journal_errors_and_audit_perms(self) -> None:
        err_json = json.dumps({
            "PRIORITY": "2",
            "_SYSTEMD_UNIT": "nginx.service",
            "MESSAGE": "login failed password=topsecret",
        }) + "\n"

        def _fake_cmd(argv, **_kw):
            if "--disk-usage" in argv:
                return _cmd_res(stdout="Archived and active journals take up 2.5G in the file system.\n")
            return _cmd_res(stdout=err_json)

        with patch.object(logs_mod, "run_readonly_command", side_effect=_fake_cmd), \
                patch.object(Path, "is_dir", return_value=False), \
                patch.object(Path, "lstat", return_value=_fake_stat(stat.S_IFREG | 0o644)):
            rep = logs_mod.run_logs_diagnostics()
        self._assert_report_schema(rep, "logs")
        by_id = {c.id: c for c in rep.checks}
        self.assertEqual(by_id["logs.journal_usage"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["logs.recent_errors"].severity, Severity.CRITICAL)
        sample = by_id["logs.recent_errors"].metrics["top_units"][0]["sample_redacted"]
        self.assertNotIn("topsecret", sample)
        self.assertEqual(by_id["logs.audit_health"].status, CheckStatus.WARNING)

    def test_security_lstat_only_and_apt_metrics_reuse(self) -> None:
        def _fake_cmd(argv, **_kw):
            if argv[0] == "ss":
                return _cmd_res(stdout="tcp LISTEN 0 128 0.0.0.0:8000 0.0.0.0:*\n")
            if argv[0] == "sshd":
                return _cmd_res(stdout="permitrootlogin yes\npasswordauthentication yes\npubkeyauthentication yes\n")
            if argv[0] == "systemctl":
                return _cmd_res(stdout="inactive\n", ok=False, status="ERROR", returncode=3)
            if argv[0] == "dpkg-query":
                return _cmd_res(stdout="install ok installed")
            return _cmd_res(ok=False, status="UNAVAILABLE")

        def _fake_lstat(path_self: Path):
            p = str(path_self)
            if p == "/etc/shadow":
                return _fake_stat(stat.S_IFREG | 0o644, uid=0)  # trop permissif
            if p == "/etc/deb-slim/rules.yaml":
                return _fake_stat(stat.S_IFREG | 0o640, uid=0)
            if p.startswith("/etc/"):
                return _fake_stat(stat.S_IFREG | 0o640, uid=0)
            raise FileNotFoundError(p)

        with patch.object(security_mod, "run_readonly_command", side_effect=_fake_cmd), \
                patch.object(Path, "lstat", autospec=True, side_effect=_fake_lstat), \
                patch.object(Path, "open", side_effect=AssertionError("Ne doit jamais lire de fichier secret")):
            rep_with_apt = security_mod.run_security_diagnostics(
                apt_pending_metrics={"security_count": 3, "cache_age_days": 1.0}
            )
            rep_standalone = security_mod.run_security_diagnostics(apt_pending_metrics=None)

        self._assert_report_schema(rep_with_apt, "security")
        by_id = {c.id: c for c in rep_with_apt.checks}
        self.assertEqual(by_id["security.listening_ports"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["security.ssh_config"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["security.core_files_perms"].status, CheckStatus.FAIL)
        self.assertEqual(by_id["security.pending_security_updates"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["security.pending_security_updates"].metrics["security_count"], 3)

        standalone_by_id = {c.id: c for c in rep_standalone.checks}
        self.assertEqual(standalone_by_id["security.pending_security_updates"].status, CheckStatus.UNAVAILABLE)
        self.assertTrue(rep_standalone.incomplete)


class TestRunnerAndCLI(unittest.TestCase):
    def test_categories_and_invalid_category(self) -> None:
        self.assertEqual(list_categories(), CATEGORIES)
        self.assertEqual(len(CATEGORIES), 9)
        with self.assertRaises(ValueError):
            run_diagnostic("unknown_module")

    def test_run_diagnostic_catches_unexpected_exception(self) -> None:
        def _boom(*, timeout=5.0):
            raise RuntimeError("boom password=secret")

        with patch.dict(runner_mod._MODULE_RUNNERS, {"cpu": _boom}):
            rep = run_diagnostic("cpu")
        self.assertTrue(rep.incomplete)
        self.assertEqual(rep.status, CheckStatus.ERROR)
        self.assertNotIn("secret", rep.checks[0].error_detail or "")

    def test_run_all_passes_apt_metrics_to_security_and_respects_global_timeout(self) -> None:
        apt_check_report = runner_mod.summarize_module(
            "apt",
            [
                apt_mod.make_check(
                    check_id="apt.pending_updates",
                    module="apt",
                    title="Updates",
                    description="desc",
                    status=CheckStatus.WARNING,
                    severity=Severity.CRITICAL,
                    metrics={"security_count": 2, "cache_age_days": 0.5},
                    explanation="2 sec",
                    recommendation="update",
                    remediation=apt_mod.RemediationInfo(possible=True, kind=apt_mod.RemediationKind.MANUAL),
                    source="mock",
                )
            ],
            duration_ms=1,
        )
        seen_apt_metrics: list[object] = []

        def _fake_sec(*, timeout=10.0, apt_pending_metrics=None):
            seen_apt_metrics.append(apt_pending_metrics)
            return runner_mod.summarize_module("security", [], duration_ms=1)

        with patch.dict(runner_mod._MODULE_RUNNERS, {"apt": lambda **_: apt_check_report, "security": _fake_sec}), \
                patch.object(runner_mod, "is_debian_trixie", return_value=(True, "13.0")):
            report = run_all_diagnostics(categories=["apt", "security"])
            payload = get_diagnostic_report(report=report)

        self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
        self.assertTrue(payload["read_only"])
        self.assertTrue(payload["os_supported"])
        self.assertEqual(seen_apt_metrics, [{"security_count": 2, "cache_age_days": 0.5}])
        json.dumps(payload, allow_nan=False)

        # Simulation de dépassement du budget global
        ticks = iter([0.0, 0.0, 10.0, 10.0])
        with patch.object(runner_mod.time, "monotonic", side_effect=lambda: next(ticks, 10.0)), \
                patch.dict(runner_mod._MODULE_RUNNERS, {"cpu": lambda **_: runner_mod.summarize_module("cpu", [], duration_ms=1)}), \
                patch.object(runner_mod, "is_debian_trixie", return_value=(True, "13.0")):
            timeout_report = run_all_diagnostics(categories=["cpu", "memory"], global_timeout=5.0)
        self.assertTrue(timeout_report.incomplete)
        self.assertEqual(timeout_report.modules[1].status, CheckStatus.TIMEOUT)

    def test_cli_diagnose_json_category_verbose_and_invalid(self) -> None:
        fake_mod = runner_mod.summarize_module(
            "cpu",
            [
                cpu_mod.make_check(
                    check_id="cpu.uptime",
                    module="cpu",
                    title="Uptime",
                    description="desc",
                    status=CheckStatus.OK,
                    severity=Severity.INFO,
                    metrics={"uptime_seconds": 60},
                    explanation="Système actif depuis 1min.",
                    recommendation="OK",
                    remediation=cpu_mod.RemediationInfo(possible=False, kind=cpu_mod.RemediationKind.NONE, requires_root=False),
                    source="/proc/uptime",
                )
            ],
            duration_ms=2,
        )
        fake_rep = runner_mod.summarize_report([fake_mod], os_supported=False, os_detail="12.15", duration_ms=2)

        buf = io.StringIO()
        with patch.object(cli, "run_all_diagnostics", return_value=fake_rep) as run_mock, redirect_stdout(buf):
            rc = cli.main(["diagnose", "--category", "cpu,memory", "--category", "storage", "--json"])
        self.assertEqual(rc, 0)
        run_mock.assert_called_once_with(categories=["cpu", "memory", "storage"])
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["modules"][0]["module"], "cpu")

        buf_v = io.StringIO()
        with patch.object(cli, "run_all_diagnostics", return_value=fake_rep), redirect_stdout(buf_v):
            rc_v = cli.main(["diagnose", "--category", "cpu", "--verbose"])
        self.assertEqual(rc_v, 0)
        self.assertIn("Source : /proc/uptime", buf_v.getvalue())
        self.assertIn("Métriques :", buf_v.getvalue())

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_bad = cli.main(["diagnose", "--category", "does-not-exist"])
        self.assertEqual(rc_bad, 2)
        self.assertIn("inconnue", err_buf.getvalue())


class TestDiagnosticsStaticSafety(unittest.TestCase):
    """Vérifie par analyse AST qu'aucun sous-module ne contient d'appel destructeur ou shell=True."""

    def test_no_shell_or_destructive_calls(self) -> None:
        diag_dir = Path(__file__).resolve().parent.parent / "deb_slim" / "diagnostics"
        py_files = sorted(diag_dir.glob("*.py"))
        self.assertGreaterEqual(len(py_files), 12)
        forbidden_attrs = {"system", "popen", "unlink", "remove", "rmdir", "rmtree", "chmod", "chown"}
        forbidden_cmd_tokens = {"install", "purge", "autoremove", "full-upgrade", "dist-upgrade", "restart", "reload", "enable", "disable", "mask"}

        for py_file in py_files:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"shell=True interdit dans {py_file}")
                    if isinstance(node.func, ast.Attribute) and node.func.attr in forbidden_attrs:
                        self.fail(f"Appel destructeur .{node.func.attr}() interdit dans {py_file}")
                    if isinstance(node.func, ast.Name) and node.func.id == "open":
                        if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                            mode = str(node.args[1].value)
                            if any(ch in mode for ch in ("w", "a", "x", "+")):
                                self.fail(f"open() en écriture interdit dans {py_file}")
                    # Vérifie les appels run_readonly_command([...]) pour écarter apt-get update/install etc.
                    if isinstance(node.func, ast.Name) and node.func.id == "run_readonly_command" and node.args:
                        arg0 = node.args[0]
                        if isinstance(arg0, (ast.List, ast.Tuple)) and arg0.elts:
                            elems = [e.value for e in arg0.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                            if elems and elems[0] in ("apt-get", "apt", "systemctl", "dpkg"):
                                bad = [t for t in elems[1:] if t in forbidden_cmd_tokens or (elems[0] in ("apt-get", "apt") and t == "update")]
                                self.assertFalse(bad, f"Sous-commande non lecture seule {elems} dans {py_file}")


if __name__ == "__main__":
    unittest.main()
