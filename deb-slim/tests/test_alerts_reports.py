"""Tests unitaires pour les alertes locales et rapports JSON/HTML (L5.3)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from deb_slim import cli
from deb_slim.maintenance import (
    ALERT_TRIGGERS,
    AlertManager,
    AlertThresholds,
    build_maintenance_report,
    export_report_html,
    export_report_json,
    redact_private_text,
)


class TestAlertsAndAntiRepetition(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name) / "state"
        self.now = [1_000_000.0]
        self.mgr = AlertManager(
            state_dir=self.state_dir,
            thresholds=AlertThresholds(
                disk_free_warn_percent=20.0,
                disk_free_crit_percent=10.0,
                inodes_used_warn_percent=85.0,
                inodes_used_crit_percent=95.0,
                hysteresis_percent=5.0,
                cooldown_seconds=86_400,
            ),
            clock_fn=lambda: self.now[0],
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_all_seven_triggers_fire(self) -> None:
        diag = {
            "overall_status": "FAIL",
            "modules": [
                {
                    "module": "security",
                    "checks": [
                        {
                            "id": "kernel.oops_detected",
                            "status": "FAIL",
                            "severity": "critical",
                            "title": "Erreur noyau critique",
                            "explanation": "Oops détecté",
                        }
                    ],
                }
            ],
        }
        res = self.mgr.evaluate(
            mounts=[{"mountpoint": "/", "free_percent": 15.0, "inode_percent": 90.0}],
            diagnostic_payload=diag,
            failed_units=["nginx.service"],
            broken_packages=["foo-pkg"],
            scheduled_runs=[{"task_id": "cache-clean", "status": "ERROR", "error": "boom", "exit_code": 1}],
            snapshots=[{"snapshot_id": "snap-1", "status": "CORRUPTED"}],
        )
        triggers = {a["trigger"] for a in res["alerts"]}
        self.assertEqual(triggers, set(ALERT_TRIGGERS))
        self.assertEqual(res["notified_count"], len(ALERT_TRIGGERS))

        # Absence totale de snapshot déclenche aussi snapshot_invalid
        res_missing = self.mgr.evaluate(snapshots=[])
        self.assertTrue(any(a["trigger"] == "snapshot_invalid" for a in res_missing["alerts"]))

    def test_cooldown_hysteresis_aggravation_and_recovery(self) -> None:
        # 18% libre -> warning + notification émise
        r1 = self.mgr.evaluate(mounts=[{"mountpoint": "/var", "free_percent": 18.0}])
        self.assertEqual(r1["notified_count"], 1)
        self.assertEqual(r1["alerts"][0]["severity"], "warning")

        # 22% libre (dans la bande d'hystérésis 20..25) : alerte maintenue, notification supprimée (cooldown)
        self.now[0] += 3600.0
        r2 = self.mgr.evaluate(mounts=[{"mountpoint": "/var", "free_percent": 22.0}])
        self.assertEqual(r2["alerts_count"], 1)
        self.assertEqual(r2["notified_count"], 0)
        self.assertEqual(r2["suppressed_count"], 1)

        # 8% libre -> aggravation vers critical : contourne le cooldown !
        r3 = self.mgr.evaluate(mounts=[{"mountpoint": "/var", "free_percent": 8.0}])
        self.assertEqual(r3["alerts"][0]["severity"], "critical")
        self.assertEqual(r3["notified_count"], 1)

        # Après expiration du cooldown (> 24h), une ré-alerte est autorisée
        self.now[0] += 90_000.0
        r4 = self.mgr.evaluate(mounts=[{"mountpoint": "/var", "free_percent": 7.0}])
        self.assertEqual(r4["notified_count"], 1)

        # Retour à 30% libre (au-dessus de 25%) -> alerte résolue
        r5 = self.mgr.evaluate(mounts=[{"mountpoint": "/var", "free_percent": 30.0}])
        self.assertEqual(r5["alerts_count"], 0)
        self.assertIn("disk:/var", r5["resolved_keys"])
        self.assertEqual(self.mgr.load_active_alerts(), {})

    def test_privacy_redaction_in_alerts(self) -> None:
        secret = "SUPER_SECRET_PASSWORD_123"
        token = "eyJhbGciOiJIUzI1NiJ9.abcdef123456"
        res = self.mgr.evaluate(
            scheduled_runs=[{
                "task_id": "daily-diagnose",
                "status": "ERROR",
                "error": (
                    f"password={secret} Bearer {token} "
                    "file=/home/alice/Documents/impots.pdf "
                    "https://user:pass123@apt.example.org/debian"
                ),
                "exit_code": 1,
            }]
        )
        raw_notif = (self.state_dir / "notifications.jsonl").read_text(encoding="utf-8")
        for forbidden in (secret, token, "alice/Documents/impots.pdf", "user:pass123"):
            self.assertNotIn(forbidden, raw_notif)
            self.assertNotIn(forbidden, json.dumps(res))

        cleaned_key = redact_private_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----")
        self.assertEqual(cleaned_key, "[REDACTED_PRIVATE_KEY]")


class TestReportsAndExports(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_report_sections_measured_space_privacy_and_xss_escape(self) -> None:
        report = build_maintenance_report(
            period_label="2026-12",
            duration_ms=420,
            diagnostic_payload={
                "overall_status": "WARNING",
                "highest_severity": "warning",
                "incomplete": False,
                "summary": {"total_checks": 12, "warning": 1},
                "modules": [
                    {
                        "module": "storage",
                        "checks": [
                            {
                                "id": "storage.cache",
                                "status": "WARNING",
                                "severity": "warning",
                                "title": "<script>alert(1)</script> Cache",
                                "explanation": "token=MY_SECRET_TOK path=/home/bob/.secret/file.txt",
                            }
                        ],
                    }
                ],
            },
            alerts=[{
                "trigger": "disk_low",
                "severity": "warning",
                "title": "Disque faible",
                "message": "15% libre sur /",
                "recommendation": "Lancer deb-slim recommend --profile prudent",
            }],
            scheduled_runs=[
                {"task_id": "daily-diagnose", "status": "OK", "exit_code": 0, "duration_ms": 120},
                {"task_id": "cache-clean", "status": "ERROR", "exit_code": 1, "duration_ms": 80, "error": "password=abc"},
            ],
            execution_history=[
                # Dry-run ne doit JAMAIS être compté dans reclaimed_bytes
                {"mode": "DRY-RUN", "status": "OK", "reclaimed_bytes": 999_999},
                # Apply réel mesuré oui
                {"mode": "APPLY", "status": "OK", "reclaimed_bytes": 1024 * 1024},
            ],
            snapshots=[{"snapshot_id": "s1", "status": "COMPLETE"}],
        )

        # Toutes les rubriques attendues sont présentes
        for key in (
            "date",
            "duration_ms",
            "overall_status",
            "diagnostics",
            "anomalies",
            "recommendations",
            "actions_performed",
            "reclaimed_bytes",
            "reclaimed_human",
            "results_and_errors",
        ):
            self.assertIn(key, report)
        self.assertEqual(report["reclaimed_bytes"], 1024 * 1024)
        self.assertEqual(report["overall_status"], "ERROR")

        json_path = export_report_json(report, self.root / "report.json")
        html_path = export_report_html(report, self.root / "report.html")
        raw_json = json_path.read_text(encoding="utf-8")
        raw_html = html_path.read_text(encoding="utf-8")

        for secret in ("MY_SECRET_TOK", "bob/.secret/file.txt", "password=abc"):
            self.assertNotIn(secret, raw_json)
            self.assertNotIn(secret, raw_html)

        self.assertIn("Content-Security-Policy", raw_html)
        self.assertNotIn("<script>alert(1)</script>", raw_html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", raw_html)

    def test_cli_alerts_and_report_exports(self) -> None:
        state_dir = self.root / "cli_state"
        out_base = self.root / "out" / "monthly"

        buf_alerts = io.StringIO()
        with redirect_stdout(buf_alerts):
            code_a = cli.main(["maintenance", "alerts", "--state-dir", str(state_dir), "--json"])
        self.assertEqual(code_a, 0)
        self.assertIn("alerts_count", json.loads(buf_alerts.getvalue()))

        buf_rep = io.StringIO()
        with redirect_stdout(buf_rep):
            code_r = cli.main([
                "maintenance",
                "report",
                "--format",
                "both",
                "--output",
                str(out_base),
                "--state-dir",
                str(state_dir),
                "--json",
            ])
        self.assertEqual(code_r, 0)
        payload = json.loads(buf_rep.getvalue())
        self.assertEqual(len(payload["written"]), 2)
        self.assertTrue(out_base.with_suffix(".json").is_file())
        self.assertTrue(out_base.with_suffix(".html").is_file())


if __name__ == "__main__":
    unittest.main()
