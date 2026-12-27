"""Tests unitaires et d'intégration L3.3 : rapport avant exécution, contrôle final,
verrou exclusif, snapshot conditionnel, échecs partiels, interruptions et CLI recommend."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from deb_slim import cli
from deb_slim.analysis import (
    ExecutionLock,
    ExecutionLockError,
    build_pre_execution_report,
    execute_recommendations,
    validate_final_execution_guard,
)
from deb_slim.os_check import UnsupportedOSError
from deb_slim.rules_engine import (
    PROFILE_ADVANCED,
    PROFILE_BALANCED,
    PROFILE_PRUDENT,
    RISK_BLOCKED,
    RISK_SAFE,
    RISK_WARN,
    RuleItem,
)


def _sample_rules(cache_dir: Path, vibe_hist: Path) -> list[RuleItem]:
    return [
        RuleItem(
            id="cache-uv",
            category="caches_users",
            action="dir",
            target=str(cache_dir),
            safe=True,
            description="Cache uv régénérable",
            reclaim_estimate="16 KiB",
            risk=RISK_SAFE,
            profiles=[PROFILE_PRUDENT, PROFILE_BALANCED, PROFILE_ADVANCED],
            justification="Cache Python uv régénérable.",
            consequences="Re-téléchargement si nécessaire.",
        ),
        RuleItem(
            id="vibe-history",
            category="caches_users",
            action="file",
            target=str(vibe_hist),
            safe=True,
            description="Historique Vibe",
            reclaim_estimate="4 KiB",
            risk=RISK_WARN,
            profiles=[PROFILE_ADVANCED],
            justification="Historique des conversations.",
            consequences="Perte définitive.",
        ),
        RuleItem(
            id="bad-ssh",
            category="caches_users",
            action="dir",
            target="/home/alice/.ssh",
            safe=False,
            description="Clés SSH",
            reclaim_estimate="1 MiB",
            risk=RISK_BLOCKED,
            blocked_reason="Correspond au chemin protégé '~/.ssh/**'",
            profiles=[],
        ),
    ]


class TestPreExecutionReportAndGuard(unittest.TestCase):
    def test_pre_execution_report_contains_all_required_sections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uv_dir = Path(tmp) / "uv"
            uv_dir.mkdir()
            (uv_dir / "pkg.whl").write_bytes(b"A" * 16384)
            hist = Path(tmp) / "vibehistory"
            hist.write_bytes(b"H" * 4096)

            scan = {
                "directories": [
                    {"path": "/home/alice/.config", "user": "alice", "size_bytes": 100_000},
                ]
            }
            rep = build_pre_execution_report(
                {},
                profile=PROFILE_PRUDENT,
                selected_ids=["cache-uv", "bad-ssh"],
                scan_result=scan,
                rules=_sample_rules(uv_dir, hist),
                run_detectors=False,
                run_apt_simulations=False,
            )
            data = rep.to_dict()
            for key in (
                "proposed_actions",
                "selected_actions",
                "estimated_reclaim_bytes",
                "risks",
                "affected_packages",
                "affected_files",
                "simulation_results",
                "protected_elements",
                "blocking_reasons",
            ):
                self.assertIn(key, data)

            self.assertEqual([a["rule_id"] for a in rep.selected_actions], ["cache-uv"])
            self.assertTrue(any(b["rule_id"] == "bad-ssh" for b in rep.blocking_reasons))
            self.assertIn("/home/alice/.config", rep.protected_elements["scanner_protected_paths"])
            self.assertIn(str(uv_dir), rep.affected_files)
            self.assertTrue(rep.all_simulations_reliable)
            self.assertTrue(rep.all_simulations_safe)
            self.assertFalse(rep.requires_sensitive_confirmation)
            self.assertFalse(rep.snapshot_required)

    def test_guard_blocks_missing_confirmation_blocked_rule_sensitive_and_digest_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uv_dir = Path(tmp) / "uv"
            uv_dir.mkdir()
            (uv_dir / "pkg.whl").write_bytes(b"A" * 8192)
            hist = Path(tmp) / "vibehistory"
            hist.write_bytes(b"H" * 4096)
            rules = _sample_rules(uv_dir, hist)

            rep = build_pre_execution_report(
                {},
                profile=PROFILE_ADVANCED,
                rules=rules,
                run_detectors=False,
                run_apt_simulations=False,
            )
            self.assertTrue(rep.requires_sensitive_confirmation)
            self.assertIn("vibe-history", rep.sensitive_rule_ids)

            # 1. Sans confirm_execution
            g1 = validate_final_execution_guard(rep, confirm_execution=False, confirm_sensitive=True)
            self.assertFalse(g1["allowed"])

            # 2. Sans confirm_sensitive alors qu'une action sensible est sélectionnée
            g2 = validate_final_execution_guard(rep, confirm_execution=True, confirm_sensitive=False)
            self.assertFalse(g2["allowed"])

            # 3. Demande explicite d'une règle bloquée
            g3 = validate_final_execution_guard(
                rep,
                requested_ids=["cache-uv", "bad-ssh"],
                confirm_execution=True,
                confirm_sensitive=True,
            )
            self.assertFalse(g3["allowed"])

            # 4. Empreinte modifiée (état changé depuis la simulation)
            g4 = validate_final_execution_guard(
                rep,
                confirm_execution=True,
                confirm_sensitive=True,
                expected_digest="deadbeef",
            )
            self.assertFalse(g4["allowed"])

            # 5. Tout valide -> autorisé
            g5 = validate_final_execution_guard(
                rep,
                confirm_execution=True,
                confirm_sensitive=True,
                expected_digest=rep.report_digest,
            )
            self.assertTrue(g5["allowed"])

    def test_profile_never_bypasses_protections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uv_dir = Path(tmp) / "uv"
            uv_dir.mkdir()
            (uv_dir / "pkg.whl").write_bytes(b"A" * 4096)
            hist = Path(tmp) / "vibehistory"
            hist.write_bytes(b"H" * 4096)

            for prof in (PROFILE_PRUDENT, PROFILE_BALANCED, PROFILE_ADVANCED):
                rep = build_pre_execution_report(
                    {},
                    profile=prof,
                    selected_ids=["bad-ssh"],
                    rules=_sample_rules(uv_dir, hist),
                    run_detectors=False,
                    run_apt_simulations=False,
                )
                self.assertEqual(rep.selected_actions, [])
                self.assertTrue(any(b["rule_id"] == "bad-ssh" for b in rep.blocking_reasons))


class TestSmartExecutionScenarios(unittest.TestCase):
    def test_success_flow_with_verification_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uv_dir = Path(tmp) / "uv"
            uv_dir.mkdir()
            target_file = uv_dir / "pkg.whl"
            target_file.write_bytes(b"A" * 8192)
            hist = Path(tmp) / "vibehistory"
            hist.write_bytes(b"H" * 4096)
            lock_file = Path(tmp) / "exec.lock"

            with (
                patch("deb_slim.analysis.execution.record_run") as mock_record,
                patch("deb_slim.analysis.execution.get_logger"),
                patch("deb_slim.executor.get_logger"),
            ):
                res = execute_recommendations(
                    {"caches_users": {"targets": [{"id": "cache-uv", "pattern": str(uv_dir)}]}},
                    profile=PROFILE_PRUDENT,
                    rules=_sample_rules(uv_dir, hist),
                    dry_run=False,
                    confirm_execution=True,
                    run_detectors=False,
                    run_apt_simulations=False,
                    lock_path=lock_file,
                )

            self.assertEqual(res["status"], "OK")
            self.assertTrue(res["lock_acquired"])
            self.assertEqual(res["completed_ids"], ["cache-uv"])
            self.assertEqual(res["failed_ids"], [])
            self.assertFalse(uv_dir.exists())
            self.assertTrue(res["verification"]["verified"])
            mock_record.assert_called_once()
            self.assertEqual(mock_record.call_args[0][0]["status"], "OK")

    def test_refuses_execution_without_explicit_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uv_dir = Path(tmp) / "uv"
            uv_dir.mkdir()
            target_file = uv_dir / "pkg.whl"
            target_file.write_bytes(b"A" * 8192)
            hist = Path(tmp) / "vibehistory"
            hist.write_bytes(b"H" * 4096)

            with (
                patch("deb_slim.analysis.execution.record_run"),
                patch("deb_slim.analysis.execution.get_logger"),
            ):
                res = execute_recommendations(
                    {},
                    profile=PROFILE_PRUDENT,
                    rules=_sample_rules(uv_dir, hist),
                    dry_run=False,
                    confirm_execution=False,
                    run_detectors=False,
                    run_apt_simulations=False,
                    lock_path=Path(tmp) / "exec.lock",
                )
            self.assertEqual(res["status"], "REFUSED")
            self.assertTrue(target_file.exists())

    def test_exclusive_lock_prevents_concurrent_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uv_dir = Path(tmp) / "uv"
            uv_dir.mkdir()
            target_file = uv_dir / "pkg.whl"
            target_file.write_bytes(b"A" * 4096)
            hist = Path(tmp) / "vibehistory"
            hist.write_bytes(b"H" * 4096)
            lock_file = Path(tmp) / "exec.lock"

            with ExecutionLock(lock_file):
                with self.assertRaises(ExecutionLockError):
                    ExecutionLock(lock_file).acquire()

                with (
                    patch("deb_slim.analysis.execution.record_run"),
                    patch("deb_slim.analysis.execution.get_logger"),
                ):
                    res = execute_recommendations(
                        {},
                        profile=PROFILE_PRUDENT,
                        rules=_sample_rules(uv_dir, hist),
                        dry_run=False,
                        confirm_execution=True,
                        run_detectors=False,
                        run_apt_simulations=False,
                        lock_path=lock_file,
                    )
                self.assertEqual(res["status"], "LOCKED")
                self.assertFalse(res["lock_acquired"])
                self.assertTrue(target_file.exists())

    def test_snapshot_required_for_system_and_blocks_on_snapshot_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules = [
                RuleItem(
                    id="apt-clean",
                    category="system",
                    action="system",
                    target="apt-get clean",
                    safe=True,
                    description="Vide /var/cache/apt/archives",
                    reclaim_estimate="10 MB",
                    risk=RISK_SAFE,
                    profiles=[PROFILE_PRUDENT],
                )
            ]
            with (
                patch("deb_slim.analysis.recommender.estimate_apt_archive_cache") as mock_est,
                patch("deb_slim.analysis.execution.create_snapshot", side_effect=RuntimeError("disque plein")),
                patch("deb_slim.analysis.execution.rotate_snapshots", return_value=[]),
                patch("deb_slim.analysis.execution.record_run") as mock_rec,
                patch("deb_slim.analysis.execution.get_logger"),
                patch("deb_slim.analysis.execution.run_rules") as mock_run,
            ):
                from deb_slim.analysis.models import EstimationConfidence, EstimationDetail

                mock_est.return_value = EstimationDetail(
                    reclaimable_bytes=4096,
                    disk_usage_bytes=4096,
                    apparent_bytes=4096,
                    min_bytes=4096,
                    max_bytes=4096,
                    size_human="4.00 KiB",
                    confidence=EstimationConfidence.EXACT,
                    source="test",
                )
                res = execute_recommendations(
                    {},
                    profile=PROFILE_PRUDENT,
                    rules=rules,
                    dry_run=False,
                    confirm_execution=True,
                    run_detectors=False,
                    run_apt_simulations=False,
                    lock_path=Path(tmp) / "exec.lock",
                )
            self.assertEqual(res["status"], "ERROR")
            self.assertIn("snapshot", res["error"].lower())
            mock_run.assert_not_called()
            self.assertEqual(mock_rec.call_args[0][0]["status"], "ERROR")

    def test_partial_failure_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uv_dir = Path(tmp) / "uv"
            uv_dir.mkdir()
            (uv_dir / "pkg.whl").write_bytes(b"A" * 4096)
            hist = Path(tmp) / "vibehistory"
            hist.write_bytes(b"H" * 4096)

            def fake_run_rules(*, rules, selected_ids, **kwargs):
                rid = next(iter(selected_ids))
                if rid == "vibe-history":
                    return {
                        "removed_count": 0,
                        "error_count": 1,
                        "items": [{"id": rid, "decision": "ERREUR", "status": "Permission denied"}],
                    }
                return {
                    "removed_count": 1,
                    "error_count": 0,
                    "items": [{"id": rid, "decision": "SUPPRIMÉ", "status": "1 élément(s)"}],
                }

            with (
                patch("deb_slim.analysis.execution.run_rules", side_effect=fake_run_rules),
                patch("deb_slim.analysis.execution._verify_post_execution", return_value={"verified": True, "actual_reclaimed_bytes": 4096, "actual_reclaimed_human": "4.00 KiB"}),
                patch("deb_slim.analysis.execution.record_run") as mock_rec,
                patch("deb_slim.analysis.execution.get_logger"),
            ):
                res = execute_recommendations(
                    {},
                    profile=PROFILE_ADVANCED,
                    rules=_sample_rules(uv_dir, hist),
                    dry_run=False,
                    confirm_execution=True,
                    confirm_sensitive=True,
                    run_detectors=False,
                    run_apt_simulations=False,
                    lock_path=Path(tmp) / "exec.lock",
                )
            self.assertEqual(res["status"], "PARTIAL_ERROR")
            self.assertEqual(res["completed_ids"], ["cache-uv"])
            self.assertEqual(res["failed_ids"], ["vibe-history"])
            self.assertEqual(mock_rec.call_args[0][0]["status"], "PARTIAL_ERROR")

    def test_interruption_stops_remaining_releases_lock_and_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uv_dir = Path(tmp) / "uv"
            uv_dir.mkdir()
            (uv_dir / "pkg.whl").write_bytes(b"A" * 4096)
            hist = Path(tmp) / "vibehistory"
            hist.write_bytes(b"H" * 4096)
            lock_file = Path(tmp) / "exec.lock"

            calls: list[str] = []

            def fake_run_rules(*, rules, selected_ids, **kwargs):
                rid = next(iter(selected_ids))
                calls.append(rid)
                if rid == "cache-uv":
                    return {"removed_count": 1, "error_count": 0, "items": [{"id": rid, "decision": "SUPPRIMÉ"}]}
                raise KeyboardInterrupt()

            with (
                patch("deb_slim.analysis.execution.run_rules", side_effect=fake_run_rules),
                patch("deb_slim.analysis.execution._verify_post_execution", return_value={"verified": True, "actual_reclaimed_bytes": 4096, "actual_reclaimed_human": "4.00 KiB"}),
                patch("deb_slim.analysis.execution.record_run") as mock_rec,
                patch("deb_slim.analysis.execution.get_logger"),
            ):
                res = execute_recommendations(
                    {},
                    profile=PROFILE_ADVANCED,
                    rules=_sample_rules(uv_dir, hist),
                    dry_run=False,
                    confirm_execution=True,
                    confirm_sensitive=True,
                    run_detectors=False,
                    run_apt_simulations=False,
                    lock_path=lock_file,
                )
            self.assertEqual(res["status"], "INTERRUPTED")
            self.assertEqual(res["completed_ids"], ["cache-uv"])
            self.assertEqual(res["interrupted_ids"], ["vibe-history"])
            self.assertEqual(mock_rec.call_args[0][0]["status"], "INTERRUPTED")

            # Le verrou doit être libéré même après interruption !
            with ExecutionLock(lock_file):
                pass


class TestCliRecommend(unittest.TestCase):
    def test_recommend_profiles_prudent_balanced_advanced_are_readonly(self) -> None:
        fake_res = {
            "mode": "DRY-RUN",
            "status": "SIMULATED",
            "dry_run": True,
            "profile": "PRUDENT",
            "pre_execution_report": {
                "proposed_actions": [],
                "selected_actions": [],
                "estimated_reclaim_human": "0 B",
                "report_digest": "abcd1234",
                "risks": {"factors": []},
                "affected_packages": [],
                "affected_files": [],
                "blocking_reasons": [],
            },
            "error": None,
        }
        for arg_prof, expected_prof in (
            ("prudent", PROFILE_PRUDENT),
            ("balanced", PROFILE_BALANCED),
            ("advanced", PROFILE_ADVANCED),
        ):
            buf = io.StringIO()
            with (
                patch("deb_slim.cli.load_rules_config", return_value={}),
                patch(
                    "deb_slim.cli.execute_recommendations",
                    return_value={**fake_res, "profile": expected_prof},
                ) as mock_exec,
                redirect_stdout(buf),
            ):
                code = cli.main(["recommend", "--profile", arg_prof, "--json"])
            self.assertEqual(code, 0)
            self.assertTrue(mock_exec.call_args.kwargs["dry_run"])
            self.assertEqual(mock_exec.call_args.kwargs["profile"], expected_prof)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["profile"], expected_prof)

    def test_recommend_execute_refuses_non_trixie_os(self) -> None:
        with patch(
            "deb_slim.cli.assert_debian_trixie",
            side_effect=UnsupportedOSError("Debian 12 refusé"),
        ):
            code = cli.main(["recommend", "--profile", "prudent", "--execute", "--confirm"])
        self.assertEqual(code, 2)

    def test_recommend_interrupted_returns_130(self) -> None:
        fake_res = {
            "mode": "APPLY",
            "status": "INTERRUPTED",
            "profile": "PRUDENT",
            "pre_execution_report": {"proposed_actions": [], "selected_actions": [], "report_digest": "abcd"},
            "error": "Interrompu",
        }
        with (
            patch("deb_slim.cli.assert_debian_trixie", return_value="13.0"),
            patch("deb_slim.cli.load_rules_config", return_value={}),
            patch("deb_slim.cli.execute_recommendations", return_value=fake_res),
        ):
            code = cli.main(["recommend", "--profile", "prudent", "--execute", "--confirm"])
        self.assertEqual(code, 130)


if __name__ == "__main__":
    unittest.main()
