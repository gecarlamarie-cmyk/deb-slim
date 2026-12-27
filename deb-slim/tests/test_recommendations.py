"""Tests unitaires et de non-régression du moteur de recommandations L3.2."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from deb_slim.analysis import (
    EstimationConfidence,
    InodeTracker,
    analyze_orphan_packages,
    build_recommendations,
    detect_app_caches,
    detect_duplicate_installers,
    detect_large_directories,
    detect_old_kernels,
    estimate_journal_vacuum,
    explain_recommendation,
    measure_paths_disk_usage,
    simulate_apt_package_removal,
    summarize_profiles,
)
from deb_slim.meta_detector import GNOME_CRITICAL_PACKAGES
from deb_slim.rules_engine import (
    DEFAULT_PROFILE,
    PROFILE_ADVANCED,
    PROFILE_BALANCED,
    PROFILE_PRUDENT,
    RISK_BLOCKED,
    RISK_SAFE,
    RISK_WARN,
    RuleItem,
    analyze_apt_remove_simulation,
    build_rules_list,
    is_package_protected,
    load_rules_config,
    normalize_profile,
    parse_apt_simulate_details,
)


class TestProfilesAndRulesEnrichment(unittest.TestCase):
    def test_default_profile_is_prudent(self) -> None:
        self.assertEqual(DEFAULT_PROFILE, PROFILE_PRUDENT)
        self.assertEqual(normalize_profile(None), PROFILE_PRUDENT)
        self.assertEqual(normalize_profile(""), PROFILE_PRUDENT)
        self.assertEqual(normalize_profile("equilibre"), PROFILE_BALANCED)
        self.assertEqual(normalize_profile("ÉQUILIBRÉ"), PROFILE_BALANCED)
        self.assertEqual(normalize_profile("avance"), PROFILE_ADVANCED)
        with self.assertRaises(ValueError):
            normalize_profile("ultra-dangereux")

    def test_metadata_defaults_match_l3_1_profile_counts_and_all_rules_yaml_ids(self) -> None:
        """Les 52 règles de rules.yaml sont couvertes et respectent la répartition L3.1."""
        import re
        from deb_slim.rules_engine import RULE_METADATA_DEFAULTS
        from deb_slim.version import resolve_rules_path

        self.assertEqual(len(RULE_METADATA_DEFAULTS), 52)
        prudent = [k for k, v in RULE_METADATA_DEFAULTS.items() if PROFILE_PRUDENT in v["profiles"]]
        balanced = [k for k, v in RULE_METADATA_DEFAULTS.items() if PROFILE_BALANCED in v["profiles"]]
        advanced = [k for k, v in RULE_METADATA_DEFAULTS.items() if PROFILE_ADVANCED in v["profiles"]]
        excluded = [k for k, v in RULE_METADATA_DEFAULTS.items() if not v["profiles"]]

        self.assertEqual(len(prudent), 11)
        self.assertEqual(len(balanced), 24)
        self.assertEqual(len(advanced), 49)
        self.assertEqual(len(excluded), 3)
        self.assertEqual(
            set(excluded),
            {"gnome-minimal", "desktop-github-copilot", "desktop-vibe-fix"},
        )
        self.assertEqual(RULE_METADATA_DEFAULTS["vibe-history"]["profiles"], [PROFILE_ADVANCED])
        self.assertEqual(RULE_METADATA_DEFAULTS["vibe-history"]["risk_override"], RISK_WARN)
        self.assertEqual(RULE_METADATA_DEFAULTS["desktop-db"]["risk_override"], RISK_SAFE)
        self.assertFalse(RULE_METADATA_DEFAULTS["desktop-db"]["requires_simulation"])
        self.assertTrue(RULE_METADATA_DEFAULTS["gnome-minimal"]["requires_explicit_opt_in"])
        self.assertTrue(RULE_METADATA_DEFAULTS["gnome-minimal"]["requires_reboot"])

        # Vérification directe des identifiants déclarés dans rules/rules.yaml (sans PyYAML).
        raw = resolve_rules_path().read_text(encoding="utf-8")
        yaml_ids = set(re.findall(r'^\s*-\s+id:\s*"([^"]+)"', raw, re.MULTILINE))
        yaml_apt = {f"apt-{m}" for m in re.findall(r'^\s*-\s+name:\s*"([^"]+)"', raw, re.MULTILINE)}
        expected_present = yaml_ids | yaml_apt | {"kernels-prune-old", "gnome-minimal", "desktop-github-copilot", "desktop-vibe-fix"}
        self.assertEqual(expected_present, set(RULE_METADATA_DEFAULTS.keys()))

    def test_real_rules_yaml_backward_compatibility_with_pyyaml(self) -> None:
        """Charge rules/rules.yaml via PyYAML s'il est installé sur l'environnement."""
        try:
            cfg = load_rules_config()
        except RuntimeError as exc:
            self.skipTest(str(exc))

        cfg_with_gm = {**cfg, "gnome_minimal": {**(cfg.get("gnome_minimal") or {}), "enabled": True}}
        with patch("deb_slim.rules_engine.detect_meta_packages", return_value=[]):
            rules = build_rules_list(cfg_with_gm)

        self.assertEqual(len(rules), 52)
        for rule in rules:
            self.assertFalse(rule.enabled)
            self.assertTrue(rule.justification)
            self.assertTrue(rule.consequences)

    def test_debian_version_comparison(self) -> None:
        from deb_slim.rules_engine import compare_debian_versions

        self.assertEqual(compare_debian_versions("6.12.9-1", "6.12.10-1"), -1)
        self.assertEqual(compare_debian_versions("6.12.10-1", "6.12.9-1"), 1)
        self.assertEqual(compare_debian_versions("6.12.1~rc1-1", "6.12.1-1"), -1)
        self.assertEqual(compare_debian_versions("6.12.10-1", "6.12.10-1"), 0)

    def test_libmutter_wildcard_protects_debian13_abi(self) -> None:
        self.assertIn("libmutter-*", GNOME_CRITICAL_PACKAGES)
        for pkg in ("libmutter-14-0", "libmutter-15-0", "libmutter-16-0"):
            prot, _ = is_package_protected(pkg, GNOME_CRITICAL_PACKAGES)
            self.assertTrue(prot, f"{pkg} doit être protégé dynamiquement")

    def test_unknown_custom_rule_and_yaml_cannot_strip_protections(self) -> None:
        cfg = {
            "protected_paths": [],
            "protected_packages": [],
            "caches_users": {
                "targets": [
                    {
                        "id": "custom-temp",
                        "pattern": "/home/*/tmp_custom",
                        "reason": "Dossier perso",
                        "requires_simulation": False,  # tentative de désactiver la simulation
                    },
                    {
                        "id": "evil-ssh",
                        "pattern": "/home/*/.ssh/**",
                        "reason": "Tentative dangereuse",
                        "profiles": ["PRUDENT", "ÉQUILIBRÉ", "AVANCÉ"],
                    },
                ]
            },
            "apt_packages": {
                "packages": [
                    {"name": "libmutter-16-0", "reason": "ABI mutter", "profiles": ["PRUDENT"]},
                ]
            },
        }
        with patch("deb_slim.rules_engine.detect_meta_packages", return_value=[]):
            rules = build_rules_list(cfg)
        by_id = {r.id: r for r in rules}

        # Règle inconnue : jamais pré-sélectionnée automatiquement, simulation forcée
        self.assertEqual(by_id["custom-temp"].profiles, [])
        self.assertTrue(by_id["custom-temp"].requires_simulation)

        # Protections intégrées non supprimables par YAML vide
        self.assertEqual(by_id["evil-ssh"].risk, RISK_BLOCKED)
        self.assertEqual(by_id["evil-ssh"].profiles, [])
        self.assertEqual(by_id["apt-libmutter-16-0"].risk, RISK_BLOCKED)
        self.assertEqual(by_id["apt-libmutter-16-0"].profiles, [])


class TestAptSimulationStrict(unittest.TestCase):
    def test_parse_details_detects_all_changes_and_inconsistency(self) -> None:
        ok_out = (
            "Reading package lists...\n"
            "Building dependency tree...\n"
            "The following packages will be REMOVED:\n"
            "  orca\n"
            "0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\n"
            "After this operation, 24.5 MB disk space will be freed.\n"
            "Remv orca [48.0-1]\n"
        )
        details = parse_apt_simulate_details(ok_out)
        self.assertTrue(details["reliable"])
        self.assertEqual(details["all_removals"], ["orca"])
        self.assertEqual(details["disk_delta_bytes"], 24_500_000)

        # Sortie tronquée sans ligne de résumé -> non fiable
        bad_no_summary = "Remv orca [48.0-1]\n"
        bad = parse_apt_simulate_details(bad_no_summary)
        self.assertFalse(bad["reliable"])

        # Incohérence compteur résumé vs lignes Remv/Purg
        bad_mismatch = (
            "0 upgraded, 0 newly installed, 2 to remove and 0 not upgraded.\n"
            "Remv orca [48.0-1]\n"
        )
        self.assertFalse(parse_apt_simulate_details(bad_mismatch)["reliable"])

    def test_analyze_apt_refuses_unexpected_installs(self) -> None:
        out = (
            "1 upgraded, 1 newly installed, 1 to remove and 0 not upgraded.\n"
            "Remv foo [1.0]\n"
            "Inst bar [1.0] (1.1 Debian:13 [amd64])\n"
            "Inst evil-pkg (2.0 Debian:13 [amd64])\n"
        )
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout=out, stderr="")):
            res = analyze_apt_remove_simulation("foo", protected_packages=["gnome-shell"])
        self.assertFalse(res["safe"])
        self.assertEqual(res["status"], "CHANGEMENTS_INATTENDUS")
        self.assertIn("evil-pkg", res["unexpected_installs"])

    def test_analyze_apt_flags_cascade_and_blocks_protected(self) -> None:
        cascade_out = (
            "0 upgraded, 0 newly installed, 2 to remove and 0 not upgraded.\n"
            "Remv libsane1 [1.3-1]\n"
            "Remv sane-utils [1.3-1]\n"
        )
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout=cascade_out, stderr="")):
            res = analyze_apt_remove_simulation("libsane1", protected_packages=["gnome-shell"])
        self.assertTrue(res["safe"])
        self.assertEqual(res["status"], "OK_CASCADE")
        self.assertEqual(res["unexpected_removals"], ["sane-utils"])

        protected_out = (
            "0 upgraded, 0 newly installed, 2 to remove and 0 not upgraded.\n"
            "Remv libsane1 [1.3-1]\n"
            "Purg libmutter-16-0 [48.0-1]\n"
        )
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout=protected_out, stderr="")):
            res_p = analyze_apt_remove_simulation("libsane1", protected_packages=GNOME_CRITICAL_PACKAGES)
        self.assertFalse(res_p["safe"])
        self.assertIn("libmutter-16-0", res_p["conflicts"])

    def test_analyze_apt_refuses_incomplete_and_timeout(self) -> None:
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="Remv foo [1.0]\n", stderr="")):
            res = analyze_apt_remove_simulation("foo", protected_packages=[])
        self.assertFalse(res["safe"])
        self.assertFalse(res["reliable"])
        self.assertEqual(res["status"], "SIMULATION_INCOMPLETE")

        import subprocess

        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["apt-get"], timeout=5)):
            res_t = analyze_apt_remove_simulation("foo", protected_packages=[])
        self.assertFalse(res_t["safe"])
        self.assertFalse(res_t["reliable"])

    def test_simulate_apt_package_removal_freezes_when_broken(self) -> None:
        sim, est = simulate_apt_package_removal("7zip", broken_apt_state=True)
        self.assertFalse(sim["safe"])
        self.assertFalse(sim["reliable"])
        self.assertEqual(sim["status"], "BLOQUÉ_APT_CASSÉ")
        self.assertEqual(est.reclaimable_bytes, 0)
        self.assertEqual(est.confidence, EstimationConfidence.UNKNOWN)

    def test_simulate_apt_package_removal_checks_replace_with(self) -> None:
        out = (
            "0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\n"
            "Remv locales-all [2.41]\n"
        )
        with (
            patch("deb_slim.rules_engine.subprocess.run", return_value=MagicMock(returncode=0, stdout=out, stderr="")),
            patch("deb_slim.analysis.apt_analyzer.is_package_installed", return_value=False),
            patch("deb_slim.analysis.apt_analyzer.query_reverse_depends", return_value=[]),
        ):
            sim, est = simulate_apt_package_removal("locales-all", replace_with="locales")
        self.assertFalse(sim["safe"])
        self.assertEqual(sim["status"], "CONDITION_NON_SATISFAITE")
        self.assertEqual(est.reclaimable_bytes, 0)

    def test_orphan_analyzer_blocks_protected_and_keeps_rc_informational(self) -> None:
        out = (
            "0 upgraded, 0 newly installed, 2 to remove and 0 not upgraded.\n"
            "Remv old-lib [1.0]\n"
            "Remv gnome-shell [48.0]\n"
        )
        with (
            patch("deb_slim.analysis.apt_analyzer.subprocess.run", return_value=MagicMock(returncode=0, stdout=out, stderr="")),
            patch("deb_slim.analysis.apt_analyzer.query_installed_sizes_bytes", return_value={"old-lib": 4096, "gnome-shell": 8192}),
        ):
            det, sim, est = analyze_orphan_packages(residual_configs=["pkg-rc"])
        self.assertFalse(sim["safe"])
        self.assertIn("gnome-shell", sim["conflicts"])
        self.assertEqual(est.reclaimable_bytes, 0)
        self.assertEqual(det.metadata["residual_configs"], ["pkg-rc"])


class TestSizeEstimatorNoDoubleCount(unittest.TestCase):
    def test_deduplicates_overlapping_paths_and_hardlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "sub"
            sub.mkdir()
            f1 = root / "a.bin"
            f1.write_bytes(b"X" * 16384)
            f2 = sub / "hardlink.bin"
            os.link(f1, f2)
            f3 = sub / "b.bin"
            f3.write_bytes(b"Y" * 8192)

            tracker = InodeTracker()
            est_sub = measure_paths_disk_usage([sub], inode_tracker=tracker)
            est_root = measure_paths_disk_usage([root], inode_tracker=tracker)

            # Le lien dur et b.bin déjà comptés dans sub ne sont PAS recomptés dans root !
            self.assertEqual(est_root.reclaimable_bytes, 0)
            self.assertEqual(est_root.deduplicated_bytes, est_sub.disk_usage_bytes)
            self.assertGreater(est_sub.reclaimable_bytes, 0)

    def test_ignores_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            secret = Path(outside) / "secret.bin"
            secret.write_bytes(b"S" * 32768)
            link = Path(tmp) / "link_out"
            os.symlink(secret, link)
            est = measure_paths_disk_usage([tmp])
            self.assertEqual(est.reclaimable_bytes, 0)
            self.assertEqual(est.item_count, 0)

    def test_journal_vacuum_returns_prudent_range_not_full_size(self) -> None:
        with patch(
            "deb_slim.analysis.size_estimator.subprocess.run",
            return_value=MagicMock(returncode=0, stdout="Archived and active journals take up 100.0M in the file system.\n", stderr=""),
        ):
            est = estimate_journal_vacuum()
        self.assertEqual(est.confidence, EstimationConfidence.ESTIMATED)
        self.assertGreater(est.disk_usage_bytes, est.reclaimable_bytes)
        self.assertEqual(est.min_bytes, 0)
        self.assertLess(est.max_bytes, est.disk_usage_bytes)


class TestDetectors(unittest.TestCase):
    def test_detect_old_kernels_skips_when_two_or_fewer(self) -> None:
        rows = [
            {"package": "linux-image-6.12.5-amd64", "version": "6.12.5-1", "installed_size_bytes": 100_000 * 1024},
            {"package": "linux-image-6.12.10-amd64", "version": "6.12.10-1", "installed_size_bytes": 105_000 * 1024},
        ]
        with patch("deb_slim.analysis.detectors._query_kernel_packages", return_value=rows):
            res = detect_old_kernels(current_release="6.12.5-amd64")
        self.assertEqual(res.status, "SKIPPED")
        self.assertFalse(res.metadata["safe_to_prune"])

    def test_detect_old_kernels_includes_companions_and_keeps_running_plus_backup(self) -> None:
        rows = [
            {"package": "linux-image-6.12.1-amd64", "version": "6.12.1-1", "installed_size_bytes": 100_000 * 1024},
            {"package": "linux-headers-6.12.1-amd64", "version": "6.12.1-1", "installed_size_bytes": 20_000 * 1024},
            {"package": "linux-image-6.12.3-amd64", "version": "6.12.3-1", "installed_size_bytes": 101_000 * 1024},
            {"package": "linux-headers-6.12.3-amd64", "version": "6.12.3-1", "installed_size_bytes": 21_000 * 1024},
            {"package": "linux-image-6.12.9-amd64", "version": "6.12.9-1", "installed_size_bytes": 102_000 * 1024},
            {"package": "linux-image-6.12.10-amd64", "version": "6.12.10-1", "installed_size_bytes": 105_000 * 1024},
        ]
        with patch("deb_slim.analysis.detectors._query_kernel_packages", return_value=rows):
            res = detect_old_kernels(current_release="6.12.1-amd64")
        self.assertEqual(res.status, "OK")
        self.assertIn("linux-image-6.12.1-amd64", res.metadata["kept"])
        self.assertIn("linux-image-6.12.10-amd64", res.metadata["kept"])
        self.assertEqual(
            set(res.metadata["removable_packages"]),
            {"linux-image-6.12.9-amd64", "linux-image-6.12.3-amd64", "linux-headers-6.12.3-amd64"},
        )
        self.assertTrue(res.metadata["reboot_required"])

    def test_detect_duplicate_installers_requires_verified_install_and_age(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dl = Path(tmp) / "Downloads"
            dl.mkdir()
            opt_ok = Path(tmp) / "opt_vibe"
            opt_ok.mkdir()
            exe = opt_ok / "vibe"
            exe.write_bytes(b"bin")
            os.chmod(exe, 0o755)

            app_unverified = dl / "Copilot.AppImage"
            app_unverified.write_bytes(b"copilot" * 1024)
            app_verified = dl / "Vibe.AppImage"
            app_verified.write_bytes(b"vibe" * 1024)

            old_ts = time.time() - 100_000
            os.utime(app_unverified, (old_ts, old_ts))
            os.utime(app_verified, (old_ts, old_ts))

            dup_rules = [
                {
                    "id": "dup-unverified",
                    "target": str(app_unverified),
                    "protection_conditions": [f"target_installed_in_opt:{tmp}/missing_opt"],
                },
                {
                    "id": "dup-verified",
                    "target": str(app_verified),
                    "protection_conditions": [f"target_installed_in_opt:{opt_ok}"],
                },
            ]
            res = detect_duplicate_installers(dup_rules, min_age_seconds=3600)
            by_id = {f["rule_id"]: f for f in res.findings}
            self.assertFalse(by_id["dup-unverified"]["confirmed"])
            self.assertEqual(by_id["dup-unverified"]["status"], "UNVERIFIED_INSTALL")
            self.assertTrue(by_id["dup-verified"]["confirmed"])
            self.assertEqual(by_id["dup-verified"]["status"], "DUPLICATE_CONFIRMED")

    def test_detect_app_caches_warns_when_process_running(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "brave_cache"
            cache_dir.mkdir()
            (cache_dir / "data").write_bytes(b"Z" * 8192)
            res = detect_app_caches(
                [
                    {
                        "id": "cache-brave-http",
                        "target": str(cache_dir),
                        "protection_conditions": ["warn_if_process_running:brave"],
                    }
                ],
                running_procs={"brave-browser"},
            )
            self.assertEqual(len(res.findings), 1)
            self.assertTrue(res.findings[0]["process_running"])
            self.assertTrue(any("brave" in w.lower() for w in res.warnings))

    def test_detect_large_directories_never_auto_selects_neutral_or_protected(self) -> None:
        scan = {
            "directories": [
                {"path": "/home/alice/.config", "user": "alice", "size_bytes": 500_000_000},
                {"path": "/home/alice/.cache/uv", "user": "alice", "size_bytes": 400_000_000},
                {"path": "/home/alice/projects", "user": "alice", "size_bytes": 900_000_000},
            ]
        }
        res = detect_large_directories(
            scan,
            cleanable_patterns=["/home/*/.cache/uv"],
            min_size_bytes=250 * 1024 * 1024,
        )
        by_path = {f["path"]: f for f in res.findings}
        self.assertEqual(by_path["/home/alice/.config"]["classification"], "PROTÉGÉ")
        self.assertEqual(by_path["/home/alice/.cache/uv"]["classification"], "NETTOYABLE")
        self.assertEqual(by_path["/home/alice/projects"]["classification"], "NEUTRE")
        for f in res.findings:
            self.assertFalse(f["auto_selectable"])


class TestRecommendationEngine(unittest.TestCase):
    def test_recommendations_never_auto_executable_and_respect_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uv_dir = Path(tmp) / "uv"
            uv_dir.mkdir()
            (uv_dir / "pkg.whl").write_bytes(b"A" * 16384)
            vibe_hist = Path(tmp) / "vibehistory"
            vibe_hist.write_bytes(b"H" * 4096)

            rules = [
                RuleItem(
                    id="cache-uv",
                    category="caches_users",
                    action="dir",
                    target=str(uv_dir),
                    safe=True,
                    description="Cache uv",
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
                    justification="Historique conversations.",
                    consequences="Perte définitive.",
                ),
                RuleItem(
                    id="bad-config",
                    category="caches_users",
                    action="dir",
                    target="/home/alice/.config/gh",
                    safe=False,
                    description="Token GH",
                    reclaim_estimate="1 MiB",
                    risk=RISK_BLOCKED,
                    blocked_reason="Correspond au chemin protégé '~/.config/**'",
                    profiles=[],
                ),
                RuleItem(
                    id="gnome-minimal",
                    category="gnome_minimal",
                    action="gnome_minimal",
                    target="gnome",
                    safe=True,
                    description="GNOME minimal",
                    reclaim_estimate="2 GB",
                    risk=RISK_WARN,
                    profiles=[],
                    requires_explicit_opt_in=True,
                    requires_reboot=True,
                ),
            ]
            scan = {
                "directories": [
                    {"path": "/home/alice/big_repo", "user": "alice", "size_bytes": 600 * 1024 * 1024},
                    {"path": "/home/alice/.config", "user": "alice", "size_bytes": 200 * 1024 * 1024},
                ]
            }

            rep_prudent = build_recommendations(
                {"caches_users": {"targets": [{"pattern": str(uv_dir)}]}},
                profile=None,  # défaut = PRUDENT
                scan_result=scan,
                rules=rules,
                run_detectors=False,
                run_apt_simulations=False,
            )
            self.assertEqual(rep_prudent.profile, PROFILE_PRUDENT)
            self.assertFalse(rep_prudent.auto_execution_allowed)
            self.assertTrue(rep_prudent.read_only)

            by_id = {r.rule_id: r for r in rep_prudent.recommendations}
            self.assertTrue(by_id["cache-uv"].proposed)
            self.assertFalse(by_id["vibe-history"].proposed)
            self.assertFalse(by_id["bad-config"].proposed)
            self.assertFalse(by_id["gnome-minimal"].proposed)
            self.assertEqual(by_id["bad-config"].deduplicated_reclaimable_bytes, 0)
            for item in rep_prudent.recommendations:
                self.assertFalse(item.auto_executable)
                self.assertTrue(item.explanation)
                self.assertIn("Justification", explain_recommendation(item))

            # Les gros dossiers neutres sont placés dans manual_items, jamais proposés
            self.assertTrue(any(m["kind"] == "large_neutral_directory" for m in rep_prudent.manual_items))

            # En profil AVANCÉ, vibe-history devient proposé, mais JAMAIS bad-config ni gnome-minimal
            rep_adv = build_recommendations(
                {"caches_users": {"targets": [{"pattern": str(uv_dir)}]}},
                profile=PROFILE_ADVANCED,
                rules=rules,
                run_detectors=False,
                run_apt_simulations=False,
            )
            by_id_adv = {r.rule_id: r for r in rep_adv.recommendations}
            self.assertTrue(by_id_adv["vibe-history"].proposed)
            self.assertFalse(by_id_adv["bad-config"].proposed)
            self.assertFalse(by_id_adv["gnome-minimal"].proposed)

            # Comparaison des 3 profils présente et monotone
            comp = summarize_profiles(
                {"caches_users": {"targets": [{"pattern": str(uv_dir)}]}},
                rules=rules,
                run_detectors=False,
                run_apt_simulations=False,
            )
            self.assertLessEqual(
                comp[PROFILE_PRUDENT]["reclaimable_bytes"],
                comp[PROFILE_ADVANCED]["reclaimable_bytes"],
            )

    def test_broken_apt_diagnostic_freezes_apt_recommendations(self) -> None:
        diag = {
            "modules": [
                {
                    "module": "apt",
                    "checks": [
                        {
                            "id": "apt.broken_packages",
                            "incomplete": False,
                            "metrics": {"broken_count": 1, "packages": [{"name": "foo"}]},
                        },
                        {
                            "id": "apt.residual_configs",
                            "incomplete": False,
                            "metrics": {"count": 1, "packages": ["old-rc"]},
                        },
                    ],
                }
            ]
        }
        rules = [
            RuleItem(
                id="apt-7zip",
                category="apt",
                action="apt",
                target="7zip",
                safe=True,
                description="Archiveur",
                reclaim_estimate="5 MB",
                risk=RISK_WARN,
                profiles=[PROFILE_ADVANCED],
            )
        ]
        rep = build_recommendations(
            {},
            profile=PROFILE_ADVANCED,
            diagnostic_report=diag,
            rules=rules,
            run_detectors=False,
            run_apt_simulations=True,
        )
        item = rep.recommendations[0]
        self.assertFalse(item.proposed)
        self.assertEqual(item.risk, RISK_BLOCKED)
        self.assertEqual(item.deduplicated_reclaimable_bytes, 0)
        self.assertTrue(rep.has_unreliable_simulations)
        self.assertTrue(any(m["kind"] == "residual_config" for m in rep.manual_items))


if __name__ == "__main__":
    unittest.main()
