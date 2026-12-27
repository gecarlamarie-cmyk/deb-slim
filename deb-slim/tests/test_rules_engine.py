"""Tests du moteur de règles, du garde-fou chemins protégés et des noyaux."""

from __future__ import annotations

import unittest

from deb_slim.rules_engine import (
    RISK_BLOCKED,
    RISK_SAFE,
    build_rules_list,
    classify_path_status,
    get_cleanable_patterns,
    is_path_protected,
    select_kernels_to_remove,
)


class TestRulesEngine(unittest.TestCase):
    def test_protected_paths_block_sensitive_targets(self) -> None:
        blocked_samples = [
            "~/.config/gh/hosts.yml",
            "/home/alice/.config/BraveSoftware/Default/Cookies",
            "/home/bob/.local/share/keyrings/login.keyring",
            "/home/alice/.ssh/id_ed25519",
            "/home/alice/.git-credentials",
            "/home/alice/.vibe/config.toml",
            "/home/*/.config/**",
        ]
        for candidate in blocked_samples:
            is_prot, reason = is_path_protected(candidate)
            self.assertTrue(is_prot, f"Devrait être bloqué : {candidate}")
            self.assertIsNotNone(reason)

    def test_cache_paths_remain_allowed(self) -> None:
        allowed_samples = [
            "/home/*/.cache/uv",
            "/home/*/.cache/BraveSoftware",
            "/home/*/.cache/ms-playwright",
            "/home/*/.vibe/vibehistory",
            "/home/*/.local/share/Trash/*",
        ]
        for candidate in allowed_samples:
            is_prot, _ = is_path_protected(candidate)
            self.assertFalse(is_prot, f"Ne devrait pas être bloqué : {candidate}")

    def test_dashboard_classifies_protected_cleanable_and_neutral_paths(self) -> None:
        config = {
            "caches_users": {
            "targets": [
                {"pattern": "/home/*/.cache/uv"},
                {"pattern": "/home/*/.npm"},
            ],
            "duplicate_apps": {
                "patterns": [{"pattern": "/home/*/Downloads/*.AppImage"}]
            },
            }
        }
        cleanable = get_cleanable_patterns(config)
        self.assertIn("/home/*/Downloads/*.AppImage", cleanable)
        protected = ["/home/*/.config/**"]

        status, reason = classify_path_status(
            "/home/alice/.config", protected, cleanable + ["/home/*/.config"]
        )
        self.assertEqual(status, "PROTÉGÉ")
        self.assertIn(".config", reason)

        self.assertEqual(
            classify_path_status("/home/alice/.cache/uv", protected, cleanable)[0],
            "NETTOYABLE",
        )
        self.assertEqual(
            classify_path_status("/home/alice/.npm", protected, cleanable)[0],
            "NETTOYABLE",
        )
        self.assertEqual(
            classify_path_status("/home/alice/.cache", protected, cleanable)[0],
            "NETTOYABLE",
        )
        for path in ("/home/alice/vibe", "/home/alice/squashfs-root"):
            self.assertEqual(classify_path_status(path, protected, cleanable)[0], "NEUTRE")

    def test_build_rules_list_is_conservative_and_marks_blocked(self) -> None:
        cfg = {
            "caches_users": {
                "enabled": True,  # Même si True dans YAML, l'UI démarre décochée
                "targets": [
                    {"id": "ok-uv", "pattern": "/home/*/.cache/uv", "reason": "uv cache"},
                    {"id": "bad-gh", "pattern": "/home/*/.config/gh/hosts.yml", "reason": "token"},
                ],
            }
        }
        rules = build_rules_list(cfg)
        by_id = {r.id: r for r in rules}
        self.assertFalse(by_id["ok-uv"].enabled)
        self.assertEqual(by_id["ok-uv"].risk, RISK_SAFE)
        self.assertEqual(by_id["bad-gh"].risk, RISK_BLOCKED)
        self.assertFalse(by_id["bad-gh"].safe)

    def test_kernel_retention_keeps_current_and_one_backup(self) -> None:
        installed = [
            "linux-image-6.12.1-amd64",
            "linux-image-6.12.5-amd64",
            "linux-image-6.12.8-amd64",
            "linux-image-6.12.10-amd64",
        ]
        plan = select_kernels_to_remove(
            installed,
            current_release="6.12.5-amd64",
            keep_current=True,
            keep_one_backup=True,
        )
        self.assertIn("linux-image-6.12.5-amd64", plan["kept"])
        self.assertIn("linux-image-6.12.10-amd64", plan["kept"])
        self.assertEqual(
            set(plan["removable"]),
            {"linux-image-6.12.8-amd64", "linux-image-6.12.1-amd64"},
        )

    def test_parse_apt_simulate_removals_includes_purg(self) -> None:
        from deb_slim.rules_engine import parse_apt_simulate_removals

        output = (
            "Remv evolution [3.54-1]\n"
            "Purg gnome-shell [48.1-1]\n"
            "Inst foo [1.0]\n"
        )
        self.assertEqual(parse_apt_simulate_removals(output), ["evolution", "gnome-shell"])

    def test_simulate_apt_remove_fails_closed_on_nonzero_exit(self) -> None:
        from unittest.mock import MagicMock, patch
        from deb_slim.rules_engine import simulate_apt_remove

        with patch(
            "subprocess.run",
            return_value=MagicMock(returncode=100, stdout="", stderr="E: Broken packages"),
        ):
            res = simulate_apt_remove("evolution", protected_packages=["gnome-shell"])

        self.assertFalse(res["safe"])
        self.assertEqual(res["status"], "ERREUR_SIMULATION")
        self.assertIn("Broken packages", res["reason"])

    def test_kernel_retention_exact_match_avoids_substring_collision(self) -> None:
        installed = [
            "linux-image-6.12.1-amd64",
            "linux-image-6.12.10-amd64",
            "linux-image-6.12.11-amd64",
        ]
        plan = select_kernels_to_remove(
            installed,
            current_release="6.12.1-amd64",
            keep_current=True,
            keep_one_backup=True,
        )
        self.assertIn("linux-image-6.12.1-amd64", plan["kept"])
        self.assertIn("linux-image-6.12.11-amd64", plan["kept"])
        self.assertEqual(plan["removable"], ["linux-image-6.12.10-amd64"])


if __name__ == "__main__":
    unittest.main()
