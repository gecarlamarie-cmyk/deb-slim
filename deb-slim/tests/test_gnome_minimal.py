"""Tests du mode GNOME minimal et du blocage des règles apt par méta-paquets."""

from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from deb_slim.rules_engine import (
    RISK_BLOCKED,
    build_rules_list,
    compute_blocked_rules,
    get_gnome_minimal_config,
    simulate_gnome_minimal,
)


class TestGnomeMinimal(unittest.TestCase):
    def test_apt_rule_blocked_when_meta_present(self) -> None:
        """Règle apt:evolution bloquée si gnome est installé."""
        config = {
            "gnome_minimal": {"enabled": False},
            "apt_packages": {
                "packages": [
                    {"name": "evolution", "reason": "Mail client"},
                    {"name": "libreoffice-core", "reason": "Office suite"},
                    {"name": "bash", "reason": "Shell"},
                ]
            },
        }
        with patch("subprocess.run") as mock_run:
            def side_effect(cmd, **kwargs):
                if cmd[4] == "gnome":
                    return MagicMock(returncode=0, stdout="install ok installed")
                return MagicMock(returncode=1, stdout="")
            mock_run.side_effect = side_effect

            blocked = compute_blocked_rules(
                ["evolution", "libreoffice-core", "bash"],
                config,
            )

        self.assertIn("evolution", blocked)
        self.assertIn("libreoffice-core", blocked)
        self.assertNotIn("bash", blocked)

    def test_apt_rule_not_blocked_when_gnome_minimal_enabled(self) -> None:
        """Aucune règle bloquée si gnome_minimal.enabled = true."""
        config = {
            "gnome_minimal": {"enabled": True},
            "apt_packages": {"packages": [{"name": "evolution"}]},
        }
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0, stdout="install ok installed"
            )
            blocked = compute_blocked_rules(["evolution"], config)

        self.assertEqual(blocked, {})

    def test_apt_rule_not_blocked_when_no_meta(self) -> None:
        """Aucune règle bloquée sans méta-paquet installé."""
        config = {"gnome_minimal": {"enabled": False}}
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            blocked = compute_blocked_rules(["evolution"], config)

        self.assertEqual(blocked, {})

    def test_build_rules_list_marks_apt_blocked(self) -> None:
        """build_rules_list marque les règles apt comme BLOQUÉ."""
        config = {
            "gnome_minimal": {"enabled": False},
            "apt_packages": {
                "packages": [
                    {"name": "evolution", "reason": "Mail"},
                    {"name": "vim", "reason": "Editor"},
                ]
            },
        }
        with patch("subprocess.run") as mock_run:
            def side_effect(cmd, **kwargs):
                if cmd[4] == "gnome":
                    return MagicMock(returncode=0, stdout="install ok installed")
                return MagicMock(returncode=1, stdout="")
            mock_run.side_effect = side_effect

            rules = build_rules_list(config)

        by_id = {r.id: r for r in rules}
        self.assertEqual(by_id["apt-evolution"].risk, RISK_BLOCKED)
        self.assertFalse(by_id["apt-evolution"].safe)
        self.assertIn("méta-paquet", by_id["apt-evolution"].blocked_reason)
        # vim n'est pas une dépendance de méta et n'est pas protégé
        self.assertNotEqual(by_id["apt-vim"].risk, RISK_BLOCKED)

    def test_gnome_minimal_rule_added_when_enabled(self) -> None:
        """La règle gnome-minimal est ajoutée quand enabled=true."""
        config = {
            "gnome_minimal": {
                "enabled": True,
                "meta_packages": ["gnome", "gnome-core"],
                "preserve_always": ["gnome-shell", "gdm3"],
            }
        }
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            rules = build_rules_list(config)

        gnome_rules = [r for r in rules if r.action == "gnome_minimal"]
        self.assertEqual(len(gnome_rules), 1)
        self.assertEqual(gnome_rules[0].id, "gnome-minimal")
        self.assertIn("gnome", gnome_rules[0].extra["meta_packages"])

    def test_gnome_minimal_rule_not_added_when_disabled(self) -> None:
        """La règle gnome-minimal n'est PAS ajoutée quand enabled=false."""
        config = {"gnome_minimal": {"enabled": False}}
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            rules = build_rules_list(config)

        gnome_rules = [r for r in rules if r.action == "gnome_minimal"]
        self.assertEqual(len(gnome_rules), 0)

    def test_get_gnome_minimal_config_defaults(self) -> None:
        """Configuration par défaut de gnome_minimal."""
        config = {}
        cfg = get_gnome_minimal_config(config)
        self.assertFalse(cfg["enabled"])
        self.assertIn("gnome", cfg["meta_packages"])
        self.assertIn("gnome-shell", cfg["preserve_always"])
        self.assertTrue(cfg["requires_reboot"])

    def test_simulate_gnome_minimal_no_meta(self) -> None:
        """Simulation sans méta-paquet installé."""
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            result = simulate_gnome_minimal()

        self.assertTrue(result["safe"])
        self.assertFalse(result["blocked"])
        self.assertEqual(result["to_remove"], [])

    def test_simulate_gnome_minimal_preserves_shell(self) -> None:
        """gnome-shell ne doit JAMAIS apparaître dans la liste de suppression."""
        with patch("subprocess.run") as mock_run:
            # Simulation malicieuse qui tente de supprimer gnome-shell
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="Remv gnome\nRemv gnome-shell\nRemv evolution\n",
                stderr="",
            )
            result = simulate_gnome_minimal(
                meta_packages=["gnome"],
                preserve_always=["gnome-shell", "gdm3", "nautilus"],
            )

        self.assertFalse(result["safe"])
        self.assertTrue(result["blocked"])
        self.assertIn("gnome-shell", result["conflicts"])

    def test_simulate_gnome_minimal_safe(self) -> None:
        """Simulation sûre sans paquet critique."""
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="Remv gnome\nRemv evolution\nRemv libreoffice-core\n",
                stderr="",
            )
            result = simulate_gnome_minimal(
                meta_packages=["gnome"],
                preserve_always=["gnome-shell", "gdm3"],
            )

        self.assertTrue(result["safe"])
        self.assertFalse(result["blocked"])
        self.assertIn("evolution", result["to_remove"])
        self.assertNotIn("gnome-shell", result["to_remove"])

    def test_simulate_gnome_minimal_protected_meta(self) -> None:
        """Bloque si un méta-paquet est lui-même protégé."""
        with patch("subprocess.run") as mock_run:
            result = simulate_gnome_minimal(
                meta_packages=["gnome-shell"],  # gnome-shell est protégé !
                preserve_always=["gnome-shell"],
                protected_packages=["gnome-shell"],
            )

        self.assertFalse(result["safe"])
        self.assertTrue(result["blocked"])

    def test_simulate_gnome_minimal_fails_closed_on_apt_error(self) -> None:
        """Un code retour APT non nul bloque la simulation gnome_minimal."""
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=100,
                stdout="",
                stderr="E: Unable to correct problems",
            )
            result = simulate_gnome_minimal(
                meta_packages=["gnome"],
                preserve_always=["gnome-shell"],
            )

        self.assertFalse(result["safe"])
        self.assertTrue(result["blocked"])

    def test_simulate_gnome_minimal_blocks_purg_gnome_shell(self) -> None:
        """Détecte et bloque également une ligne Purg sur un paquet préservé."""
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="Remv gnome\nPurg gnome-shell\n",
                stderr="",
            )
            result = simulate_gnome_minimal(
                meta_packages=["gnome"],
                preserve_always=["gnome-shell"],
            )

        self.assertFalse(result["safe"])
        self.assertTrue(result["blocked"])
        self.assertIn("gnome-shell", result["conflicts"])


if __name__ == "__main__":
    unittest.main()
