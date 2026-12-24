"""Tests du détecteur de méta-paquets GNOME/KDE."""

from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from deb_slim.meta_detector import (
    META_PACKAGES,
    detect_meta_packages,
    detect_meta_packages_with_versions,
    get_blocked_apt_rules,
    get_meta_package_version,
    is_gnome_meta_present,
)


class TestMetaDetector(unittest.TestCase):
    def test_detect_meta_packages_with_gnome(self) -> None:
        """Mock dpkg-query pour simuler gnome installé."""
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="install ok installed",
            )
            result = detect_meta_packages()
            self.assertIn("gnome", result)
            self.assertEqual(len(result), len(META_PACKAGES))

    def test_detect_meta_packages_empty(self) -> None:
        """Aucun méta-paquet installé."""
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            result = detect_meta_packages()
            self.assertEqual(result, [])

    def test_detect_meta_packages_partial(self) -> None:
        """Seuls certains méta-paquets sont installés."""
        def side_effect(cmd, **kwargs):
            pkg = cmd[4]  # dpkg-query -W -f ${Status} <pkg>
            if pkg in ("gnome", "task-gnome-desktop"):
                return MagicMock(returncode=0, stdout="install ok installed")
            return MagicMock(returncode=1, stdout="")

        with patch("subprocess.run", side_effect=side_effect):
            result = detect_meta_packages()
            self.assertIn("gnome", result)
            self.assertIn("task-gnome-desktop", result)
            self.assertNotIn("gnome-core", result)
            self.assertEqual(len(result), 2)

    def test_get_meta_package_version(self) -> None:
        """Récupère la version d'un méta-paquet."""
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="1:48+2",
            )
            version = get_meta_package_version("gnome")
            self.assertEqual(version, "1:48+2")

    def test_get_meta_package_version_not_installed(self) -> None:
        """Retourne None pour un paquet non installé."""
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            version = get_meta_package_version("gnome")
            self.assertIsNone(version)

    def test_detect_meta_packages_with_versions(self) -> None:
        """Retourne la liste avec versions."""
        def side_effect(cmd, **kwargs):
            if "${Status}" in cmd:
                pkg = cmd[4]
                if pkg == "gnome":
                    return MagicMock(returncode=0, stdout="install ok installed")
                return MagicMock(returncode=1, stdout="")
            elif "${Version}" in cmd:
                return MagicMock(returncode=0, stdout="1:48+2")
            return MagicMock(returncode=1, stdout="")

        with patch("subprocess.run", side_effect=side_effect):
            result = detect_meta_packages_with_versions()
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["name"], "gnome")
            self.assertEqual(result[0]["version"], "1:48+2")

    def test_is_gnome_meta_present_true(self) -> None:
        """Détecte la présence d'un méta GNOME."""
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="install ok installed",
            )
            self.assertTrue(is_gnome_meta_present())

    def test_is_gnome_meta_present_false(self) -> None:
        """Détecte l'absence de méta GNOME (ex: KDE seulement)."""
        def side_effect(cmd, **kwargs):
            pkg = cmd[4]
            if pkg == "task-kde-desktop":
                return MagicMock(returncode=0, stdout="install ok installed")
            return MagicMock(returncode=1, stdout="")

        with patch("subprocess.run", side_effect=side_effect):
            self.assertFalse(is_gnome_meta_present())

    def test_get_blocked_apt_rules_with_gnome_meta(self) -> None:
        """Bloque les règles apt ciblées par le méta gnome."""
        apt_packages = ["evolution", "libreoffice-core", "sane-utils", "bash", "vim"]
        blocked = get_blocked_apt_rules(apt_packages, meta_packages=["gnome"])
        self.assertIn("evolution", blocked)
        self.assertIn("libreoffice-core", blocked)
        self.assertIn("sane-utils", blocked)
        self.assertNotIn("bash", blocked)
        self.assertNotIn("vim", blocked)
        self.assertEqual(blocked["evolution"], "gnome")

    def test_get_blocked_apt_rules_no_meta(self) -> None:
        """Aucune règle bloquée sans méta-paquet."""
        apt_packages = ["evolution", "libreoffice-core"]
        blocked = get_blocked_apt_rules(apt_packages, meta_packages=[])
        self.assertEqual(blocked, {})

    def test_get_blocked_apt_rules_auto_detect(self) -> None:
        """Détection automatique des méta-paquets."""
        with patch("subprocess.run") as mock_run:
            def side_effect(cmd, **kwargs):
                if cmd[4] == "gnome":
                    return MagicMock(returncode=0, stdout="install ok installed")
                return MagicMock(returncode=1, stdout="")
            mock_run.side_effect = side_effect

            blocked = get_blocked_apt_rules(["evolution", "bash"])
            self.assertIn("evolution", blocked)
            self.assertNotIn("bash", blocked)

    def test_get_blocked_apt_rules_prefix_matching(self) -> None:
        """Gère les motifs avec préfixe (liblouisutdml-*, etc.)."""
        apt_packages = ["liblouisutdml9", "libreoffice-uiconfig-en-us", "bash"]
        blocked = get_blocked_apt_rules(apt_packages, meta_packages=["gnome"])
        # liblouisutdml9 ne matche pas liblouisutdml- (pas de tiret)
        # libreoffice-uiconfig-en-us matche libreoffice- via le préfixe
        self.assertNotIn("liblouisutdml9", blocked)
        self.assertNotIn("bash", blocked)


if __name__ == "__main__":
    unittest.main()
