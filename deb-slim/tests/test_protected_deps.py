"""Tests de détection de dépendances critiques GNOME et d'OS Debian 13 (trixie)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from deb_slim.os_check import UnsupportedOSError, assert_debian_trixie, is_debian_trixie
from deb_slim.rules_engine import (
    find_protected_conflicts_in_apt_simulation,
    is_package_protected,
    parse_apt_simulate_removals,
)


SIMULATED_APT_DANGEROUS = """Reading package lists...
Building dependency tree...
The following packages will be REMOVED:
  gnome-shell ibus-data nautilus
Remv gnome-shell [47.0-1]
Remv nautilus [47.0-1]
Remv ibus-data [1.5.31-1]
"""

SIMULATED_APT_SAFE = """Reading package lists...
The following packages will be REMOVED:
  mythes-en-us
Remv mythes-en-us [1:24.8.0-1]
"""


class TestProtectedDependencies(unittest.TestCase):
    def test_detects_protected_package_wildcards(self) -> None:
        for pkg in ("gnome-shell", "gdm3", "libwebkit2gtk-4.1-0", "libmozjs-128-0", "libllvm19"):
            blocked, _ = is_package_protected(pkg)
            self.assertTrue(blocked, f"Paquet critique non protégé : {pkg}")
        blocked, _ = is_package_protected("mythes-fr")
        self.assertFalse(blocked)

    def test_apt_simulate_flags_gnome_cascade(self) -> None:
        removed = parse_apt_simulate_removals(SIMULATED_APT_DANGEROUS)
        self.assertEqual(removed, ["gnome-shell", "nautilus", "ibus-data"])
        conflicts = find_protected_conflicts_in_apt_simulation(SIMULATED_APT_DANGEROUS)
        self.assertIn("gnome-shell", conflicts)
        self.assertIn("nautilus", conflicts)

    def test_apt_simulate_allows_safe_removal(self) -> None:
        conflicts = find_protected_conflicts_in_apt_simulation(SIMULATED_APT_SAFE)
        self.assertEqual(conflicts, [])

    def test_os_check_accepts_trixie_and_rejects_bookworm(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            deb_ver = Path(tmpdir) / "debian_version"
            os_rel = Path(tmpdir) / "os-release"

            deb_ver.write_text("13.0\n", encoding="utf-8")
            os_rel.write_text('VERSION_CODENAME=trixie\n', encoding="utf-8")
            ok, detail = is_debian_trixie(deb_ver, os_rel)
            self.assertTrue(ok)
            self.assertIn("13", detail)

            deb_ver.write_text("trixie/sid\n", encoding="utf-8")
            os_rel.write_text("", encoding="utf-8")
            self.assertTrue(is_debian_trixie(deb_ver, os_rel)[0])

            deb_ver.write_text("12.9\n", encoding="utf-8")
            os_rel.write_text('VERSION_ID="12"\nVERSION_CODENAME=bookworm\n', encoding="utf-8")
            self.assertFalse(is_debian_trixie(deb_ver, os_rel)[0])
            with self.assertRaises(UnsupportedOSError):
                assert_debian_trixie(deb_ver, os_rel)


if __name__ == "__main__":
    unittest.main()
