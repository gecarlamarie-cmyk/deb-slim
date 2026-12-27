"""Tests unitaires pour deb_slim.desktop_fixer (Copilot et Vibe)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deb_slim.desktop_fixer import ensure_github_copilot_desktop, fix_vibe_desktop_files


class TestDesktopFixer(unittest.TestCase):
    def test_copilot_desktop_absent_appimage(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            res = ensure_github_copilot_desktop(
                {"appimage_path": str(Path(tmpdir) / "missing.AppImage")},
                dry_run=False,
            )
        self.assertEqual(res["status"], "ABSENT")

    def test_copilot_desktop_creates_icon_and_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            appimage = base / "GitHub-Copilot-linux-x64.AppImage"
            appimage.write_bytes(b"bin")
            icon_src = base / "GitHub Copilot.png"
            icon_src.write_bytes(b"png")
            icon_dst = base / "pixmaps" / "github-copilot.png"
            desktop_dst = base / "applications" / "github-copilot.desktop"

            cfg = {
                "appimage_path": str(appimage),
                "icon_source": str(icon_src),
                "icon_dest": str(icon_dst),
                "desktop_path": str(desktop_dst),
                "desktop_content": "[Desktop Entry]\nName=GitHub Copilot\nType=Application\n",
            }
            with patch("deb_slim.desktop_fixer.validate_desktop_file", return_value=(True, "OK")):
                res = ensure_github_copilot_desktop(cfg, dry_run=False)

            self.assertEqual(res["status"], "APPLIQUÉ")
            self.assertTrue(icon_dst.is_file())
            self.assertTrue(desktop_dst.is_file())
            self.assertIn("Name=GitHub Copilot", desktop_dst.read_text(encoding="utf-8"))

    def test_copilot_desktop_dry_run_does_not_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            appimage = base / "GitHub-Copilot-linux-x64.AppImage"
            appimage.write_bytes(b"bin")
            desktop_dst = base / "github-copilot.desktop"

            res = ensure_github_copilot_desktop(
                {
                    "appimage_path": str(appimage),
                    "desktop_path": str(desktop_dst),
                },
                dry_run=True,
            )
            self.assertEqual(res["status"], "SIMULÉ")
            self.assertFalse(desktop_dst.exists())

    def test_fix_vibe_double_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            bad_file = base / "lechat.desktop.desktop"
            bad_file.write_text("[Desktop Entry]\nName=Vibe\n", encoding="utf-8")

            with patch("deb_slim.desktop_fixer.validate_desktop_file", return_value=(True, "OK")):
                res = fix_vibe_desktop_files(
                    {
                        "search_patterns": [str(base / "*lechat*.desktop.desktop")],
                        "target_name": "ai.mistral.lechat.desktop",
                    },
                    dry_run=False,
                )

            self.assertEqual(res["status"], "APPLIQUÉ")
            self.assertFalse(bad_file.exists())
            self.assertTrue((base / "ai.mistral.lechat.desktop").is_file())

    def test_fix_vibe_rejects_traversal_target_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            res = fix_vibe_desktop_files(
                {
                    "search_patterns": [str(base / "*.desktop.desktop")],
                    "target_name": "../evil.desktop",
                },
                dry_run=False,
            )
            self.assertEqual(res["status"], "ERREUR")

    def test_fix_vibe_detects_rename_collision(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            first = base / "a-lechat.desktop.desktop"
            second = base / "b-lechat.desktop.desktop"
            first.write_text("[Desktop Entry]\nName=Vibe1\n", encoding="utf-8")
            second.write_text("[Desktop Entry]\nName=Vibe2\n", encoding="utf-8")

            res = fix_vibe_desktop_files(
                {
                    "search_patterns": [str(base / "*lechat*.desktop.desktop")],
                    "target_name": "ai.mistral.lechat.desktop",
                },
                dry_run=False,
            )
            self.assertEqual(res["status"], "CONFLIT")
            self.assertTrue(first.exists())
            self.assertTrue(second.exists())


if __name__ == "__main__":
    unittest.main()
