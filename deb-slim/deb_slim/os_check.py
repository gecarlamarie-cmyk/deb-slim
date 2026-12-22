"""Vérification stricte du système d'exploitation : Debian 13 (trixie) uniquement."""

from __future__ import annotations

from pathlib import Path


class UnsupportedOSError(RuntimeError):
    """Levée lorsque l'OS hôte n'est pas Debian 13 (trixie)."""


def is_debian_trixie(
    debian_version_path: str | Path = "/etc/debian_version",
    os_release_path: str | Path = "/etc/os-release",
) -> tuple[bool, str]:
    """Vérifie que /etc/debian_version contient '13' ou 'trixie'.

    Retourne un tuple (valide, détail_version).
    """
    version_file = Path(debian_version_path)
    if version_file.is_file():
        content = version_file.read_text(encoding="utf-8", errors="ignore").strip()
        lower = content.lower()
        if lower.startswith("13") or "13." in lower or "trixie" in lower:
            return True, content
        # Certaines images testing/sid renseignent trixie/sid dans debian_version
        if "trixie" in lower:
            return True, content
        detail = content or "inconnu"
    else:
        detail = f"{version_file} introuvable"

    release_file = Path(os_release_path)
    if release_file.is_file():
        rel_text = release_file.read_text(encoding="utf-8", errors="ignore").lower()
        if 'version_id="13"' in rel_text or "version_codename=trixie" in rel_text:
            return True, f"trixie (via {release_file})"

    return False, detail


def assert_debian_trixie(
    debian_version_path: str | Path = "/etc/debian_version",
    os_release_path: str | Path = "/etc/os-release",
) -> str:
    """Refuse le démarrage si le système n'est pas Debian 13 (trixie)."""
    ok, detail = is_debian_trixie(debian_version_path, os_release_path)
    if not ok:
        raise UnsupportedOSError(
            f"Système non supporté : '{detail}'. "
            "deb-slim cible EXCLUSIVEMENT Debian 13 (trixie) avec GNOME. "
            "Ubuntu, Debian 12 (bookworm) et les autres distributions sont refusés."
        )
    return detail
