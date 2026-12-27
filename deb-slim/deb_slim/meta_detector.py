"""Détection des méta-paquets GNOME/KDE qui tirent des dépendances critiques.

Empêche deb-slim de proposer des règles qui cassent l'environnement graphique
en détectant les méta-paquets (`gnome`, `gnome-core`, `task-gnome-desktop`, etc.)
et en bloquant automatiquement les règles apt qui ciblent leurs dépendances.
"""

from __future__ import annotations

import subprocess

# Méta-paquets qui tirent des centaines de dépendances (
# evolution, libreoffice, sane, speech-dispatcher, orca, etc.)
META_PACKAGES: tuple[str, ...] = (
    "gnome",
    "gnome-core",
    "task-gnome-desktop",
    "task-desktop",
    "task-laptop",
    "task-kde-desktop",
    "task-xfce-desktop",
    "ubuntu-desktop",
    "kubuntu-desktop",
)

# Paquets qui ne doivent JAMAIS être supprimés même en mode GNOME minimal
GNOME_CRITICAL_PACKAGES: tuple[str, ...] = (
    "gnome-shell",
    "gdm3",
    "gdm",
    "nautilus",
    "gnome-control-center",
    "gnome-control-center-data",
    "nautilus-data",
    "xdg-desktop-portal-gnome",
    "gnome-session",
    "gnome-session-bin",
    "network-manager",
    "seahorse",
    "gnome-shell-common",
    "gnome-settings-daemon",
    "gnome-settings-daemon-common",
    "mutter",
    "libmutter-14-0",
    "libmutter-*",
)


def _is_package_installed(pkg: str) -> bool:
    """Vérifie si un paquet est installé via dpkg-query."""
    try:
        result = subprocess.run(
            ["dpkg-query", "-W", "-f", "${Status}", pkg],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and "install ok installed" in result.stdout


def detect_meta_packages() -> list[str]:
    """Retourne la liste des méta-paquets installés sur le système."""
    installed: list[str] = []
    for pkg in META_PACKAGES:
        if _is_package_installed(pkg):
            installed.append(pkg)
    return installed


def get_meta_package_version(pkg: str) -> str | None:
    """Retourne la version d'un méta-paquet installé, ou None s'il n'est pas installé."""
    try:
        result = subprocess.run(
            ["dpkg-query", "-W", "-f", "${Version}", pkg],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if result.returncode == 0 and result.stdout.strip():
        return result.stdout.strip()
    return None


def detect_meta_packages_with_versions() -> list[dict[str, str]]:
    """Retourne les méta-paquets installés avec leurs versions."""
    result: list[dict[str, str]] = []
    for pkg in META_PACKAGES:
        if _is_package_installed(pkg):
            version = get_meta_package_version(pkg) or "unknown"
            result.append({"name": pkg, "version": version})
    return result


def is_gnome_meta_present() -> bool:
    """Vérifie si au moins un méta-paquet GNOME est installé."""
    gnome_metas = {"gnome", "gnome-core", "task-gnome-desktop", "task-desktop"}
    return any(pkg in gnome_metas for pkg in detect_meta_packages())


def get_blocked_apt_rules(
    apt_package_names: list[str],
    meta_packages: list[str] | None = None,
) -> dict[str, str]:
    """Détermine quelles règles apt sont bloquées par la présence de méta-paquets.

   Retourne un dict {package_name: meta_package_responsible}.
    """
    if meta_packages is None:
        meta_packages = detect_meta_packages()
    if not meta_packages:
        return {}

    # Liste de paquets connus pour être tirés par les méta-paquets GNOME
    # (basée sur l'analyse des dépendances de task-gnome-desktop)
    gnome_dependent_packages = {
        "evolution", "evolution-common", "evolution-ews",
        "evolution-plugin-bogofilter", "evolution-plugin-pstimport",
        "evolution-plugins",
        "libreoffice-base-core", "libreoffice-calc", "libreoffice-common",
        "libreoffice-core", "libreoffice-draw", "libreoffice-gnome",
        "libreoffice-gtk3", "libreoffice-help-common", "libreoffice-help-en-us",
        "libreoffice-impress", "libreoffice-math", "libreoffice-writer",
        "libreoffice-style-colibre", "libreoffice-style-elementary",
        "rygel", "rygel-playbin", "rygel-tracker",
        "sane-utils", "sane-airscan", "libsane1", "libsane-common",
        "speech-dispatcher", "speech-dispatcher-audio-plugins",
        "speech-dispatcher-espeak-ng", "orca",
        "pocketsphinx-en-us", "libpocketsphinx3", "libsphinxbase3t64",
        "espeak-ng-data", "libflite1", "liblouis-data", "liblouis20",
        "ipp-usb", "mythes-en-us", "mythes-fr",
        "fonts-urw-base35", "fonts-droid-fallback", "fonts-dejavu-extra",
        "xfonts-base", "perl-tk", "ifrench-gut", "7zip", "ibus-data",
        "gnome-user-docs", "totem", "totem-common", "totem-plugins",
        "shotwell", "shotwell-common", "gnome-music", "gnome-sound-recorder",
        "gnome-snapshot", "gnome-software", "gnome-software-common",
        "gnome-software-plugin-deb", "gnome-software-plugin-fwupd",
        "gnome-tour", "gnome-weather", "gnome-maps", "gnome-contacts",
        "gnome-calendar", "gnome-clocks", "gnome-characters",
        "gnome-font-viewer", "gnome-logs", "gnome-sushi", "gnome-calculator",
        "gnome-browser-connector", "firefox-esr", "locales-all",
    }

    blocked: dict[str, str] = {}
    primary_meta = meta_packages[0] if meta_packages else "gnome"
    for pkg in apt_package_names:
        clean_pkg = pkg.split(":")[0].strip().lower()
        # Vérification par préfixe pour les paquets liblouisutdml-*, libreoffice-uiconfig-*
        for dependent in gnome_dependent_packages:
            if clean_pkg == dependent or clean_pkg.startswith(dependent + "-"):
                blocked[pkg] = primary_meta
                break
    return blocked
