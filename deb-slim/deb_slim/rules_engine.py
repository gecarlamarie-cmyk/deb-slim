"""Moteur de règles YAML et garde-fous de sécurité pour deb-slim.

Garantit que :
1. Aucun chemin protégé (~/.config, keyrings, pki, .ssh, .git-credentials, etc.)
   ne peut jamais être supprimé, même si une règle personnalisée le cible.
2. Aucun paquet protégé (gnome-shell, gdm3, nautilus, libc6, systemd, etc.)
   ne peut être supprimé directement ou en dépendance cascade.
3. Les anciens noyaux conservent toujours le noyau courant (uname -r)
   ainsi qu'au moins un noyau de secours récent.
"""

from __future__ import annotations

import fnmatch
import glob
import os
import platform
import re
import subprocess
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from deb_slim.meta_detector import (
    GNOME_CRITICAL_PACKAGES,
    META_PACKAGES,
    detect_meta_packages,
    get_blocked_apt_rules,
    is_gnome_meta_present,
)
from deb_slim.version import resolve_rules_path

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - fallback minimal pour tests hors venv
    yaml = None  # type: ignore[assignment]

RISK_SAFE = "SÛR"
RISK_WARN = "ATTENTION"
RISK_BLOCKED = "BLOQUÉ"

PROFILE_PRUDENT = "PRUDENT"
PROFILE_BALANCED = "ÉQUILIBRÉ"
PROFILE_ADVANCED = "AVANCÉ"
DEFAULT_PROFILE = PROFILE_PRUDENT
VALID_PROFILES: tuple[str, ...] = (PROFILE_PRUDENT, PROFILE_BALANCED, PROFILE_ADVANCED)


class CleaningProfile(str, Enum):
    """Profils cumulatifs de nettoyage définis en L3.1."""

    PRUDENT = PROFILE_PRUDENT
    EQUILIBRE = PROFILE_BALANCED
    AVANCE = PROFILE_ADVANCED


_PROFILE_ALIASES: dict[str, str] = {
    "prudent": PROFILE_PRUDENT,
    "equilibre": PROFILE_BALANCED,
    "équilibré": PROFILE_BALANCED,
    "equilibré": PROFILE_BALANCED,
    "balanced": PROFILE_BALANCED,
    "avance": PROFILE_ADVANCED,
    "avancé": PROFILE_ADVANCED,
    "advanced": PROFILE_ADVANCED,
}


def normalize_profile(profile: str | CleaningProfile | None) -> str:
    """Normalise un nom de profil (PRUDENT par défaut si None ou vide)."""
    if profile is None:
        return DEFAULT_PROFILE
    raw = profile.value if isinstance(profile, CleaningProfile) else str(profile).strip()
    if not raw:
        return DEFAULT_PROFILE
    resolved = _PROFILE_ALIASES.get(raw.lower())
    if resolved is None:
        raise ValueError(
            f"Profil inconnu : '{raw}'. Valeurs autorisées : {', '.join(VALID_PROFILES)}."
        )
    return resolved


_NON_DESTRUCTIVE_RULE_IDS: frozenset[str] = frozenset({
    "desktop-db",
    "desktop-github-copilot",
    "desktop-vibe-fix",
})

_CONSEQUENCE_SAFE_CACHE = (
    "Les données en cache seront reconstruites ou re-téléchargées automatiquement si nécessaire."
)
_CONSEQUENCE_BROWSER_CACHE = (
    "Les images et ressources web seront re-téléchargées à la prochaine visite ; "
    "les cookies, favoris et sessions dans ~/.config restent intacts."
)
_CONSEQUENCE_DEV_CACHE = (
    "Les paquets ou binaires devront être re-téléchargés lors de la prochaine exécution."
)
_CONSEQUENCE_APT_OPTIONAL = (
    "Supprime une fonctionnalité optionnelle (voir justification). "
    "Vérifiez la simulation APT et les paquets retirés par cascade avant validation."
)


def _p_all() -> list[str]:
    return [PROFILE_PRUDENT, PROFILE_BALANCED, PROFILE_ADVANCED]


def _p_bal() -> list[str]:
    return [PROFILE_BALANCED, PROFILE_ADVANCED]


def _p_adv() -> list[str]:
    return [PROFILE_ADVANCED]


# Métadonnées L3.1 par défaut pour les 52 règles connues de rules.yaml v1.
RULE_METADATA_DEFAULTS: dict[str, dict[str, Any]] = {
    # --- caches_users (15 règles) ---
    "cache-fontconfig": {
        "profiles": _p_all(),
        "consequences": _CONSEQUENCE_SAFE_CACHE,
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-thumbnails": {
        "profiles": _p_all(),
        "consequences": _CONSEQUENCE_SAFE_CACHE,
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-tracker3": {
        "profiles": _p_all(),
        "consequences": "L'index de recherche GNOME sera reconstruit progressivement en arrière-plan.",
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-pip": {
        "profiles": _p_all(),
        "consequences": _CONSEQUENCE_DEV_CACHE,
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-npm": {
        "profiles": _p_all(),
        "consequences": _CONSEQUENCE_DEV_CACHE,
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-uv": {
        "profiles": _p_all(),
        "consequences": _CONSEQUENCE_DEV_CACHE,
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-brave-http": {
        "profiles": _p_all(),
        "consequences": _CONSEQUENCE_BROWSER_CACHE,
        "protection_conditions": [
            "not_in_protected_paths",
            "no_symlink_escape",
            "warn_if_process_running:brave",
        ],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-mozilla": {
        "profiles": _p_all(),
        "consequences": _CONSEQUENCE_BROWSER_CACHE,
        "protection_conditions": [
            "not_in_protected_paths",
            "no_symlink_escape",
            "warn_if_process_running:firefox",
        ],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-copilot-sdk": {
        "profiles": _p_bal(),
        "consequences": _CONSEQUENCE_DEV_CACHE,
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-copilot-git": {
        "profiles": _p_bal(),
        "consequences": _CONSEQUENCE_DEV_CACHE,
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-copilot-desktop": {
        "profiles": _p_bal(),
        "consequences": _CONSEQUENCE_DEV_CACHE,
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "user-npm-global": {
        "profiles": _p_bal(),
        "consequences": "Vide le cache global ~/.npm ; les paquets devront être re-téléchargés si réinstallés.",
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "cache-playwright": {
        "profiles": _p_bal(),
        "risk_override": RISK_WARN,
        "consequences": "Navigateurs Playwright supprimés ; un re-téléchargement volumineux (~1 Go) sera nécessaire.",
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "user-trash": {
        "profiles": _p_bal(),
        "risk_override": RISK_WARN,
        "consequences": "Suppression définitive et irréversible des fichiers placés dans la corbeille.",
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    "vibe-history": {
        "profiles": _p_adv(),
        "risk_override": RISK_WARN,
        "consequences": "Perte définitive de l'historique des conversations Vibe (non régénérable).",
        "protection_conditions": ["not_in_protected_paths", "no_symlink_escape"],
        "requires_simulation": True,
        "detector_id": "cache_detector",
    },
    # --- duplicate_apps (6 règles) ---
    "dup-fr-copilot-appimage": {
        "profiles": _p_bal(),
        "consequences": "Supprime l'installateur AppImage téléchargé (uniquement si /opt/github-copilot/ est valide).",
        "protection_conditions": [
            "not_in_protected_paths",
            "no_symlink_escape",
            "target_installed_in_opt:/opt/github-copilot",
        ],
        "requires_simulation": True,
        "detector_id": "duplicate_detector",
    },
    "dup-fr-vibe-appimage": {
        "profiles": _p_bal(),
        "consequences": "Supprime l'installateur AppImage téléchargé (uniquement si /opt/Vibe/ est valide).",
        "protection_conditions": [
            "not_in_protected_paths",
            "no_symlink_escape",
            "target_installed_in_opt:/opt/Vibe",
        ],
        "requires_simulation": True,
        "detector_id": "duplicate_detector",
    },
    "dup-fr-vibe-deb": {
        "profiles": _p_bal(),
        "consequences": "Supprime le paquet .deb téléchargé (uniquement si déjà installé dans dpkg ou /opt/Vibe/).",
        "protection_conditions": [
            "not_in_protected_paths",
            "no_symlink_escape",
            "target_installed_deb_or_opt:/opt/Vibe",
        ],
        "requires_simulation": True,
        "detector_id": "duplicate_detector",
    },
    "dup-en-copilot-appimage": {
        "profiles": _p_bal(),
        "consequences": "Supprime l'installateur AppImage téléchargé (uniquement si /opt/github-copilot/ est valide).",
        "protection_conditions": [
            "not_in_protected_paths",
            "no_symlink_escape",
            "target_installed_in_opt:/opt/github-copilot",
        ],
        "requires_simulation": True,
        "detector_id": "duplicate_detector",
    },
    "dup-en-vibe-appimage": {
        "profiles": _p_bal(),
        "consequences": "Supprime l'installateur AppImage téléchargé (uniquement si /opt/Vibe/ est valide).",
        "protection_conditions": [
            "not_in_protected_paths",
            "no_symlink_escape",
            "target_installed_in_opt:/opt/Vibe",
        ],
        "requires_simulation": True,
        "detector_id": "duplicate_detector",
    },
    "dup-en-vibe-deb": {
        "profiles": _p_bal(),
        "consequences": "Supprime le paquet .deb téléchargé (uniquement si déjà installé dans dpkg ou /opt/Vibe/).",
        "protection_conditions": [
            "not_in_protected_paths",
            "no_symlink_escape",
            "target_installed_deb_or_opt:/opt/Vibe",
        ],
        "requires_simulation": True,
        "detector_id": "duplicate_detector",
    },
    # --- apt (22 règles) ---
    "apt-locales-all": {
        "profiles": _p_adv(),
        "consequences": "Remplace locales-all par locales ; requiert locales déjà installé ou un accès dépôt APT.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable", "locales_replacement_safe"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-ibus-data": {
        "profiles": _p_adv(),
        "consequences": "Retire les tables de saisie multilingues CJK/arabe.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-gnome-user-docs": {
        "profiles": _p_adv(),
        "consequences": "L'aide locale GNOME ne sera plus disponible hors ligne.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-pocketsphinx-en-us": {
        "profiles": _p_adv(),
        "consequences": "Retire le modèle de reconnaissance vocale anglais.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-orca": {
        "profiles": _p_adv(),
        "consequences": "Désinstalle le lecteur d'écran d'accessibilité Orca.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-speech-dispatcher": {
        "profiles": _p_adv(),
        "consequences": "Désinstalle le service de synthèse vocale d'accessibilité.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-espeak-ng-data": {
        "profiles": _p_adv(),
        "consequences": "Retire les données de voix eSpeak NG.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-libflite1": {
        "profiles": _p_adv(),
        "consequences": "Retire la bibliothèque de synthèse vocale Flite.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-liblouis-data": {
        "profiles": _p_adv(),
        "consequences": "Retire les tables de transcription braille.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-libsane1": {
        "profiles": _p_adv(),
        "consequences": "Désactive le support des scanners SANE.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-libsane-common": {
        "profiles": _p_adv(),
        "consequences": "Retire les fichiers communs des pilotes scanner SANE.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-ipp-usb": {
        "profiles": _p_adv(),
        "consequences": "Peut empêcher l'impression/numérisation USB IPP sans pilote dédié.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-samba-libs": {
        "profiles": _p_adv(),
        "consequences": "Désactive l'accès aux partages réseau Windows/SMB.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-mythes-en-us": {
        "profiles": _p_adv(),
        "consequences": "Retire le thésaurus anglais dans LibreOffice.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-mythes-fr": {
        "profiles": _p_adv(),
        "consequences": "Retire le thésaurus français dans LibreOffice.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-fonts-urw-base35": {
        "profiles": _p_adv(),
        "consequences": "Peut affecter le rendu de certains PDF et impressions PostScript.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-fonts-droid-fallback": {
        "profiles": _p_adv(),
        "consequences": "Certains glyphes internationaux peuvent s'afficher différemment.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-fonts-dejavu-extra": {
        "profiles": _p_adv(),
        "consequences": "Retire les variantes additionnelles de polices DejaVu.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-xfonts-base": {
        "profiles": _p_adv(),
        "consequences": "Retire les polices bitmap X11 héritées.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-perl-tk": {
        "profiles": _p_adv(),
        "consequences": "Retire le toolkit graphique Perl/Tk.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-ifrench-gut": {
        "profiles": _p_adv(),
        "consequences": "Retire l'ancien dictionnaire français ispell.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    "apt-7zip": {
        "profiles": _p_adv(),
        "consequences": "La commande 7z ne sera plus disponible (zip/tar restent présents).",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "apt_dependency_detector",
    },
    # --- gnome_minimal (1 règle optionnelle, opt-in manuel strict) ---
    "gnome-minimal": {
        "profiles": [],
        "consequences": (
            "Retire les méta-paquets GNOME et peut déclencher la suppression en cascade de nombreuses "
            "applications. Exige un snapshot et un redémarrage."
        ),
        "protection_conditions": ["preserve_gnome_critical_packages", "apt_simulation_reliable", "explicit_opt_in"],
        "requires_simulation": True,
        "requires_explicit_opt_in": True,
        "requires_reboot": True,
        "detector_id": "apt_dependency_detector",
    },
    # --- kernel (1 règle) ---
    "kernels-prune-old": {
        "profiles": _p_adv(),
        "consequences": (
            "Supprime les anciens noyaux au-delà du noyau actif et d'un noyau de secours. "
            "Les versions retirées ne seront plus sélectionnables dans GRUB."
        ),
        "protection_conditions": ["keep_running_kernel", "keep_one_backup_kernel", "apt_simulation_reliable"],
        "requires_simulation": True,
        "requires_reboot": False,
        "detector_id": "kernel_detector",
    },
    # --- post_cleanup.steps (5 règles) ---
    "apt-clean": {
        "profiles": _p_all(),
        "consequences": "Vide les archives .deb téléchargées ; elles seront re-téléchargées si réinstallées.",
        "protection_conditions": ["not_in_protected_paths"],
        "requires_simulation": True,
        "detector_id": "size_estimator",
    },
    "journal-vacuum": {
        "profiles": _p_all(),
        "consequences": "Les journaux systemd de plus de 7 jours ne seront plus consultables.",
        "protection_conditions": ["keep_recent_logs_7d"],
        "requires_simulation": True,
        "detector_id": "size_estimator",
    },
    "desktop-db": {
        "profiles": _p_all(),
        "risk_override": RISK_SAFE,
        "consequences": "Reconstruit uniquement l'index des raccourcis GNOME (opération idempotente non destructive).",
        "protection_conditions": [],
        "requires_simulation": False,
        "detector_id": None,
    },
    "apt-autoremove": {
        "profiles": _p_bal(),
        "consequences": "Supprime les dépendances automatiques devenues inutilisées. Vérifiez la liste nominative simulée.",
        "protection_conditions": ["no_protected_rdepends", "apt_simulation_reliable"],
        "requires_simulation": True,
        "detector_id": "orphan_detector",
    },
    "apt-lists": {
        "profiles": _p_adv(),
        "consequences": (
            "Impose un `apt update` ultérieur et dégrade temporairement la détection hors ligne "
            "des mises à jour en attente."
        ),
        "protection_conditions": ["not_in_protected_paths"],
        "requires_simulation": True,
        "detector_id": "size_estimator",
    },
    # --- desktop_files (2 utilitaires non-nettoyage) ---
    "desktop-github-copilot": {
        "profiles": [],
        "consequences": "Crée ou met à jour le fichier .desktop global GitHub Copilot (aucune suppression).",
        "protection_conditions": [],
        "requires_simulation": False,
        "detector_id": None,
    },
    "desktop-vibe-fix": {
        "profiles": [],
        "consequences": "Normalise le nom du raccourci Vibe/Le Chat dans /usr/share/applications.",
        "protection_conditions": [],
        "requires_simulation": False,
        "detector_id": None,
    },
}

DEFAULT_PROTECTED_PATHS: tuple[str, ...] = (
    "~/.config/**",
    "/home/*/.config/**",
    "~/.local/share/keyrings/**",
    "/home/*/.local/share/keyrings/**",
    "~/.local/share/pki/**",
    "/home/*/.local/share/pki/**",
    "~/.git-credentials",
    "/home/*/.git-credentials",
    "~/.ssh/**",
    "/home/*/.ssh/**",
    "~/.vibe/config.toml",
    "/home/*/.vibe/config.toml",
    "~/.config/gh/**",
    "/home/*/.config/gh/**",
    "~/.config/BraveSoftware/**",
    "/home/*/.config/BraveSoftware/**",
    "~/.config/vibe/**",
    "/home/*/.config/vibe/**",
)

DEFAULT_PROTECTED_PACKAGES: tuple[str, ...] = (
    "gnome-shell",
    "gdm3",
    "nautilus",
    "nautilus-data",
    "gnome-control-center-data",
    "xserver-xorg-core",
    "libc6",
    "systemd",
    "bash",
    "coreutils",
    "network-manager",
    "seahorse",
    "libwebkit2gtk*",
    "libmozjs*",
    "libllvm*",
    "libicu*",
    "mesa-libgallium",
)


@dataclass
class RuleItem:
    """Représentation normalisée d'une règle de nettoyage affichable et exécutable."""

    id: str
    category: str
    action: str  # file | dir | apt | desktop | journal | kernel | system
    target: str
    safe: bool
    description: str
    reclaim_estimate: str
    risk: str = RISK_SAFE
    enabled: bool = False  # CONSERVATEUR : décoché au premier lancement UI
    blocked_reason: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    # Extensions L3.1 / L3.2 (valeurs par défaut rétrocompatibles)
    profiles: list[str] = field(default_factory=list)
    justification: str = ""
    consequences: str = ""
    protection_conditions: list[str] = field(default_factory=list)
    requires_simulation: bool = True
    requires_explicit_opt_in: bool = False
    requires_reboot: bool = False
    detector_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_rules_config(rules_path: str | Path | None = None) -> dict[str, Any]:
    """Charge et valide le fichier rules.yaml."""
    path = resolve_rules_path(rules_path)
    if not path.is_file():
        raise FileNotFoundError(f"Fichier de règles introuvable : {path}")
    if yaml is None:
        raise RuntimeError(
            "PyYAML n'est pas installé. Exécutez `pip install -r requirements.txt`."
        )
    raw_text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        raise ValueError(f"Structure YAML invalide dans {path} (mapping attendu).")
    return data


def _normalize_glob_pattern(pattern: str) -> list[str]:
    """Étend `~` vers `/home/*` et le home courant pour couvrir tous les users."""
    expanded: list[str] = [pattern]
    if pattern.startswith("~/"):
        suffix = pattern[2:]
        expanded.append(f"/home/*/{suffix}")
        expanded.append(f"{Path.home()}/{suffix}")
        expanded.append(f"/root/{suffix}")
    return expanded


def is_path_protected(
    candidate_path: str,
    protected_patterns: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_PATHS,
) -> tuple[bool, str | None]:
    """Vérifie si un chemin ou glob menace un répertoire/fichier interdit."""
    normalized = candidate_path.replace("\\", "/").strip()
    variants = _normalize_glob_pattern(normalized)

    for raw_rule in protected_patterns:
        rule = raw_rule.replace("\\", "/").strip()
        for rule_variant in _normalize_glob_pattern(rule):
            base_rule = rule_variant.rstrip("/*")
            for variant in variants:
                # 1. Correspondance directe glob
                if fnmatch.fnmatch(variant, rule_variant):
                    return True, f"Correspond au chemin protégé '{raw_rule}'"
                # 2. Correspondance sous un préfixe protégé (ex: ~/.config/gh/hosts.yml)
                if variant.startswith(base_rule + "/") or variant == base_rule:
                    return True, f"Situé dans le chemin protégé '{raw_rule}'"
                # 3. Correspondance parent large (ex: /home/*/.config ou /home/*)
                clean_var = variant.rstrip("/*")
                if clean_var and base_rule.startswith(clean_var + "/"):
                    return True, f"Englobe le chemin protégé '{raw_rule}'"
    return False, None


def get_cleanable_patterns(config: dict[str, Any]) -> list[str]:
    """Retourne les motifs de caches et d'installateurs définis dans la configuration."""
    caches_cfg = config.get("caches_users") or {}
    patterns: list[str] = []
    for entry in caches_cfg.get("targets") or []:
        pattern = str(entry.get("pattern", "")).strip()
        if pattern:
            patterns.append(pattern)

    duplicates_cfg = caches_cfg.get("duplicate_apps") or {}
    for entry in duplicates_cfg.get("patterns") or []:
        pattern = entry if isinstance(entry, str) else entry.get("pattern", "")
        pattern = str(pattern).strip()
        if pattern:
            patterns.append(pattern)
    return patterns


def classify_path_status(
    path: str,
    protected_paths: list[str] | tuple[str, ...],
    cleanable_patterns: list[str] | tuple[str, ...],
) -> tuple[str, str]:
    """Classe un dossier en privilégiant toujours la protection sur le nettoyage."""
    normalized = path.replace("\\", "/").rstrip("/") or "/"
    protected, reason = is_path_protected(normalized, protected_paths)
    if not protected:
        # Une règle terminée par /** protège aussi le dossier racine visé.
        protected, reason = is_path_protected(
            f"{normalized}/.__deb_slim_status_probe__", protected_paths
        )
    if protected:
        return "PROTÉGÉ", reason or "Ce chemin est couvert par une protection."

    path_parts = [part for part in normalized.split("/") if part]
    for pattern in cleanable_patterns:
        normalized_pattern = pattern.replace("\\", "/").strip().rstrip("/")
        if not normalized_pattern:
            continue
        if fnmatch.fnmatch(normalized, normalized_pattern):
            return "NETTOYABLE", f"Correspond à une cible de nettoyage : '{pattern}'"

        ancestors = ["/" + "/".join(path_parts[:idx]) for idx in range(len(path_parts), 0, -1)]
        if any(fnmatch.fnmatch(ancestor, normalized_pattern) for ancestor in ancestors):
            return "NETTOYABLE", f"Descend d'une cible de nettoyage : '{pattern}'"

        pattern_parts = [part for part in normalized_pattern.split("/") if part]

        def matches_pattern_prefix(path_index: int, pattern_index: int) -> bool:
            if path_index == len(path_parts):
                return True
            if pattern_index == len(pattern_parts):
                return False
            segment = pattern_parts[pattern_index]
            if segment == "**":
                return any(
                    matches_pattern_prefix(path_index + consumed, pattern_index + 1)
                    for consumed in range(len(path_parts) - path_index + 1)
                )
            return fnmatch.fnmatchcase(path_parts[path_index], segment) and (
                matches_pattern_prefix(path_index + 1, pattern_index + 1)
            )

        if matches_pattern_prefix(0, 0):
            return (
                "NETTOYABLE",
                f"Contient une cible de nettoyage '{pattern}' ; seule cette cible est récupérable.",
            )

    return "NEUTRE", "Aucune règle de protection ou de nettoyage ne correspond à ce dossier."


def compute_blocked_rules(
    apt_rule_targets: list[str],
    config: dict[str, Any],
    meta_packages: list[str] | None = None,
) -> dict[str, str]:
    """Détermine quelles règles apt sont bloquées par la présence de méta-paquets.

    Une règle apt est bloquée si :
    - Au moins un méta-paquet GNOME/KDE est installé (detect_meta_packages)
    - ET gnome_minimal.enabled == false dans le config
    - ET la règle cible un paquet dépendant du méta-paquet

    Retourne {rule_target: meta_package_responsible}.
    """
    gnome_minimal_cfg = config.get("gnome_minimal") or {}
    gnome_minimal_enabled = bool(gnome_minimal_cfg.get("enabled", False))

    # Si gnome_minimal est activé, aucune règle n'est bloquée par les méta
    if gnome_minimal_enabled:
        return {}

    if meta_packages is None:
        meta_packages = detect_meta_packages()
    if not meta_packages:
        return {}

    return get_blocked_apt_rules(apt_rule_targets, meta_packages)


def get_gnome_minimal_config(config: dict[str, Any]) -> dict[str, Any]:
    """Extrait et normalise la configuration gnome_minimal depuis rules.yaml."""
    cfg = config.get("gnome_minimal") or {}
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "description": str(cfg.get("description", "")),
        "meta_packages": list(cfg.get("meta_packages") or [
            "gnome", "gnome-core", "task-gnome-desktop", "task-desktop",
        ]),
        "preserve_always": list(cfg.get("preserve_always") or list(GNOME_CRITICAL_PACKAGES)),
        "cascade_estimate": bool(cfg.get("cascade_estimate", True)),
        "requires_reboot": bool(cfg.get("requires_reboot", True)),
    }


def simulate_gnome_minimal(
    meta_packages: list[str] | None = None,
    preserve_always: list[str] | None = None,
    protected_packages: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_PACKAGES,
) -> dict[str, Any]:
    """Simule la suppression des méta-paquets GNOME avec apt-get remove --simulate.

    Vérifie qu'aucun paquet de preserve_always n'apparaît dans la simulation.
    Retourne un dict avec la liste des paquets à supprimer par cascade.
    """
    if meta_packages is None:
        meta_packages = detect_meta_packages()
    if not meta_packages:
        return {
            "safe": True,
            "blocked": False,
            "meta_packages": [],
            "to_remove": [],
            "conflicts": [],
            "reason": "Aucun méta-paquet détecté",
            "raw_output": "",
        }

    if preserve_always is None:
        preserve_always = list(GNOME_CRITICAL_PACKAGES)

    # Vérification préalable : les méta-paquets eux-mêmes ne doivent pas être protégés
    for meta in meta_packages:
        blocked, reason = is_package_protected(meta, protected_packages)
        if blocked:
            return {
                "safe": False,
                "blocked": True,
                "meta_packages": meta_packages,
                "to_remove": [],
                "conflicts": [meta],
                "reason": f"Méta-paquet protégé : {meta} ({reason})",
                "raw_output": "",
            }

    try:
        proc = subprocess.run(
            ["apt-get", "remove", "--simulate", *meta_packages],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env={**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"},
        )
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        return {
            "safe": False,
            "blocked": True,
            "meta_packages": meta_packages,
            "to_remove": [],
            "conflicts": [],
            "reason": f"Erreur simulation apt : {exc}",
            "raw_output": "",
        }

    output = f"{proc.stdout}\n{proc.stderr}".strip()
    if proc.returncode != 0:
        detail = proc.stderr.strip() or output or f"code retour {proc.returncode}"
        return {
            "safe": False,
            "blocked": True,
            "meta_packages": meta_packages,
            "to_remove": [],
            "conflicts": [],
            "reason": f"Échec simulation apt (code {proc.returncode}) : {detail}",
            "raw_output": output,
        }

    removed = parse_apt_simulate_removals(output)

    # Vérification critique : aucun paquet de preserve_always dans la liste
    conflicts: list[str] = []
    for pkg in removed:
        clean_pkg = pkg.split(":")[0].strip().lower()
        for preserve in preserve_always:
            if fnmatch.fnmatch(clean_pkg, preserve.lower()):
                conflicts.append(pkg)
                break
        # Également vérifier contre protected_packages
        blocked, _ = is_package_protected(pkg, protected_packages)
        if blocked and pkg not in conflicts:
            conflicts.append(pkg)

    if conflicts:
        return {
            "safe": False,
            "blocked": True,
            "meta_packages": meta_packages,
            "to_remove": removed,
            "conflicts": conflicts,
            "reason": f"La simulation menace des paquets critiques : {', '.join(conflicts)}",
            "raw_output": output,
        }

    return {
        "safe": True,
        "blocked": False,
        "meta_packages": meta_packages,
        "to_remove": removed,
        "conflicts": [],
        "reason": f"Simulation OK : {len(removed)} paquet(s) seraient retirés par cascade",
        "raw_output": output,
    }


def is_package_protected(
    package_name: str,
    protected_packages: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_PACKAGES,
) -> tuple[bool, str | None]:
    """Vérifie si un nom de paquet correspond à la liste d'interdiction stricte."""
    clean_pkg = package_name.split(":")[0].strip().lower()
    for protected in protected_packages:
        pat = protected.strip().lower()
        if fnmatch.fnmatch(clean_pkg, pat):
            return True, f"Paquet critique protégé ('{protected}')"
    return False, None


def parse_apt_simulate_removals(output: str) -> list[str]:
    """Extrait les noms de paquets marqués 'Remv ' ou 'Purg ' dans `apt-get --simulate`."""
    removed: list[str] = []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Remv ") or line.startswith("Purg "):
            parts = line.split()
            if len(parts) >= 2:
                pkg = parts[1].split(":")[0].strip()
                if pkg not in removed:
                    removed.append(pkg)
    return removed


_APT_SUMMARY_RE = re.compile(
    r"^(?P<upgraded>\d+)\s+upgraded,\s+"
    r"(?P<installed>\d+)\s+newly installed,\s+"
    r"(?P<removed>\d+)\s+to remove\s+and\s+"
    r"(?P<not_upgraded>\d+)\s+not upgraded\.",
    re.IGNORECASE,
)
_APT_ERROR_MARKERS: tuple[str, ...] = (
    "e:",
    "unmet dependencies",
    "broken packages",
    "unable to correct problems",
    "not going to be installed",
    "cannot be satisfied",
    "you have held broken packages",
    "failed to fetch",
)
_APT_DISK_FREED_RE = re.compile(
    r"after this operation,\s*([0-9.,]+)\s*([kmgt]?b)\s*(?:of\s+additional\s+)?disk space will be (freed|used)",
    re.IGNORECASE,
)


def _unit_bytes_decimal(value_str: str, unit: str) -> int:
    """Convertit une taille APT (B, kB, MB, GB, TB) en octets."""
    try:
        val = float(value_str.replace(",", "."))
    except ValueError:
        return 0
    scale = {
        "b": 1,
        "kb": 1000,
        "mb": 1000 ** 2,
        "gb": 1000 ** 3,
        "tb": 1000 ** 4,
    }.get(unit.lower(), 1)
    return int(round(val * scale))


def parse_apt_simulate_details(
    output: str,
    *,
    truncated: bool = False,
) -> dict[str, Any]:
    """Parse intégralement la sortie de `apt-get --simulate` (LC_ALL=C).

    Analyse :
    - `Remv`, `Purg` (suppressions / purges)
    - `Inst` (installations / mises à niveau)
    - `Conf` (configurations)
    - Ligne de résumé `X upgraded, Y newly installed, Z to remove and W not upgraded.`
    - Ligne d'espace libéré ou requis
    - Marqueurs d'erreur ou sortie tronquée / incomplète
    """
    removed: list[str] = []
    purged: list[str] = []
    installed_or_upgraded: list[str] = []
    configured: list[str] = []
    other_changes: list[str] = []
    issues: list[str] = []
    summary_counts: dict[str, int] | None = None
    disk_delta_bytes: int | None = None

    def _add_unique(target_list: list[str], pkg: str) -> None:
        if pkg and pkg not in target_list:
            target_list.append(pkg)

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()

        if any(marker in low for marker in _APT_ERROR_MARKERS) and (
            low.startswith("e:") or "unmet dependencies" in low or "broken packages" in low
            or "unable to correct" in low or "not going to be installed" in low
            or "cannot be satisfied" in low
        ):
            issues.append(line[:240])
            continue

        m_sum = _APT_SUMMARY_RE.match(line)
        if m_sum:
            summary_counts = {
                "upgraded": int(m_sum.group("upgraded")),
                "newly_installed": int(m_sum.group("installed")),
                "to_remove": int(m_sum.group("removed")),
                "not_upgraded": int(m_sum.group("not_upgraded")),
            }
            continue

        m_disk = _APT_DISK_FREED_RE.search(line)
        if m_disk:
            amount = _unit_bytes_decimal(m_disk.group(1), m_disk.group(2))
            direction = m_disk.group(3).lower()
            disk_delta_bytes = amount if direction == "freed" else -amount
            continue

        if line.startswith("Remv "):
            parts = line.split()
            if len(parts) >= 2:
                _add_unique(removed, parts[1].split(":")[0].strip())
        elif line.startswith("Purg "):
            parts = line.split()
            if len(parts) >= 2:
                _add_unique(purged, parts[1].split(":")[0].strip())
        elif line.startswith("Inst "):
            parts = line.split()
            if len(parts) >= 2:
                _add_unique(installed_or_upgraded, parts[1].split(":")[0].strip())
        elif line.startswith("Conf "):
            parts = line.split()
            if len(parts) >= 2:
                _add_unique(configured, parts[1].split(":")[0].strip())
        elif line.startswith("Del "):
            other_changes.append(line[:160])

    all_removals: list[str] = []
    for pkg in (*removed, *purged):
        _add_unique(all_removals, pkg)

    reliable = True
    if truncated:
        reliable = False
        issues.append("Sortie de simulation APT tronquée.")
    if not output.strip():
        reliable = False
        issues.append("Sortie de simulation APT vide.")
    if issues and any("E:" in msg or "broken" in msg.lower() or "unmet" in msg.lower() or "unable to correct" in msg.lower() or "tronquée" in msg.lower() or "vide" in msg.lower() for msg in issues):
        reliable = False

    has_action_lines = bool(all_removals or installed_or_upgraded or configured or other_changes)
    if summary_counts is not None:
        if summary_counts["to_remove"] != len(all_removals):
            reliable = False
            issues.append(
                f"Incohérence résumé APT : {summary_counts['to_remove']} suppression(s) annoncée(s), "
                f"{len(all_removals)} ligne(s) Remv/Purg analysée(s)."
            )
        expected_inst = summary_counts["upgraded"] + summary_counts["newly_installed"]
        if expected_inst != len(installed_or_upgraded):
            reliable = False
            issues.append(
                f"Incohérence résumé APT : {expected_inst} installation(s)/mise(s) à niveau annoncée(s), "
                f"{len(installed_or_upgraded)} ligne(s) Inst analysée(s)."
            )
    elif has_action_lines:
        # Des lignes de changement sans ligne de résumé APT traduisent une sortie incomplète.
        reliable = False
        issues.append("Sortie de simulation APT incomplète (ligne de résumé absente).")

    return {
        "removed": removed,
        "purged": purged,
        "all_removals": all_removals,
        "installed_or_upgraded": installed_or_upgraded,
        "configured": configured,
        "other_changes": other_changes,
        "summary_counts": summary_counts,
        "disk_delta_bytes": disk_delta_bytes,
        "reliable": reliable,
        "issues": issues,
    }


def find_protected_conflicts_in_apt_simulation(
    simulation_output: str,
    protected_packages: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_PACKAGES,
) -> list[str]:
    """Retourne les paquets protégés qui seraient supprimés selon apt-get --simulate."""
    conflicts: list[str] = []
    for pkg in parse_apt_simulate_removals(simulation_output):
        blocked, _ = is_package_protected(pkg, protected_packages)
        if blocked and pkg not in conflicts:
            conflicts.append(pkg)
    return conflicts


def analyze_apt_remove_simulation(
    package_name: str,
    protected_packages: list[str] | tuple[str, ...] = (*DEFAULT_PROTECTED_PACKAGES, *GNOME_CRITICAL_PACKAGES),
    *,
    allowed_installs: tuple[str, ...] | list[str] = (),
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Simule `apt-get remove --simulate <pkg>` avec analyse complète et fail-closed.

    Refuse explicitement toute opération dont :
    - la cible ou une suppression en cascade est protégée ;
    - la simulation échoue, expire, est tronquée ou est incomplète/incohérente ;
    - la simulation prévoit des installations/mises à niveau inattendues (hors `allowed_installs`).
    """
    clean_target = package_name.split(":")[0].strip().lower()
    allowed_inst_set = {p.split(":")[0].strip().lower() for p in allowed_installs if p.strip()}

    directly_blocked, reason = is_package_protected(package_name, protected_packages)
    if directly_blocked:
        return {
            "package": package_name,
            "status": "SKIPPED (protège GNOME)",
            "safe": False,
            "reliable": True,
            "removed": [package_name],
            "purged": [],
            "unexpected_removals": [],
            "unexpected_installs": [],
            "conflicts": [package_name],
            "disk_delta_bytes": 0,
            "issues": [reason or "Paquet protégé"],
            "reason": reason,
            "raw_output": "",
        }

    try:
        proc = subprocess.run(
            ["apt-get", "remove", "--simulate", package_name],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"},
        )
    except FileNotFoundError:
        return {
            "package": package_name,
            "status": "NON_DISPONIBLE",
            "safe": False,
            "reliable": False,
            "removed": [],
            "purged": [],
            "unexpected_removals": [],
            "unexpected_installs": [],
            "conflicts": [],
            "disk_delta_bytes": None,
            "issues": ["apt-get introuvable sur cet hôte"],
            "reason": "apt-get introuvable sur cet hôte",
            "raw_output": "",
        }
    except subprocess.SubprocessError as exc:
        return {
            "package": package_name,
            "status": "SIMULATION_INCOMPLETE",
            "safe": False,
            "reliable": False,
            "removed": [],
            "purged": [],
            "unexpected_removals": [],
            "unexpected_installs": [],
            "conflicts": [],
            "disk_delta_bytes": None,
            "issues": [str(exc)],
            "reason": f"Simulation APT interrompue : {exc}",
            "raw_output": "",
        }

    output = f"{proc.stdout}\n{proc.stderr}".strip()
    if proc.returncode != 0:
        detail = proc.stderr.strip() or output or f"code retour {proc.returncode}"
        return {
            "package": package_name,
            "status": "ERREUR_SIMULATION",
            "safe": False,
            "reliable": False,
            "removed": [],
            "purged": [],
            "unexpected_removals": [],
            "unexpected_installs": [],
            "conflicts": [],
            "disk_delta_bytes": None,
            "issues": [detail],
            "reason": f"Échec simulation apt (code {proc.returncode}) : {detail}",
            "raw_output": output,
        }

    details = parse_apt_simulate_details(output)
    all_removals = details["all_removals"]
    conflicts: list[str] = []
    for pkg in (*all_removals, *details["installed_or_upgraded"]):
        blocked, _ = is_package_protected(pkg, protected_packages)
        if blocked and pkg not in conflicts:
            conflicts.append(pkg)

    unexpected_removals = [
        pkg for pkg in all_removals if pkg.split(":")[0].strip().lower() != clean_target
    ]
    unexpected_installs = [
        pkg
        for pkg in details["installed_or_upgraded"]
        if pkg.split(":")[0].strip().lower() not in allowed_inst_set
    ]

    if not details["reliable"]:
        return {
            "package": package_name,
            "status": "SIMULATION_INCOMPLETE",
            "safe": False,
            "reliable": False,
            "removed": all_removals,
            "purged": details["purged"],
            "unexpected_removals": unexpected_removals,
            "unexpected_installs": unexpected_installs,
            "conflicts": conflicts,
            "disk_delta_bytes": None,
            "issues": list(details["issues"]),
            "reason": "Simulation APT incomplète ou non fiable : " + "; ".join(details["issues"]),
            "raw_output": output,
        }

    if conflicts:
        return {
            "package": package_name,
            "status": "SKIPPED (protège GNOME)",
            "safe": False,
            "reliable": True,
            "removed": all_removals,
            "purged": details["purged"],
            "unexpected_removals": unexpected_removals,
            "unexpected_installs": unexpected_installs,
            "conflicts": conflicts,
            "disk_delta_bytes": details["disk_delta_bytes"],
            "issues": [f"Paquet(s) protégé(s) menacé(s) : {', '.join(conflicts)}"],
            "reason": f"La simulation menace : {', '.join(conflicts)}",
            "raw_output": output,
        }

    if unexpected_installs:
        return {
            "package": package_name,
            "status": "CHANGEMENTS_INATTENDUS",
            "safe": False,
            "reliable": True,
            "removed": all_removals,
            "purged": details["purged"],
            "unexpected_removals": unexpected_removals,
            "unexpected_installs": unexpected_installs,
            "conflicts": [],
            "disk_delta_bytes": details["disk_delta_bytes"],
            "issues": [
                f"Installations/mises à niveau inattendues prévues par APT : {', '.join(unexpected_installs)}"
            ],
            "reason": (
                f"Simulation refusée : APT prévoit d'installer/modifier {', '.join(unexpected_installs)}"
            ),
            "raw_output": output,
        }

    if not all_removals:
        return {
            "package": package_name,
            "status": "ABSENT",
            "safe": True,
            "reliable": True,
            "removed": [],
            "purged": [],
            "unexpected_removals": [],
            "unexpected_installs": [],
            "conflicts": [],
            "disk_delta_bytes": 0,
            "issues": [],
            "reason": "Paquet non installé",
            "raw_output": output,
        }

    status = "OK_CASCADE" if unexpected_removals else "OK"
    reason_msg = (
        f"Suppression simulée avec cascade ({len(all_removals)} paquet(s), "
        f"dont {len(unexpected_removals)} supplémentaire(s) : {', '.join(unexpected_removals[:5])})"
        if unexpected_removals
        else f"Suppression simulée sans impact protégé ({len(all_removals)} paquet(s))"
    )
    return {
        "package": package_name,
        "status": status,
        "safe": True,
        "reliable": True,
        "removed": all_removals,
        "purged": details["purged"],
        "unexpected_removals": unexpected_removals,
        "unexpected_installs": [],
        "conflicts": [],
        "disk_delta_bytes": details["disk_delta_bytes"],
        "issues": (
            [f"Suppression en cascade : {', '.join(unexpected_removals)}"]
            if unexpected_removals
            else []
        ),
        "reason": reason_msg,
        "raw_output": output,
    }


def simulate_apt_remove(
    package_name: str,
    protected_packages: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_PACKAGES,
) -> dict[str, Any]:
    """Exécute `apt-get remove --simulate <pkg>` et contrôle les dépendances protégées."""
    directly_blocked, reason = is_package_protected(package_name, protected_packages)
    if directly_blocked:
        return {
            "package": package_name,
            "status": "SKIPPED (protège GNOME)",
            "safe": False,
            "removed": [package_name],
            "conflicts": [package_name],
            "reason": reason,
            "raw_output": "",
        }

    try:
        proc = subprocess.run(
            ["apt-get", "remove", "--simulate", package_name],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env={**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"},
        )
    except FileNotFoundError:
        return {
            "package": package_name,
            "status": "NON_DISPONIBLE",
            "safe": False,
            "removed": [],
            "conflicts": [],
            "reason": "apt-get introuvable sur cet hôte",
            "raw_output": "",
        }
    except subprocess.SubprocessError as exc:
        return {
            "package": package_name,
            "status": "ERREUR_SIMULATION",
            "safe": False,
            "removed": [],
            "conflicts": [],
            "reason": str(exc),
            "raw_output": "",
        }

    output = f"{proc.stdout}\n{proc.stderr}".strip()
    if proc.returncode != 0:
        detail = proc.stderr.strip() or output or f"code retour {proc.returncode}"
        return {
            "package": package_name,
            "status": "ERREUR_SIMULATION",
            "safe": False,
            "removed": [],
            "conflicts": [],
            "reason": f"Échec simulation apt (code {proc.returncode}) : {detail}",
            "raw_output": output,
        }

    removed = parse_apt_simulate_removals(output)
    conflicts = find_protected_conflicts_in_apt_simulation(output, protected_packages)
    if conflicts:
        return {
            "package": package_name,
            "status": "SKIPPED (protège GNOME)",
            "safe": False,
            "removed": removed,
            "conflicts": conflicts,
            "reason": f"La simulation menace : {', '.join(conflicts)}",
            "raw_output": output,
        }

    if not removed:
        return {
            "package": package_name,
            "status": "ABSENT",
            "safe": True,
            "removed": [],
            "conflicts": [],
            "reason": "Paquet non installé",
            "raw_output": output,
        }

    return {
        "package": package_name,
        "status": "OK",
        "safe": True,
        "removed": removed,
        "conflicts": [],
        "reason": f"Suppression simulée sans impact protégé ({len(removed)} paquet(s))",
        "raw_output": output,
    }


def _kernel_version_key(version: str) -> tuple[Any, ...]:
    """Clé de tri approximative pour ordonner les versions linux-image-*."""
    tokens = re.split(r"([0-9]+)", version)
    return tuple((0, int(tok)) if tok.isdigit() else (1, tok) for tok in tokens if tok)


def _extract_kernel_version(pkg_name: str) -> str:
    """Extrait la partie version d'un paquet linux-image-<ver>(-unsigned)?."""
    ver = pkg_name.strip()
    if ver.startswith("linux-image-"):
        ver = ver[len("linux-image-"):]
    if ver.endswith("-unsigned"):
        ver = ver[: -len("-unsigned")]
    return ver


def compare_debian_versions(ver_a: str, ver_b: str) -> int:
    """Compare deux versions Debian via `dpkg --compare-versions`, avec repli sûr.

    Retourne -1 si ver_a < ver_b, 0 si égales, 1 si ver_a > ver_b.
    """
    if ver_a == ver_b:
        return 0
    try:
        lt = subprocess.run(
            ["dpkg", "--compare-versions", ver_a, "lt", ver_b],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if lt.returncode == 0:
            return -1
        gt = subprocess.run(
            ["dpkg", "--compare-versions", ver_a, "gt", ver_b],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if gt.returncode == 0:
            return 1
        if lt.returncode == 1 and gt.returncode == 1:
            return 0
    except (FileNotFoundError, subprocess.SubprocessError):
        pass
    ka, kb = _kernel_version_key(ver_a), _kernel_version_key(ver_b)
    return -1 if ka < kb else (1 if ka > kb else 0)


def sort_kernel_packages_desc(packages: list[str]) -> list[str]:
    """Trie des paquets linux-image-* du plus récent au plus ancien."""
    from functools import cmp_to_key

    unique = list(dict.fromkeys(img.strip() for img in packages if img.strip()))
    return sorted(
        unique,
        key=cmp_to_key(
            lambda a, b: -compare_debian_versions(
                _extract_kernel_version(a), _extract_kernel_version(b)
            )
        ),
    )


def select_kernels_to_remove(
    installed_images: list[str],
    current_release: str | None = None,
    keep_current: bool = True,
    keep_one_backup: bool = True,
) -> dict[str, list[str]]:
    """Détermine quels paquets linux-image-* conserver et lesquels supprimer.

    Conserve toujours le noyau courant (uname -r) et le plus récent des autres.
    """
    current = current_release or platform.release()
    unique_images = sort_kernel_packages_desc(installed_images)

    kept: list[str] = []
    removable: list[str] = []

    current_pattern = re.compile(rf"^linux-image-{re.escape(current)}(?:-unsigned)?$")
    current_matches = [img for img in unique_images if current_pattern.match(img)]
    if keep_current:
        kept.extend(current_matches)

    others = [img for img in unique_images if img not in kept]
    if keep_one_backup and others:
        kept.append(others[0])
        removable = others[1:]
    else:
        removable = others

    # Filet de sécurité absolu : ne jamais laisser 0 noyau installé
    if not kept and unique_images:
        kept.append(unique_images[0])
        removable = unique_images[1:]

    return {"kept": kept, "removable": removable}


def list_installed_kernel_packages() -> list[str]:
    """Liste les paquets linux-image-* installés via dpkg -l."""
    try:
        proc = subprocess.run(
            ["dpkg", "-l", "linux-image-*"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return []

    packages: list[str] = []
    for line in proc.stdout.splitlines():
        if line.startswith("ii "):
            parts = line.split()
            if len(parts) >= 2 and re.match(r"^linux-image-[0-9]", parts[1]):
                packages.append(parts[1])
    return packages


def expand_rule_matches(pattern: str) -> list[str]:
    """Résout un motif glob en chemins réels existants (avec garde-fou)."""
    return sorted(glob.glob(pattern))


def _enrich_rule_item(
    rule: RuleItem,
    yaml_entry: dict[str, Any] | None = None,
) -> RuleItem:
    """Enrichit un RuleItem avec les métadonnées L3 (rétrocompatible YAML v1/v2)."""
    entry = yaml_entry if isinstance(yaml_entry, dict) else {}
    defaults = RULE_METADATA_DEFAULTS.get(rule.id)

    # Profils : YAML v2 prioritaire s'il est explicitement présent, sinon table L3.1,
    # sinon [] pour toute règle personnalisée inconnue (principe de précaution).
    if "profiles" in entry and isinstance(entry["profiles"], list):
        resolved_profiles: list[str] = []
        for raw_p in entry["profiles"]:
            try:
                norm_p = normalize_profile(str(raw_p))
            except ValueError:
                continue
            if norm_p not in resolved_profiles:
                resolved_profiles.append(norm_p)
    elif defaults is not None:
        resolved_profiles = list(defaults.get("profiles", []))
    else:
        resolved_profiles = []

    # Justification / conséquences
    justification = str(entry.get("justification") or rule.description or "").strip()
    if entry.get("consequences"):
        consequences = str(entry["consequences"]).strip()
    elif defaults is not None:
        consequences = str(defaults.get("consequences", "")).strip()
    else:
        consequences = "Règle personnalisée : vérifiez attentivement le rapport de simulation."

    # Conditions de protection
    if isinstance(entry.get("protection_conditions"), list):
        prot_conds = [str(c) for c in entry["protection_conditions"] if str(c).strip()]
    elif defaults is not None:
        prot_conds = list(defaults.get("protection_conditions", []))
    elif rule.action == "apt":
        prot_conds = ["no_protected_rdepends", "apt_simulation_reliable"]
    elif rule.action in ("file", "dir"):
        prot_conds = ["not_in_protected_paths", "no_symlink_escape"]
    else:
        prot_conds = []

    # Simulation obligatoire pour toute action destructive.
    if rule.id in _NON_DESTRUCTIVE_RULE_IDS:
        req_sim = bool(entry.get("requires_simulation", defaults.get("requires_simulation", False) if defaults else False))
    else:
        req_sim = True

    req_opt_in = bool(
        entry.get("requires_explicit_opt_in", defaults.get("requires_explicit_opt_in", False) if defaults else False)
    )
    if rule.id == "gnome-minimal":
        req_opt_in = True
        resolved_profiles = []

    req_reboot = bool(
        entry.get("requires_reboot", defaults.get("requires_reboot", False) if defaults else False)
    )
    detector_id = (
        str(entry["detector_id"])
        if entry.get("detector_id") is not None
        else (defaults.get("detector_id") if defaults else None)
    )

    # Ajustements de risque documentés en L3.1 (sans jamais débloquer une règle BLOQUÉ).
    if rule.risk != RISK_BLOCKED and defaults and "risk_override" in defaults:
        rule.risk = str(defaults["risk_override"])

    # Invariant absolu : une règle bloquée ou non sûre n'est jamais sélectionnable par profil.
    if rule.risk == RISK_BLOCKED or rule.blocked_reason or not rule.safe or req_opt_in:
        resolved_profiles = []

    rule.profiles = resolved_profiles
    rule.justification = justification
    rule.consequences = consequences
    rule.protection_conditions = prot_conds
    rule.requires_simulation = req_sim
    rule.requires_explicit_opt_in = req_opt_in
    rule.requires_reboot = req_reboot
    rule.detector_id = detector_id
    return rule


def _union_protections(
    defaults: tuple[str, ...],
    configured: Any,
) -> list[str]:
    """Fusionne les protections intégrées (immuables) avec celles du fichier YAML."""
    merged: list[str] = list(defaults)
    if isinstance(configured, (list, tuple)):
        for item in configured:
            text = str(item).strip()
            if text and text not in merged:
                merged.append(text)
    return merged


def build_rules_list(config: dict[str, Any]) -> list[RuleItem]:
    """Convertit rules.yaml en liste plate de RuleItem avec évaluation des risques.

    Politique conservatrice : `enabled` est forcé à False au chargement initial
    dans l'interface web pour exiger une sélection explicite de l'utilisateur.
    Les protections intégrées ne peuvent jamais être retirées par le YAML.
    """
    protected_paths = _union_protections(DEFAULT_PROTECTED_PATHS, config.get("protected_paths"))
    protected_packages = _union_protections(
        (*DEFAULT_PROTECTED_PACKAGES, *GNOME_CRITICAL_PACKAGES),
        config.get("protected_packages"),
    )
    rules: list[RuleItem] = []

    # 0. Mode GNOME minimal (doit s'exécuter EN PREMIER avant les autres règles apt)
    gnome_minimal_cfg = get_gnome_minimal_config(config)
    if gnome_minimal_cfg["enabled"]:
        detected_meta = detect_meta_packages()
        rules.append(
            _enrich_rule_item(
                RuleItem(
                    id="gnome-minimal",
                    category="gnome_minimal",
                    action="gnome_minimal",
                    target=", ".join(gnome_minimal_cfg["meta_packages"]),
                    safe=True,
                    description=gnome_minimal_cfg["description"],
                    reclaim_estimate="~2-3 GB (cascade)",
                    risk=RISK_WARN,
                    enabled=False,
                    extra={
                        "meta_packages": gnome_minimal_cfg["meta_packages"],
                        "preserve_always": gnome_minimal_cfg["preserve_always"],
                        "requires_reboot": gnome_minimal_cfg["requires_reboot"],
                        "detected_meta": detected_meta,
                    },
                ),
                config.get("gnome_minimal") if isinstance(config.get("gnome_minimal"), dict) else None,
            )
        )

    # 1. Caches utilisateurs
    caches_cfg = config.get("caches_users") or {}
    for idx, entry in enumerate(caches_cfg.get("targets") or []):
        pattern = str(entry.get("pattern", "")).strip()
        if not pattern:
            continue
        blocked, reason = is_path_protected(pattern, protected_paths)
        action = str(entry.get("action") or "dir")
        rules.append(
            _enrich_rule_item(
                RuleItem(
                    id=str(entry.get("id") or f"cache-{idx}"),
                    category="caches_users",
                    action=action,
                    target=pattern,
                    safe=not blocked and bool(entry.get("safe", True)),
                    description=str(entry.get("reason") or "Cache utilisateur"),
                    reclaim_estimate=str(entry.get("reclaim_estimate") or "Variable"),
                    risk=RISK_BLOCKED if blocked else RISK_SAFE,
                    enabled=False,
                    blocked_reason=reason,
                ),
                entry if isinstance(entry, dict) else None,
            )
        )

    # 1b. Doublons AppImage / .deb
    dup_cfg = caches_cfg.get("duplicate_apps") or {}
    for idx, entry in enumerate(dup_cfg.get("patterns") or []):
        if isinstance(entry, str):
            pattern, desc, est, rid, entry_dict = entry, "Doublon installateur déjà dans /opt", "Variable", f"dup-{idx}", None
        else:
            pattern = str(entry.get("pattern", ""))
            desc = str(entry.get("reason") or "Doublon installateur déjà dans /opt")
            est = str(entry.get("reclaim_estimate") or "Variable")
            rid = str(entry.get("id") or f"dup-{idx}")
            entry_dict = entry
        blocked, reason = is_path_protected(pattern, protected_paths)
        rules.append(
            _enrich_rule_item(
                RuleItem(
                    id=rid,
                    category="duplicate_apps",
                    action="file",
                    target=pattern,
                    safe=not blocked,
                    description=desc,
                    reclaim_estimate=est,
                    risk=RISK_BLOCKED if blocked else RISK_WARN,
                    enabled=False,
                    blocked_reason=reason,
                ),
                entry_dict,
            )
        )

    # 2. Paquets APT
    apt_cfg = config.get("apt_packages") or {}
    apt_entries = apt_cfg.get("packages") or []
    apt_targets = [str(e.get("name", "")).strip() for e in apt_entries if e.get("name")]
    meta_blocked = compute_blocked_rules(apt_targets, config)
    for entry in apt_entries:
        pkg_name = str(entry.get("name", "")).strip()
        if not pkg_name:
            continue
        blocked, reason = is_package_protected(pkg_name, protected_packages)
        # Blocage supplémentaire : dépendance d'un méta-paquet détecté
        meta_blocked_by = meta_blocked.get(pkg_name)
        if meta_blocked_by and not blocked:
            blocked = True
            reason = (
                f"Dépendance du méta-paquet '{meta_blocked_by}' détecté. "
                f"Activez le mode 'GNOME minimal' pour débloquer."
            )
        rules.append(
            _enrich_rule_item(
                RuleItem(
                    id=f"apt-{pkg_name}",
                    category="apt",
                    action="apt",
                    target=pkg_name,
                    safe=not blocked,
                    description=str(entry.get("reason") or f"Suppression du paquet {pkg_name}"),
                    reclaim_estimate=str(entry.get("reclaim_estimate") or "Variable"),
                    risk=RISK_BLOCKED if blocked else RISK_WARN,
                    enabled=False,
                    blocked_reason=reason,
                    extra={"replace_with": entry.get("replace_with")} if entry.get("replace_with") else {},
                ),
                entry if isinstance(entry, dict) else None,
            )
        )

    # 3. Anciens noyaux
    kernels_cfg = config.get("kernels") or {}
    if kernels_cfg:
        rules.append(
            _enrich_rule_item(
                RuleItem(
                    id="kernels-prune-old",
                    category="kernel",
                    action="kernel",
                    target="linux-image-* (hors courant + 1 secours)",
                    safe=True,
                    description=str(
                        kernels_cfg.get("description")
                        or "Supprime les anciens noyaux en conservant uname -r et 1 secours."
                    ).strip(),
                    reclaim_estimate="650 MB",
                    risk=RISK_WARN,
                    enabled=False,
                    extra={
                        "keep_current": bool(kernels_cfg.get("keep_current", True)),
                        "keep_one_backup": bool(kernels_cfg.get("keep_one_backup", True)),
                    },
                ),
                kernels_cfg if isinstance(kernels_cfg, dict) else None,
            )
        )

    # 4. Post-traitement global
    post_cfg = config.get("post_cleanup") or {}
    for idx, step in enumerate(post_cfg.get("steps") or []):
        cmd = str(step.get("command", "")).strip()
        if not cmd:
            continue
        action = "journal" if "journalctl" in cmd else "system"
        rules.append(
            _enrich_rule_item(
                RuleItem(
                    id=str(step.get("id") or f"system-{idx}"),
                    category="system",
                    action=action,
                    target=cmd,
                    safe=True,
                    description=str(step.get("reason") or cmd),
                    reclaim_estimate=str(step.get("reclaim_estimate") or "Variable"),
                    risk=RISK_SAFE if action == "journal" or "apt-get clean" in cmd else RISK_WARN,
                    enabled=False,
                ),
                step if isinstance(step, dict) else None,
            )
        )

    # 5. Raccourcis globaux .desktop
    desktop_cfg = config.get("desktop_files") or {}
    copilot_cfg = desktop_cfg.get("github_copilot") or {}
    if copilot_cfg:
        rules.append(
            _enrich_rule_item(
                RuleItem(
                    id="desktop-github-copilot",
                    category="desktop",
                    action="desktop",
                    target=str(copilot_cfg.get("desktop_path") or "/usr/share/applications/github-copilot.desktop"),
                    safe=True,
                    description="Créer / normaliser l'icône et le raccourci global GitHub Copilot",
                    reclaim_estimate="0 MB",
                    risk=RISK_SAFE,
                    enabled=False,
                    extra=copilot_cfg,
                ),
                copilot_cfg if isinstance(copilot_cfg, dict) else None,
            )
        )
    vibe_cfg = desktop_cfg.get("vibe_fix") or {}
    if vibe_cfg:
        rules.append(
            _enrich_rule_item(
                RuleItem(
                    id="desktop-vibe-fix",
                    category="desktop",
                    action="desktop",
                    target=str(vibe_cfg.get("target_name") or "ai.mistral.lechat.desktop"),
                    safe=True,
                    description="Corriger les .desktop Vibe (.desktop.desktop ou espaces dans le nom)",
                    reclaim_estimate="0 MB",
                    risk=RISK_SAFE,
                    enabled=False,
                    extra=vibe_cfg,
                ),
                vibe_cfg if isinstance(vibe_cfg, dict) else None,
            )
        )

    return rules
