"""Informations de version et empreinte SHA256 du fichier rules.yaml."""

from __future__ import annotations

import hashlib
from pathlib import Path

VERSION = "1.0.0"

DEFAULT_RULES_PATHS = (
    Path("/etc/deb-slim/rules.yaml"),
    Path(__file__).resolve().parent.parent / "rules" / "rules.yaml",
)


def resolve_rules_path(explicit_path: str | Path | None = None) -> Path:
    """Retourne le chemin actif du fichier rules.yaml."""
    if explicit_path is not None:
        return Path(explicit_path)
    for candidate in DEFAULT_RULES_PATHS:
        if candidate.is_file():
            return candidate
    return DEFAULT_RULES_PATHS[-1]


def rules_checksum(rules_path: str | Path | None = None) -> str:
    """Calcule le SHA256 (tronqué à 16 caractères si affichage court) du rules.yaml."""
    path = resolve_rules_path(rules_path)
    if not path.is_file():
        return "missing"
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return digest


def format_version_banner(rules_path: str | Path | None = None) -> str:
    """Chaîne affichée par `deb-slim --version`."""
    path = resolve_rules_path(rules_path)
    digest = rules_checksum(path)
    return f"deb-slim {VERSION} | rules: {path} | sha256: {digest}"
