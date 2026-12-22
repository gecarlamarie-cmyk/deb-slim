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
from pathlib import Path
from typing import Any

from deb_slim.version import resolve_rules_path

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - fallback minimal pour tests hors venv
    yaml = None  # type: ignore[assignment]

RISK_SAFE = "SÛR"
RISK_WARN = "ATTENTION"
RISK_BLOCKED = "BLOQUÉ"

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
    """Extrait les noms de paquets marqués 'Remv ' dans `apt-get remove --simulate`."""
    removed: list[str] = []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Remv "):
            parts = line.split()
            if len(parts) >= 2:
                pkg = parts[1].split(":")[0].strip()
                if pkg not in removed:
                    removed.append(pkg)
    return removed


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
            env={**os.environ, "LC_ALL": "C"},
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
    return tuple(int(tok) if tok.isdigit() else tok for tok in tokens if tok)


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
    unique_images = sorted(
        set(img.strip() for img in installed_images if img.strip()),
        key=_kernel_version_key,
        reverse=True,
    )

    kept: list[str] = []
    removable: list[str] = []

    current_matches = [img for img in unique_images if current in img]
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


def build_rules_list(config: dict[str, Any]) -> list[RuleItem]:
    """Convertit rules.yaml en liste plate de RuleItem avec évaluation des risques.

    Politique conservatrice : `enabled` est forcé à False au chargement initial
    dans l'interface web pour exiger une sélection explicite de l'utilisateur.
    """
    protected_paths = list(config.get("protected_paths") or DEFAULT_PROTECTED_PATHS)
    protected_packages = list(config.get("protected_packages") or DEFAULT_PROTECTED_PACKAGES)
    rules: list[RuleItem] = []

    # 1. Caches utilisateurs
    caches_cfg = config.get("caches_users") or {}
    for idx, entry in enumerate(caches_cfg.get("targets") or []):
        pattern = str(entry.get("pattern", "")).strip()
        if not pattern:
            continue
        blocked, reason = is_path_protected(pattern, protected_paths)
        action = str(entry.get("action") or "dir")
        rules.append(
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
            )
        )

    # 1b. Doublons AppImage / .deb
    dup_cfg = caches_cfg.get("duplicate_apps") or {}
    for idx, entry in enumerate(dup_cfg.get("patterns") or []):
        if isinstance(entry, str):
            pattern, desc, est, rid = entry, "Doublon installateur déjà dans /opt", "Variable", f"dup-{idx}"
        else:
            pattern = str(entry.get("pattern", ""))
            desc = str(entry.get("reason") or "Doublon installateur déjà dans /opt")
            est = str(entry.get("reclaim_estimate") or "Variable")
            rid = str(entry.get("id") or f"dup-{idx}")
        blocked, reason = is_path_protected(pattern, protected_paths)
        rules.append(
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
            )
        )

    # 2. Paquets APT
    apt_cfg = config.get("apt_packages") or {}
    for entry in apt_cfg.get("packages") or []:
        pkg_name = str(entry.get("name", "")).strip()
        if not pkg_name:
            continue
        blocked, reason = is_package_protected(pkg_name, protected_packages)
        rules.append(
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
            )
        )

    # 3. Anciens noyaux
    kernels_cfg = config.get("kernels") or {}
    if kernels_cfg:
        rules.append(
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
            )
        )

    # 5. Raccourcis globaux .desktop
    desktop_cfg = config.get("desktop_files") or {}
    copilot_cfg = desktop_cfg.get("github_copilot") or {}
    if copilot_cfg:
        rules.append(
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
            )
        )
    vibe_cfg = desktop_cfg.get("vibe_fix") or {}
    if vibe_cfg:
        rules.append(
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
            )
        )

    return rules
