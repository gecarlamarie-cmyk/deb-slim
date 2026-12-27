"""Création et correction idempotentes des raccourcis .desktop globaux (GNOME)."""

from __future__ import annotations

import glob
import shutil
import subprocess
from pathlib import Path
from typing import Any


def validate_desktop_file(desktop_path: Path) -> tuple[bool, str]:
    """Lance desktop-file-validate si disponible et retourne (valide, sortie)."""
    validator = shutil.which("desktop-file-validate")
    if not validator:
        return True, "desktop-file-validate non installé (validation ignorée)"
    proc = subprocess.run(
        [validator, str(desktop_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    output = f"{proc.stdout}\n{proc.stderr}".strip()
    return proc.returncode == 0, output or "OK"


def ensure_github_copilot_desktop(cfg: dict[str, Any], dry_run: bool = True) -> dict[str, Any]:
    """Installe l'icône et le raccourci /usr/share/applications/github-copilot.desktop."""
    appimage = Path(cfg.get("appimage_path", "/opt/github-copilot/GitHub-Copilot-linux-x64.AppImage"))
    icon_src = Path(cfg.get("icon_source", "/opt/github-copilot/squashfs-root/GitHub Copilot.png"))
    icon_dst = Path(cfg.get("icon_dest", "/usr/share/pixmaps/github-copilot.png"))
    desktop_dst = Path(cfg.get("desktop_path", "/usr/share/applications/github-copilot.desktop"))
    content = str(
        cfg.get(
            "desktop_content",
            (
                "[Desktop Entry]\n"
                "Name=GitHub Copilot\n"
                "Comment=Assistant de développement GitHub\n"
                f"Exec={appimage}\n"
                "Icon=github-copilot\n"
                "Terminal=false\n"
                "Type=Application\n"
                "Categories=Development;\n"
                "StartupWMClass=github-copilot\n"
            ),
        )
    )

    if not appimage.is_file():
        return {
            "id": "desktop-github-copilot",
            "status": "ABSENT",
            "detail": f"AppImage non trouvé ({appimage}), raccourci non créé.",
        }

    if dry_run:
        return {
            "id": "desktop-github-copilot",
            "status": "SIMULÉ",
            "detail": f"Copierait l'icône vers {icon_dst} et écrirait {desktop_dst}",
        }

    if icon_src.is_file():
        icon_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(icon_src, icon_dst)

    desktop_dst.parent.mkdir(parents=True, exist_ok=True)
    desktop_dst.write_text(content, encoding="utf-8")
    desktop_dst.chmod(0o644)
    ok, validation_msg = validate_desktop_file(desktop_dst)
    return {
        "id": "desktop-github-copilot",
        "status": "APPLIQUÉ" if ok else "APPLIQUÉ_AVEC_WARNING",
        "detail": f"{desktop_dst} écrit ({validation_msg})",
    }


def fix_vibe_desktop_files(cfg: dict[str, Any], dry_run: bool = True) -> dict[str, Any]:
    """Corrige les .desktop Mistral Vibe avec double extension ou espace dans le nom."""
    patterns = cfg.get("search_patterns") or [
        "/usr/share/applications/*lechat*.desktop.desktop",
        "/usr/share/applications/*[Vv]ibe*.desktop.desktop",
        "/usr/share/applications/*[Vv]ibe* *.desktop",
    ]
    target_name = str(cfg.get("target_name") or "ai.mistral.lechat.desktop").strip()
    if (
        not target_name
        or "/" in target_name
        or "\\" in target_name
        or ".." in target_name
        or Path(target_name).name != target_name
    ):
        return {
            "id": "desktop-vibe-fix",
            "status": "ERREUR",
            "detail": f"Nom de fichier cible invalide : '{target_name}'.",
        }

    matched: list[Path] = []
    for pattern in patterns:
        for hit in glob.glob(str(pattern)):
            p = Path(hit)
            if p.is_file() and p not in matched:
                matched.append(p)

    if not matched:
        return {
            "id": "desktop-vibe-fix",
            "status": "OK",
            "detail": "Aucun .desktop Vibe mal nommé détecté.",
        }

    actions: list[str] = []
    conflicts: list[str] = []
    errors: list[str] = []
    normalized_target = target_name.lower().replace(" ", "-")

    planned: list[tuple[Path, Path]] = []
    dest_counts: dict[Path, int] = {}
    for src in matched:
        dest = src.parent / normalized_target
        if src == dest:
            continue
        planned.append((src, dest))
        dest_counts[dest] = dest_counts.get(dest, 0) + 1

    for src, dest in planned:
        if dest_counts[dest] > 1:
            conflicts.append(
                f"Collision ignorée : {src.name} → {dest.name} (plusieurs sources vers la même cible)"
            )
            continue
        if dest.exists() and dest != src:
            conflicts.append(f"Collision ignorée : {src.name} → {dest.name} (cible déjà présente)")
            continue
        if dry_run:
            actions.append(f"Renommerait {src.name} → {dest.name}")
        else:
            try:
                src.rename(dest)
                dest.chmod(0o644)
                ok, msg = validate_desktop_file(dest)
                actions.append(f"Renommé {src.name} → {dest.name} ({'OK' if ok else msg})")
            except OSError as exc:
                errors.append(f"Échec renommage {src.name} → {dest.name} : {exc}")

    details = actions + conflicts + errors
    if errors:
        status = "ERREUR"
    elif conflicts:
        status = "CONFLIT"
    else:
        status = "SIMULÉ" if dry_run else "APPLIQUÉ"

    return {
        "id": "desktop-vibe-fix",
        "status": status,
        "detail": "; ".join(details) if details else "Aucune modification requise.",
    }
