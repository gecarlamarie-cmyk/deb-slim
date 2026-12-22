"""Scanner disque multi-utilisateurs en Python pur avec fallback `ncdu -o`."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from .ncdu_parser import NcduNode, parse_ncdu_file


def format_bytes(num_bytes: int) -> str:
    """Formate une taille en octets en unités binaires lisibles (KiB, MiB, GiB)."""
    value = float(max(num_bytes, 0))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TiB"


def get_disk_usage(mount_point: str = "/") -> dict[str, Any]:
    """Retourne l'espace global (équivalent `df`) via `shutil.disk_usage()`."""
    usage = shutil.disk_usage(mount_point)
    used_percent = (usage.used / usage.total * 100.0) if usage.total else 0.0
    return {
        "mount_point": mount_point,
        "total_bytes": usage.total,
        "used_bytes": usage.used,
        "free_bytes": usage.free,
        "used_percent": round(used_percent, 1),
        "total_human": format_bytes(usage.total),
        "used_human": format_bytes(usage.used),
        "free_human": format_bytes(usage.free),
    }


def _compute_dir_size_fast(target: Path, follow_symlinks: bool = False) -> tuple[int, int, int]:
    """Calcule (taille_disque_octets, taille_apparente_octets, nb_fichiers) via os.walk."""
    disk_total = 0
    apparent_total = 0
    count = 0

    for root, dirs, files in os.walk(target, topdown=True, followlinks=follow_symlinks):
        # Ignorer les pseudo-systèmes virtuels si l'utilisateur scanne '/'
        if root == "/":
            dirs[:] = [d for d in dirs if d not in ("proc", "sys", "dev", "run")]
        for filename in files:
            fpath = os.path.join(root, filename)
            try:
                st = os.lstat(fpath)
            except OSError:
                continue
            apparent_total += st.st_size
            # st_blocks est en blocs de 512 octets sous Linux
            blocks = getattr(st, "st_blocks", 0)
            disk_total += blocks * 512 if blocks else st.st_size
            count += 1
    return disk_total, apparent_total, count


def _build_python_tree(root_path: Path, max_depth: int = 3, workers: int = 4) -> NcduNode:
    """Construit récursivement l'arbre des tailles en Python pur avec ThreadPoolExecutor."""
    if not root_path.exists():
        return NcduNode(
            name=root_path.name or str(root_path),
            path=str(root_path),
            size_bytes=0,
            apparent_bytes=0,
            is_dir=False,
            item_count=0,
            children=[],
        )

    if root_path.is_file() or root_path.is_symlink():
        try:
            st = os.lstat(root_path)
            blocks = getattr(st, "st_blocks", 0)
            dsize = blocks * 512 if blocks else st.st_size
            asize = st.st_size
        except OSError:
            dsize, asize = 0, 0
        return NcduNode(
            name=root_path.name or str(root_path),
            path=str(root_path),
            size_bytes=dsize,
            apparent_bytes=asize,
            is_dir=False,
            item_count=1,
            children=[],
        )

    if max_depth <= 0:
        dsize, asize, count = _compute_dir_size_fast(root_path)
        return NcduNode(
            name=root_path.name or str(root_path),
            path=str(root_path),
            size_bytes=dsize,
            apparent_bytes=asize,
            is_dir=True,
            item_count=count,
            children=[],
        )

    children_paths: list[Path] = []
    try:
        with os.scandir(root_path) as entries:
            for entry in entries:
                if root_path == Path("/") and entry.name in ("proc", "sys", "dev", "run"):
                    continue
                children_paths.append(Path(entry.path))
    except OSError:
        return NcduNode(
            name=root_path.name or str(root_path),
            path=str(root_path),
            size_bytes=0,
            apparent_bytes=0,
            is_dir=True,
            item_count=0,
            children=[],
        )

    children: list[NcduNode] = []
    if max_depth >= 2 and len(children_paths) > 1:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, 8))) as pool:
            futures = {
                pool.submit(_build_python_tree, child, max_depth - 1, max(1, workers // 2)): child
                for child in children_paths
            }
            for future in as_completed(futures):
                children.append(future.result())
    else:
        for child in children_paths:
            children.append(_build_python_tree(child, max_depth - 1, 1))

    children.sort(key=lambda node: node.size_bytes, reverse=True)
    return NcduNode(
        name=root_path.name or str(root_path),
        path=str(root_path),
        size_bytes=sum(c.size_bytes for c in children),
        apparent_bytes=sum(c.apparent_bytes for c in children),
        is_dir=True,
        item_count=sum(c.item_count for c in children),
        children=children,
    )


def scan_directory(
    target_path: str | Path = "/home",
    max_depth: int = 3,
    workers: int = 4,
    prefer_ncdu: bool = True,
) -> dict[str, Any]:
    """Scanne un dossier et retourne l'arbre hiérarchique + la méthode utilisée.

    Si `ncdu` est installé et `prefer_ncdu` vaut True, exécute `ncdu -o <tmp> <path>`
    et parse la sortie JSON. Sinon bascule sur le scanner Python pur multi-threadé.
    """
    resolved = Path(target_path)
    ncdu_bin = shutil.which("ncdu")

    if prefer_ncdu and ncdu_bin and resolved.is_dir():
        with tempfile.NamedTemporaryFile(suffix=".json", prefix="deb_slim_scan_", delete=False) as tmp:
            export_path = Path(tmp.name)
        try:
            proc = subprocess.run(
                [ncdu_bin, "-q", "-o", str(export_path), str(resolved)],
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            if proc.returncode == 0 and export_path.is_file() and export_path.stat().st_size > 0:
                tree = parse_ncdu_file(export_path)
                return {
                    "engine": "ncdu-json",
                    "root": str(resolved),
                    "tree": tree.to_dict(max_depth=max_depth),
                }
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        finally:
            export_path.unlink(missing_ok=True)

    tree = _build_python_tree(resolved, max_depth=max_depth, workers=workers)
    return {
        "engine": "python-threadpool",
        "root": str(resolved),
        "tree": tree.to_dict(max_depth=max_depth),
    }


def top_home_directories(home_root: str | Path = "/home", limit: int = 10) -> list[dict[str, Any]]:
    """Retourne les `limit` plus gros dossiers de premier/second niveau sous /home/*."""
    base = Path(home_root)
    if not base.is_dir():
        return []

    candidates: list[Path] = []
    for user_dir in sorted(base.iterdir()):
        if not user_dir.is_dir() or user_dir.is_symlink():
            continue
        for sub in user_dir.iterdir():
            if sub.is_dir() and not sub.is_symlink():
                candidates.append(sub)
        if (user_dir / ".cache").is_dir():
            for cache_sub in (user_dir / ".cache").iterdir():
                if cache_sub.is_dir() and not cache_sub.is_symlink():
                    candidates.append(cache_sub)

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        future_map = {pool.submit(_compute_dir_size_fast, path): path for path in candidates}
        for future in as_completed(future_map):
            path = future_map[future]
            dsize, asize, count = future.result()
            results.append(
                {
                    "path": str(path),
                    "user": path.relative_to(base).parts[0],
                    "size_bytes": dsize,
                    "apparent_bytes": asize,
                    "size_human": format_bytes(dsize),
                    "item_count": count,
                }
            )

    results.sort(key=lambda item: item["size_bytes"], reverse=True)
    return results[:limit]
