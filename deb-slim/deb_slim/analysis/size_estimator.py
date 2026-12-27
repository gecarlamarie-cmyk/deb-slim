"""Estimation honnête de l'espace réellement récupérable avec déduplication d'inodes.

Principes stricts :
- Distingue TOUJOURS la taille apparente (`st_size`), l'espace disque alloué
  (`st_blocks * 512`) et l'espace réellement récupérable.
- Déduplique les liens durs et chemins qui se chevauchent via `(st_dev, st_ino)`.
- Ne traverse jamais les liens symboliques (`followlinks=False`).
- Marque explicitement `UNKNOWN` ou `STATIC` en cas d'échec ou de timeout
  (ne masque jamais une erreur par un `0 B EXACT` artificiel).
"""

from __future__ import annotations

import glob
import os
import re
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

from deb_slim.analysis.models import (
    EstimationConfidence,
    EstimationDetail,
    format_bytes_binary,
    utc_now_iso,
)

DEFAULT_MAX_ENTRIES = 50_000
DEFAULT_MEASURE_TIMEOUT = 10.0

_JOURNAL_USAGE_RE = re.compile(r"take up\s+([0-9.,]+)\s*([kmgt]?i?b?)", re.IGNORECASE)


def _stat_disk_bytes(st: os.stat_result) -> int:
    """Retourne les octets réellement alloués sur disque (`st_blocks * 512`)."""
    blocks = getattr(st, "st_blocks", None)
    if blocks is None:
        return int(st.st_size)
    # Un fichier creux (sparse) peut légitimement avoir st_blocks == 0 alors que st_size > 0.
    return int(blocks) * 512


def _parse_human_size_to_bytes(value_str: str, unit_str: str) -> int:
    try:
        val = float(value_str.replace(",", "."))
    except ValueError:
        return 0
    unit = unit_str.strip().lower()
    table = {
        "": 1,
        "b": 1,
        "k": 1024,
        "kb": 1000,
        "kib": 1024,
        "m": 1024 ** 2,
        "mb": 1000 ** 2,
        "mib": 1024 ** 2,
        "g": 1024 ** 3,
        "gb": 1000 ** 3,
        "gib": 1024 ** 3,
        "t": 1024 ** 4,
        "tb": 1000 ** 4,
        "tib": 1024 ** 4,
    }
    return int(round(val * table.get(unit, 1)))


def parse_static_estimate_bytes(text: str | None) -> int:
    """Parse une chaîne statique indicative de rules.yaml (ex: '850 MB', '1.1 GB')."""
    if not text:
        return 0
    m = re.search(r"([0-9]+(?:[.,][0-9]+)?)\s*([KMGT]?i?B)", str(text), re.IGNORECASE)
    if not m:
        return 0
    return _parse_human_size_to_bytes(m.group(1), m.group(2))


def detect_mount_point(path: str | Path) -> str:
    """Retourne le point de montage réel le plus précis pour un chemin donné."""
    try:
        current = Path(path).resolve(strict=False)
    except OSError:
        return "/"
    while not current.exists() and current != current.parent:
        current = current.parent
    try:
        while current != current.parent and not os.path.ismount(current):
            current = current.parent
        return str(current)
    except OSError:
        return "/"


class InodeTracker:
    """Suit les inodes déjà comptabilisés pour empêcher tout double comptage."""

    def __init__(self) -> None:
        self._seen: set[tuple[int, int]] = set()

    def register(self, st: os.stat_result) -> bool:
        """Enregistre `(st_dev, st_ino)`. Retourne True si nouveau, False si doublon."""
        key = (int(st.st_dev), int(st.st_ino))
        if key in self._seen:
            return False
        self._seen.add(key)
        return True

    def reset(self) -> None:
        self._seen.clear()


def measure_paths_disk_usage(
    paths: list[str | Path],
    *,
    inode_tracker: InodeTracker | None = None,
    exclude_names: frozenset[str] = frozenset(),
    max_entries: int = DEFAULT_MAX_ENTRIES,
    timeout_seconds: float = DEFAULT_MEASURE_TIMEOUT,
) -> EstimationDetail:
    """Mesure l'usage disque réel et dédupliqué d'une liste de fichiers/dossiers.

    Ne suit jamais les liens symboliques. Retourne :
    - `disk_usage_bytes` : somme des blocs disque réels des entrées rencontrées
      (y compris les doublons d'inodes au sein du chemin mesuré).
    - `reclaimable_bytes` : somme des blocs disque des inodes **non encore comptés**
      dans `inode_tracker` (gain net supplémentaire).
    - `deduplicated_bytes` : différence causée par les liens durs ou chemins partagés.
    """
    deadline = time.monotonic() + max(0.1, float(timeout_seconds))
    local_seen: set[tuple[int, int]] = set()
    disk_bytes = 0
    reclaimable_bytes = 0
    apparent_bytes = 0
    item_count = 0
    truncated = False
    had_error = False
    mount_totals: dict[str, int] = {}

    def _visit_file(fpath: str, st: os.stat_result) -> None:
        nonlocal disk_bytes, reclaimable_bytes, apparent_bytes, item_count
        key = (int(st.st_dev), int(st.st_ino))
        dsize = _stat_disk_bytes(st)
        apparent_bytes += int(st.st_size)
        item_count += 1
        # Déduplication interne (liens durs / sous-dossiers chevauchants)
        if key not in local_seen:
            local_seen.add(key)
            disk_bytes += dsize
            is_new_global = True if inode_tracker is None else inode_tracker.register(st)
            if is_new_global:
                reclaimable_bytes += dsize
                mp = detect_mount_point(fpath)
                mount_totals[mp] = mount_totals.get(mp, 0) + dsize

    # Trier des chemins les plus courts aux plus longs pour limiter les doublons parent/enfant.
    normalized_targets = sorted(
        {str(Path(p)) for p in paths if str(p).strip()},
        key=lambda p: (len(Path(p).parts), p),
    )

    for raw in normalized_targets:
        if time.monotonic() >= deadline or item_count >= max_entries:
            truncated = True
            break
        try:
            root_st = os.lstat(raw)
        except OSError:
            continue

        # Jamais de suivi de lien symbolique
        if stat.S_ISLNK(root_st.st_mode):
            continue

        if stat.S_ISREG(root_st.st_mode):
            if os.path.basename(raw) in exclude_names:
                continue
            _visit_file(raw, root_st)
            continue

        if not stat.S_ISDIR(root_st.st_mode):
            continue

        root_dev = root_st.st_dev
        for dirpath, dirnames, filenames in os.walk(raw, topdown=True, followlinks=False):
            if time.monotonic() >= deadline or item_count >= max_entries:
                truncated = True
                break
            # Filtrer les noms exclus et empêcher la traversée de montages différents.
            kept_dirs: list[str] = []
            for dname in dirnames:
                if dname in exclude_names:
                    continue
                dpath = os.path.join(dirpath, dname)
                try:
                    dst = os.lstat(dpath)
                except OSError:
                    had_error = True
                    continue
                if stat.S_ISLNK(dst.st_mode):
                    continue
                if dst.st_dev != root_dev:
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in filenames:
                if time.monotonic() >= deadline or item_count >= max_entries:
                    truncated = True
                    break
                if fname in exclude_names:
                    continue
                fpath = os.path.join(dirpath, fname)
                try:
                    fst = os.lstat(fpath)
                except OSError:
                    had_error = True
                    continue
                if stat.S_ISLNK(fst.st_mode):
                    continue
                if stat.S_ISREG(fst.st_mode):
                    _visit_file(fpath, fst)

    deduplicated = max(0, disk_bytes - reclaimable_bytes)
    confidence = EstimationConfidence.ESTIMATED if truncated else EstimationConfidence.EXACT
    notes: list[str] = []
    if truncated:
        notes.append("Mesure bornée (limite d'entrées ou délai atteint) ; valeur partielle.")
    if had_error:
        notes.append("Certaines entrées n'ont pas pu être lues (droits insuffisants).")
    if deduplicated > 0:
        notes.append(f"{format_bytes_binary(deduplicated)} exclus pour éviter un double comptage.")

    return EstimationDetail(
        reclaimable_bytes=reclaimable_bytes,
        disk_usage_bytes=disk_bytes,
        apparent_bytes=apparent_bytes,
        min_bytes=reclaimable_bytes,
        max_bytes=disk_bytes if truncated else reclaimable_bytes,
        size_human=format_bytes_binary(reclaimable_bytes),
        confidence=confidence,
        source="lstat(st_blocks*512)",
        item_count=item_count,
        deduplicated_bytes=deduplicated,
        truncated=truncated,
        mount_breakdown=mount_totals,
        note=" ".join(notes),
    )


def expand_glob_safe(pattern: str) -> list[str]:
    """Résout un glob sans suivre de lien symbolique racine."""
    matches = sorted(glob.glob(os.path.expanduser(pattern)))
    result: list[str] = []
    for match in matches:
        try:
            st = os.lstat(match)
        except OSError:
            continue
        if not stat.S_ISLNK(st.st_mode):
            result.append(match)
    return result


def estimate_apt_archive_cache(
    *,
    cache_dir: str | Path = "/var/cache/apt/archives",
    inode_tracker: InodeTracker | None = None,
) -> EstimationDetail:
    """Mesure les archives .deb téléchargées récupérables par `apt-get clean`."""
    target = Path(cache_dir)
    if not target.is_dir():
        return EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="0 B",
            confidence=EstimationConfidence.UNKNOWN,
            source=str(target),
            note="Répertoire /var/cache/apt/archives inaccessible ou absent.",
        )
    detail = measure_paths_disk_usage(
        [str(target)],
        inode_tracker=inode_tracker,
        exclude_names=frozenset({"lock", "partial"}),
    )
    detail.source = f"apt-archives:{target}"
    return detail


def estimate_apt_lists_cache(
    *,
    lists_dir: str | Path = "/var/lib/apt/lists",
    inode_tracker: InodeTracker | None = None,
) -> EstimationDetail:
    """Mesure les index APT dans /var/lib/apt/lists (hors lock/partial)."""
    target = Path(lists_dir)
    if not target.is_dir():
        return EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="0 B",
            confidence=EstimationConfidence.UNKNOWN,
            source=str(target),
            note="Répertoire /var/lib/apt/lists inaccessible ou absent.",
        )
    detail = measure_paths_disk_usage(
        [str(target)],
        inode_tracker=inode_tracker,
        exclude_names=frozenset({"lock", "partial"}),
    )
    detail.source = f"apt-lists:{target}"
    extra_note = "Une partie importante sera réoccupée au prochain `apt update`."
    detail.note = f"{detail.note} {extra_note}".strip()
    return detail


def estimate_journal_vacuum(*, timeout: float = 5.0) -> EstimationDetail:
    """Estime prudemment le gain de `journalctl --vacuum-time=7d`.

    Ne prétend jamais que 100 % du volume journald courant sera libéré :
    les journaux actifs et ceux de moins de 7 jours sont conservés.
    """
    try:
        proc = subprocess.run(
            ["journalctl", "--disk-usage"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        return EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="Inconnu",
            confidence=EstimationConfidence.UNKNOWN,
            source="journalctl --disk-usage",
            note=f"Impossible d'interroger journald : {exc}",
        )

    if proc.returncode != 0:
        return EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="Inconnu",
            confidence=EstimationConfidence.UNKNOWN,
            source="journalctl --disk-usage",
            note=f"journalctl a échoué (code {proc.returncode}).",
        )

    output = f"{proc.stdout}\n{proc.stderr}".strip()
    m = _JOURNAL_USAGE_RE.search(output)
    if not m:
        return EstimationDetail(
            reclaimable_bytes=0,
            disk_usage_bytes=0,
            apparent_bytes=0,
            min_bytes=0,
            max_bytes=0,
            size_human="Inconnu",
            confidence=EstimationConfidence.UNKNOWN,
            source="journalctl --disk-usage",
            note="Sortie de journalctl --disk-usage non reconnue.",
        )

    total_bytes = _parse_human_size_to_bytes(m.group(1), m.group(2))
    # Estimation prudente : les journaux actifs + 7 derniers jours restent conservés.
    # Fourchette réaliste [0, 80 % du total] tant qu'une purge réelle n'est pas lancée.
    max_reclaim = int(total_bytes * 0.8)
    est_bytes = int(total_bytes * 0.5)
    mp = detect_mount_point("/var/log/journal")
    return EstimationDetail(
        reclaimable_bytes=est_bytes,
        disk_usage_bytes=total_bytes,
        apparent_bytes=total_bytes,
        min_bytes=0,
        max_bytes=max_reclaim,
        size_human=f"~{format_bytes_binary(est_bytes)} (0 – {format_bytes_binary(max_reclaim)})",
        confidence=EstimationConfidence.ESTIMATED,
        source="journalctl --disk-usage",
        measured_at=utc_now_iso(),
        mount_breakdown={mp: est_bytes} if est_bytes > 0 else {},
        note=(
            f"Volume total actuel des journaux : {format_bytes_binary(total_bytes)}. "
            "Seuls les journaux archivés de plus de 7 jours seront supprimés."
        ),
    )


def static_fallback_estimate(reclaim_text: str, *, reason: str = "") -> EstimationDetail:
    """Estimation statique de repli (explicitement marquée STATIC, jamais EXACT)."""
    val = parse_static_estimate_bytes(reclaim_text)
    return EstimationDetail(
        reclaimable_bytes=0,
        disk_usage_bytes=0,
        apparent_bytes=0,
        min_bytes=0,
        max_bytes=val,
        size_human=reclaim_text or "Inconnu",
        confidence=EstimationConfidence.STATIC,
        source="rules.yaml:reclaim_estimate",
        note=reason or "Estimation indicative statique non vérifiée en direct.",
    )


def zero_exact_estimate(source: str, note: str = "") -> EstimationDetail:
    return EstimationDetail(
        reclaimable_bytes=0,
        disk_usage_bytes=0,
        apparent_bytes=0,
        min_bytes=0,
        max_bytes=0,
        size_human="0 B",
        confidence=EstimationConfidence.EXACT,
        source=source,
        note=note,
    )
