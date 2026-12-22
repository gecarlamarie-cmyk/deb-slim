"""Parseur du format JSON produit par `ncdu -o /tmp/scan.json <path>`.

Spécification du format export ncdu (version 1.x) :
  [1, 2, {"progname": "ncdu", "progver": "...", "timestamp": ...}, <arbre>]

Où chaque nœud d'arbre est soit :
  - Un fichier : {"name": "foo", "asize": 1024, "dsize": 4096}
  - Un dossier : [{"name": "dir", "asize": 4096, "dsize": 4096}, <enfant1>, ...]
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class NcduParseError(ValueError):
    """Levée si le JSON ncdu est malformé ou incomplet."""


@dataclass
class NcduNode:
    """Nœud hiérarchique représentant un fichier ou un dossier scanné."""

    name: str
    path: str
    size_bytes: int
    apparent_bytes: int
    is_dir: bool
    item_count: int = 1
    children: list["NcduNode"] = field(default_factory=list)

    def to_dict(self, max_depth: int | None = None, _depth: int = 0) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "path": self.path,
            "size_bytes": self.size_bytes,
            "apparent_bytes": self.apparent_bytes,
            "is_dir": self.is_dir,
            "item_count": self.item_count,
        }
        if max_depth is None or _depth < max_depth:
            payload["children"] = [
                child.to_dict(max_depth=max_depth, _depth=_depth + 1)
                for child in self.children
            ]
        else:
            payload["children"] = []
        return payload


def _parse_entry(entry: Any, parent_path: str) -> NcduNode:
    if isinstance(entry, dict):
        name = str(entry.get("name", ""))
        if not name:
            raise NcduParseError("Entrée fichier ncdu sans champ 'name'.")
        asize = int(entry.get("asize", 0) or 0)
        dsize = int(entry.get("dsize", asize) or 0)
        full_path = str(Path(parent_path) / name) if parent_path else name
        return NcduNode(
            name=name,
            path=full_path,
            size_bytes=max(dsize, 0),
            apparent_bytes=max(asize, 0),
            is_dir=False,
            item_count=1,
            children=[],
        )

    if isinstance(entry, list):
        if not entry or not isinstance(entry[0], dict):
            raise NcduParseError("Nœud dossier ncdu invalide : métadonnées manquantes.")
        meta = entry[0]
        name = str(meta.get("name", ""))
        if not name:
            raise NcduParseError("Entrée dossier ncdu sans champ 'name'.")
        own_asize = int(meta.get("asize", 0) or 0)
        own_dsize = int(meta.get("dsize", own_asize) or 0)
        if not parent_path:
            full_path = name
        elif name.startswith("/"):
            full_path = name
        else:
            full_path = str(Path(parent_path) / name)

        children: list[NcduNode] = []
        total_dsize = max(own_dsize, 0)
        total_asize = max(own_asize, 0)
        total_items = 0

        for raw_child in entry[1:]:
            child = _parse_entry(raw_child, full_path)
            children.append(child)
            total_dsize += child.size_bytes
            total_asize += child.apparent_bytes
            total_items += child.item_count

        children.sort(key=lambda node: node.size_bytes, reverse=True)
        return NcduNode(
            name=name,
            path=full_path,
            size_bytes=total_dsize,
            apparent_bytes=total_asize,
            is_dir=True,
            item_count=total_items,
            children=children,
        )

    raise NcduParseError(f"Type de nœud ncdu inattendu : {type(entry).__name__}")


def parse_ncdu_export(data: Any) -> NcduNode:
    """Parse une structure JSON déjà désérialisée provenant de `ncdu -o`."""
    if not isinstance(data, list) or len(data) < 4:
        raise NcduParseError(
            "Format d'export ncdu invalide : tableau de longueur >= 4 attendu."
        )
    major = data[0]
    if major != 1:
        raise NcduParseError(f"Version majeure ncdu non supportée : {major}")
    return _parse_entry(data[3], parent_path="")


def parse_ncdu_file(json_path: str | Path) -> NcduNode:
    """Lit et parse un fichier JSON généré par `ncdu -o`."""
    path = Path(json_path)
    if not path.is_file():
        raise FileNotFoundError(f"Export ncdu introuvable : {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise NcduParseError(f"JSON ncdu corrompu dans {path} : {exc}") from exc
    return parse_ncdu_export(raw)
