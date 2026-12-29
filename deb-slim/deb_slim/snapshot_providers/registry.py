"""Registre des fournisseurs de snapshots natifs (strictement séparé de dpkg)."""

from __future__ import annotations

from typing import Any

from deb_slim.snapshot_providers.base import (
    SNAPSHOT_CATEGORY_LOGICAL,
    SNAPSHOT_CATEGORY_NATIVE,
    SnapshotProvider,
)
from deb_slim.snapshot_providers.btrfs_provider import BtrfsSnapshotProvider
from deb_slim.snapshot_providers.lvm_provider import LvmSnapshotProvider


def get_providers(
    config: dict[str, Any] | None = None,
) -> dict[str, SnapshotProvider]:
    """Instancie les fournisseurs natifs connus (tous désactivés par défaut).

    L'activation éventuelle exige un opt-in explicite dans ``config`` :
    ``{"btrfs": {"enabled": True}, "lvm": {"enabled": True}}``.
    """
    cfg = config or {}
    btrfs_cfg = cfg.get("btrfs") if isinstance(cfg.get("btrfs"), dict) else {}
    lvm_cfg = cfg.get("lvm") if isinstance(cfg.get("lvm"), dict) else {}

    btrfs_kwargs: dict[str, Any] = {"enabled": bool(btrfs_cfg.get("enabled", False))}
    if "snapshot_root" in btrfs_cfg:
        btrfs_kwargs["snapshot_root"] = btrfs_cfg["snapshot_root"]
    if "max_used_percent" in btrfs_cfg:
        btrfs_kwargs["max_used_percent"] = btrfs_cfg["max_used_percent"]
    if "min_free_bytes" in btrfs_cfg:
        btrfs_kwargs["min_free_bytes"] = btrfs_cfg["min_free_bytes"]

    lvm_kwargs: dict[str, Any] = {"enabled": bool(lvm_cfg.get("enabled", False))}
    if "thin_max_data_percent" in lvm_cfg:
        lvm_kwargs["thin_max_data_percent"] = lvm_cfg["thin_max_data_percent"]
    if "thin_max_metadata_percent" in lvm_cfg:
        lvm_kwargs["thin_max_metadata_percent"] = lvm_cfg["thin_max_metadata_percent"]
    if "thick_snapshot_size_mb" in lvm_cfg:
        lvm_kwargs["thick_snapshot_size_mb"] = lvm_cfg["thick_snapshot_size_mb"]

    return {
        "btrfs": BtrfsSnapshotProvider(**btrfs_kwargs),
        "lvm": LvmSnapshotProvider(**lvm_kwargs),
    }


def get_provider(
    name: str,
    config: dict[str, Any] | None = None,
) -> SnapshotProvider:
    """Retourne un fournisseur natif par identifiant stable (``btrfs`` ou ``lvm``)."""
    key = str(name or "").strip().lower()
    providers = get_providers(config=config)
    if key not in providers:
        allowed = ", ".join(sorted(providers))
        raise ValueError(f"Fournisseur natif inconnu : {name!r} (attendu : {allowed}).")
    return providers[key]


def probe_all_providers(
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Détecte l'environnement et les capacités de tous les fournisseurs en lecture seule."""
    providers = get_providers(config=config)
    results = {pid: provider.probe().to_dict() for pid, provider in providers.items()}
    return {
        "snapshot_category": SNAPSHOT_CATEGORY_NATIVE,
        "logical_snapshot_category": SNAPSHOT_CATEGORY_LOGICAL,
        "mixed_with_dpkg_snapshots": False,
        "default_enabled": False,
        "providers": results,
    }
