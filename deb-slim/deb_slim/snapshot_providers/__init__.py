"""Fournisseurs facultatifs de snapshots natifs système (L4.4 — Btrfs, LVM).

Ce paquet est strictement séparé de ``deb_slim.snapshot`` (snapshots logiques dpkg).
Les deux fournisseurs sont désactivés par défaut tant qu'ils ne sont pas validés
sur des machines Debian 13 dédiées.
"""

from deb_slim.snapshot_providers.base import (
    FORBIDDEN_PARTITION_COMMANDS,
    NATIVE_SNAPSHOT_PREFIX,
    SNAPSHOT_CATEGORY_LOGICAL,
    SNAPSHOT_CATEGORY_NATIVE,
    STATUS_AVAILABLE,
    STATUS_DISABLED_BY_DEFAULT,
    STATUS_INSUFFICIENT_SPACE,
    STATUS_UNAVAILABLE,
    STATUS_UNSUPPORTED_LAYOUT,
    NativeOperationResult,
    NativeSnapshotInfo,
    ProviderCapabilities,
    ProviderProbeResult,
    RestoreConditionsResult,
    SnapshotProvider,
    ensure_not_dpkg_snapshot_path,
    is_owned_native_snapshot_name,
    validate_native_snapshot_name,
)
from deb_slim.snapshot_providers.btrfs_provider import BtrfsSnapshotProvider
from deb_slim.snapshot_providers.lvm_provider import LvmSnapshotProvider
from deb_slim.snapshot_providers.registry import (
    get_provider,
    get_providers,
    probe_all_providers,
)

__all__ = [
    "BtrfsSnapshotProvider",
    "FORBIDDEN_PARTITION_COMMANDS",
    "LvmSnapshotProvider",
    "NATIVE_SNAPSHOT_PREFIX",
    "NativeOperationResult",
    "NativeSnapshotInfo",
    "ProviderCapabilities",
    "ProviderProbeResult",
    "RestoreConditionsResult",
    "SNAPSHOT_CATEGORY_LOGICAL",
    "SNAPSHOT_CATEGORY_NATIVE",
    "STATUS_AVAILABLE",
    "STATUS_DISABLED_BY_DEFAULT",
    "STATUS_INSUFFICIENT_SPACE",
    "STATUS_UNAVAILABLE",
    "STATUS_UNSUPPORTED_LAYOUT",
    "SnapshotProvider",
    "ensure_not_dpkg_snapshot_path",
    "get_provider",
    "get_providers",
    "is_owned_native_snapshot_name",
    "probe_all_providers",
    "validate_native_snapshot_name",
]
