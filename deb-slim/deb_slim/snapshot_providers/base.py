"""Interface commune et garde-fous pour les fournisseurs de snapshots natifs (L4.4).

Les snapshots natifs système (Btrfs, LVM) sont strictement séparés des
snapshots logiques ``dpkg`` gérés par ``deb_slim.snapshot``.
"""

from __future__ import annotations

import os
import re
import subprocess
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

SNAPSHOT_CATEGORY_NATIVE = "native_system"
SNAPSHOT_CATEGORY_LOGICAL = "logical_dpkg_v2"
NATIVE_SNAPSHOT_PREFIX = "deb-slim-"
DEFAULT_COMMAND_TIMEOUT_S = 15.0

SANITIZED_ENV: dict[str, str] = {
    "LC_ALL": "C",
    "LANG": "C",
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
}

NATIVE_SNAPSHOT_NAME_RE = re.compile(r"^deb-slim-[a-zA-Z0-9][a-zA-Z0-9._-]{0,54}$")

FORBIDDEN_PARTITION_COMMANDS = frozenset({
    "mkfs",
    "mkfs.btrfs",
    "mkfs.ext4",
    "fdisk",
    "sfdisk",
    "gdisk",
    "parted",
    "pvcreate",
    "pvremove",
    "vgcreate",
    "vgremove",
    "vgextend",
    "vgreduce",
    "lvextend",
    "lvreduce",
    "lvresize",
    "wipefs",
})

# Statuts normalisés des fournisseurs natifs
STATUS_DISABLED_BY_DEFAULT = "DISABLED_BY_DEFAULT"
STATUS_AVAILABLE = "AVAILABLE"
STATUS_UNAVAILABLE = "UNAVAILABLE"
STATUS_UNSUPPORTED_LAYOUT = "UNSUPPORTED_LAYOUT"
STATUS_INSUFFICIENT_SPACE = "INSUFFICIENT_SPACE"
STATUS_PERMISSION_DENIED = "PERMISSION_DENIED"
STATUS_EXPERIMENTAL = "EXPERIMENTAL"

CommandRunner = Callable[[Sequence[str], float], subprocess.CompletedProcess[str]]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_safe_command(
    args: Sequence[str],
    timeout: float = DEFAULT_COMMAND_TIMEOUT_S,
) -> subprocess.CompletedProcess[str]:
    """Exécute une commande système sans shell, avec environnement assaini et timeout."""
    if not args:
        raise ValueError("Commande vide refusée.")
    exe_name = Path(str(args[0])).name
    if exe_name in FORBIDDEN_PARTITION_COMMANDS:
        raise PermissionError(
            f"Commande de partitionnement interdite dans un fournisseur de snapshots : {exe_name}"
        )
    return subprocess.run(
        [str(a) for a in args],
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=dict(SANITIZED_ENV),
        check=False,
    )


def validate_native_snapshot_name(name: str) -> str:
    """Valide un nom de snapshot natif appartenant à ``deb-slim``.

    Exige le préfixe ``deb-slim-`` et interdit tout séparateur de chemin ou
    séquence de traversal.
    """
    cleaned = str(name or "").strip()
    if not cleaned:
        raise ValueError("Nom de snapshot natif vide.")
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned or "\x00" in cleaned:
        raise ValueError(f"Nom de snapshot natif non sûr : {cleaned!r}")
    if not cleaned.startswith(NATIVE_SNAPSHOT_PREFIX):
        raise ValueError(
            f"Le nom du snapshot natif doit commencer par '{NATIVE_SNAPSHOT_PREFIX}' : {cleaned!r}"
        )
    if not NATIVE_SNAPSHOT_NAME_RE.match(cleaned):
        raise ValueError(
            f"Nom de snapshot natif invalide (caractères autorisés : alphanum, '.', '_', '-') : {cleaned!r}"
        )
    return cleaned


def is_owned_native_snapshot_name(name: str) -> bool:
    """Indique si un nom de snapshot appartient strictement à ``deb-slim``."""
    try:
        validate_native_snapshot_name(name)
        return True
    except ValueError:
        return False


def ensure_not_dpkg_snapshot_path(target_path: Path | str, dpkg_base_dir: Path | str = "/var/backups/deb-slim") -> None:
    """Empêche de mélanger les emplacements de snapshots natifs et logiques dpkg."""
    resolved_target = Path(os.path.normpath(str(target_path)))
    resolved_dpkg = Path(os.path.normpath(str(dpkg_base_dir)))
    try:
        resolved_target.relative_to(resolved_dpkg)
    except ValueError:
        return
    raise ValueError(
        f"Séparation stricte violée : {resolved_target} se trouve dans le stockage des snapshots logiques dpkg ({resolved_dpkg})."
    )


@dataclass(frozen=True)
class MountEntry:
    """Entrée parsée depuis ``/proc/mounts``."""

    device: str
    mountpoint: str
    fstype: str
    options: tuple[str, ...]

    def option_value(self, key: str) -> str | None:
        prefix = f"{key}="
        for opt in self.options:
            if opt.startswith(prefix):
                return opt[len(prefix):]
        return None


def parse_proc_mounts(mounts_path: Path | str = "/proc/mounts") -> list[MountEntry]:
    """Lit et parse ``/proc/mounts`` en lecture seule."""
    path = Path(mounts_path)
    if not path.is_file():
        return []
    entries: list[MountEntry] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        device = parts[0].replace("\\040", " ")
        mountpoint = parts[1].replace("\\040", " ")
        fstype = parts[2]
        options = tuple(opt for opt in parts[3].split(",") if opt)
        entries.append(MountEntry(device=device, mountpoint=mountpoint, fstype=fstype, options=options))
    return entries


def find_mount(entries: Sequence[MountEntry], mountpoint: str) -> MountEntry | None:
    for entry in entries:
        if entry.mountpoint == mountpoint:
            return entry
    return None


@dataclass
class ProviderCapabilities:
    """Capacités techniques déclarées et détectées pour un fournisseur."""

    supports_dry_run: bool = True
    supports_read_only_snapshots: bool = False
    supports_multiple_snapshots: bool = False
    supports_space_check: bool = True
    supports_auto_rollback: bool = False
    requires_root: bool = True
    requires_reboot_for_rollback: bool = True
    modifies_partitioning: bool = False


@dataclass
class ProviderProbeResult:
    """Résultat de détection d'environnement en lecture seule."""

    provider_id: str
    snapshot_kind: str
    snapshot_category: str = SNAPSHOT_CATEGORY_NATIVE
    mixed_with_dpkg_snapshots: bool = False
    enabled: bool = False
    enabled_by_default: bool = False
    live_tested: bool = False
    status: str = STATUS_DISABLED_BY_DEFAULT
    available: bool = False
    ready_for_create: bool = False
    support_state: str = "EXPERIMENTAL_DISABLED"
    reason: str = ""
    detected_binaries: dict[str, str | None] = field(default_factory=dict)
    layout: dict[str, Any] = field(default_factory=dict)
    space: dict[str, Any] = field(default_factory=dict)
    capabilities: ProviderCapabilities = field(default_factory=ProviderCapabilities)
    warnings: list[str] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)
    checked_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NativeSnapshotInfo:
    """Métadonnées d'un snapshot natif appartenant à ``deb-slim``."""

    provider_id: str
    snapshot_kind: str
    ref: str
    name: str
    source: str
    read_only: bool = True
    status: str = "OK"
    created_at: str = ""
    size_bytes: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NativeOperationResult:
    """Résultat d'une opération de création ou suppression (simulation ou réelle)."""

    provider_id: str
    snapshot_kind: str
    operation: str
    ok: bool
    status: str
    dry_run: bool
    confirmed: bool
    target: str = ""
    command_preview: list[str] = field(default_factory=list)
    reason: str = ""
    warnings: list[str] = field(default_factory=list)
    space: dict[str, Any] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)
    mixed_with_dpkg_snapshots: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RestoreConditionsResult:
    """Évaluation préalable des conditions de restauration/rollback natif."""

    provider_id: str
    snapshot_kind: str
    ref: str
    eligible: bool
    safe_to_auto_restore: bool = False
    requires_root: bool = True
    requires_reboot: bool = True
    status: str = "CHECKED"
    blocking_reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    excluded_mounts: list[str] = field(default_factory=list)
    rollback_steps: list[str] = field(default_factory=list)
    mixed_with_dpkg_snapshots: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SnapshotProvider(ABC):
    """Interface commune pour les fournisseurs de snapshots natifs (Btrfs, LVM)."""

    enabled_by_default: bool = False
    live_tested: bool = False

    def __init__(self, *, enabled: bool = False) -> None:
        self.enabled = bool(enabled)

    @property
    @abstractmethod
    def provider_id(self) -> str:
        """Identifiant stable du fournisseur (ex. ``btrfs``, ``lvm``)."""

    @property
    @abstractmethod
    def snapshot_kind(self) -> str:
        """Type technique strictement distinct des snapshots logiques ``dpkg``."""

    @abstractmethod
    def probe(self) -> ProviderProbeResult:
        """Détecte l'environnement et les capacités en lecture seule."""

    @abstractmethod
    def check_space(
        self,
        *,
        required_free_bytes: int | None = None,
        max_used_percent: float | None = None,
    ) -> dict[str, Any]:
        """Vérifie l'espace disponible sur le système de fichiers ou le pool."""

    @abstractmethod
    def create(
        self,
        name: str,
        *,
        dry_run: bool = True,
        confirm: bool = False,
        scope: str = "root",
        **options: Any,
    ) -> NativeOperationResult:
        """Simule (par défaut) ou crée un snapshot natif avec confirmation explicite."""

    @abstractmethod
    def list(self) -> list[NativeSnapshotInfo]:
        """Liste uniquement les snapshots natifs appartenant à ``deb-slim``."""

    @abstractmethod
    def verify(self, ref: str) -> dict[str, Any]:
        """Vérifie en lecture seule l'existence et l'état d'un snapshot natif."""

    @abstractmethod
    def delete(
        self,
        ref: str,
        *,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> NativeOperationResult:
        """Simule (par défaut) ou supprime uniquement un snapshot ``deb-slim-*``."""

    @abstractmethod
    def check_restore_conditions(self, ref: str) -> RestoreConditionsResult:
        """Vérifie les prérequis de restauration/rollback sans jamais rien modifier."""

    @abstractmethod
    def rollback_instructions(self, ref: str) -> list[str]:
        """Retourne une procédure guidée de rollback manuel (jamais auto-exécutée)."""
