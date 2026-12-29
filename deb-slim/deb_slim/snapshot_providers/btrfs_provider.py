"""Fournisseur facultatif de snapshots natifs Btrfs (désactivé par défaut).

Ce module est strictement indépendant des snapshots logiques ``dpkg``
(``deb_slim.snapshot``). Il ne modifie jamais le partitionnement, ne crée
jamais la structure de subvolumes racine et exige une confirmation explicite
pour créer ou supprimer un snapshot en lecture seule (``-r``).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Sequence

from deb_slim.snapshot_providers.base import (
    DEFAULT_COMMAND_TIMEOUT_S,
    NATIVE_SNAPSHOT_PREFIX,
    STATUS_AVAILABLE,
    STATUS_DISABLED_BY_DEFAULT,
    STATUS_INSUFFICIENT_SPACE,
    STATUS_UNAVAILABLE,
    STATUS_UNSUPPORTED_LAYOUT,
    CommandRunner,
    NativeOperationResult,
    NativeSnapshotInfo,
    ProviderCapabilities,
    ProviderProbeResult,
    RestoreConditionsResult,
    SnapshotProvider,
    ensure_not_dpkg_snapshot_path,
    find_mount,
    is_owned_native_snapshot_name,
    parse_proc_mounts,
    run_safe_command,
    validate_native_snapshot_name,
)

BTRFS_DEFAULT_SNAPSHOT_ROOT = Path("/.snapshots")
BTRFS_DEFAULT_MAX_USED_PERCENT = 85.0
BTRFS_DEFAULT_MIN_FREE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB

_USAGE_TOTAL_RE = re.compile(r"^\s*Device size:\s+(\d+)", re.MULTILINE)
_USAGE_FREE_RE = re.compile(r"^\s*Free\s+\(estimated\):\s+(\d+)", re.MULTILINE)
_USAGE_USED_RE = re.compile(r"^\s*Used:\s+(\d+)", re.MULTILINE)
_RO_PROP_RE = re.compile(r"\bro=(true|false)\b", re.IGNORECASE)

BTRFS_LIMITS: tuple[str, ...] = (
    "Désactivé par défaut tant qu'il n'est pas validé sur une VM Debian 13 Btrfs réelle.",
    "Ne couvre pas /boot/efi (FAT32) ni /boot s'il est hors du subvolume racine.",
    "Ne couvre pas @home lorsqu'il est monté séparément (préserve les données utilisateur au rollback).",
    "Un espace disque CoW saturé (ENOSPC) peut rendre le système de fichiers instable ou en lecture seule.",
    "Aucun rollback automatique : la bascule de subvolume racine exige une procédure manuelle / redémarrage.",
)


def _is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _default_statvfs(path: str) -> os.statvfs_result:
    return os.statvfs(path)


class BtrfsSnapshotProvider(SnapshotProvider):
    """Fournisseur Btrfs pour snapshots de subvolume en lecture seule (``-r``)."""

    enabled_by_default: bool = False
    live_tested: bool = False

    def __init__(
        self,
        *,
        enabled: bool = False,
        snapshot_root: Path | str = BTRFS_DEFAULT_SNAPSHOT_ROOT,
        source_mountpoint: str = "/",
        max_used_percent: float = BTRFS_DEFAULT_MAX_USED_PERCENT,
        min_free_bytes: int = BTRFS_DEFAULT_MIN_FREE_BYTES,
        mounts_path: Path | str = "/proc/mounts",
        which_fn: Callable[[str], str | None] = shutil.which,
        runner: CommandRunner = run_safe_command,
        statvfs_fn: Callable[[str], Any] = _default_statvfs,
        dpkg_base_dir: Path | str = "/var/backups/deb-slim",
    ) -> None:
        super().__init__(enabled=enabled)
        ensure_not_dpkg_snapshot_path(snapshot_root, dpkg_base_dir=dpkg_base_dir)
        self.snapshot_root = Path(os.path.normpath(str(snapshot_root)))
        self.source_mountpoint = source_mountpoint
        self.max_used_percent = float(max_used_percent)
        self.min_free_bytes = int(min_free_bytes)
        self.mounts_path = Path(mounts_path)
        self._which = which_fn
        self._runner = runner
        self._statvfs = statvfs_fn
        self._dpkg_base_dir = Path(dpkg_base_dir)

    @property
    def provider_id(self) -> str:
        return "btrfs"

    @property
    def snapshot_kind(self) -> str:
        return "native_btrfs"

    def _detect_layout(self) -> dict[str, Any]:
        entries = parse_proc_mounts(self.mounts_path)
        root_mount = find_mount(entries, self.source_mountpoint)
        boot_mount = find_mount(entries, "/boot")
        efi_mount = find_mount(entries, "/boot/efi")
        home_mount = find_mount(entries, "/home")
        snap_mount = find_mount(entries, str(self.snapshot_root))

        root_fstype = root_mount.fstype if root_mount else ""
        root_subvol = root_mount.option_value("subvol") if root_mount else None
        home_subvol = home_mount.option_value("subvol") if home_mount else None
        snap_subvol = snap_mount.option_value("subvol") if snap_mount else None

        is_btrfs_root = root_fstype == "btrfs"
        # Un layout à plat (subvol=/ ou absent) n'est pas supporté pour rollback sûr.
        has_dedicated_subvol = bool(root_subvol and root_subvol.strip("/"))
        # Le répertoire des snapshots ne doit pas être contenu dans le subvolume photographié
        # sauf s'il possède son propre point de montage dédié.
        snap_root_nested_in_root = (
            snap_mount is None
            and _is_subpath(self.snapshot_root, Path(self.source_mountpoint))
            and not has_dedicated_subvol
        )
        # Même avec @, on exige un montage dédié pour @snapshots ou un sous-dossier hors subvol.
        separate_snapshot_mount = snap_mount is not None and snap_mount.fstype == "btrfs"

        excluded_mounts: list[str] = []
        if efi_mount is not None and efi_mount.fstype != "btrfs":
            excluded_mounts.append("/boot/efi")
        if boot_mount is not None and boot_mount.fstype != "btrfs":
            excluded_mounts.append("/boot")
        if home_mount is not None and (home_mount.fstype != "btrfs" or home_subvol != root_subvol):
            excluded_mounts.append("/home")

        return {
            "root_device": root_mount.device if root_mount else None,
            "root_fstype": root_fstype or None,
            "root_subvol": root_subvol,
            "is_btrfs_root": is_btrfs_root,
            "has_dedicated_subvol": has_dedicated_subvol,
            "snapshot_root": str(self.snapshot_root),
            "snapshot_root_mount": snap_mount.mountpoint if snap_mount else None,
            "snapshot_root_subvol": snap_subvol,
            "separate_snapshot_mount": separate_snapshot_mount,
            "snapshot_root_nested_in_root": snap_root_nested_in_root,
            "home_subvol": home_subvol,
            "boot_fstype": boot_mount.fstype if boot_mount else None,
            "efi_fstype": efi_mount.fstype if efi_mount else None,
            "excluded_mounts": excluded_mounts,
        }

    def check_space(
        self,
        *,
        required_free_bytes: int | None = None,
        max_used_percent: float | None = None,
    ) -> dict[str, Any]:
        """Vérifie l'espace CoW disponible via ``btrfs filesystem usage -b`` puis ``statvfs``."""
        min_free = self.min_free_bytes if required_free_bytes is None else int(required_free_bytes)
        max_pct = self.max_used_percent if max_used_percent is None else float(max_used_percent)

        total_bytes: int | None = None
        free_bytes: int | None = None
        used_bytes: int | None = None
        source = "unavailable"
        warnings: list[str] = []

        btrfs_bin = self._which("btrfs")
        if btrfs_bin:
            try:
                proc = self._runner(
                    [btrfs_bin, "filesystem", "usage", "-b", self.source_mountpoint],
                    DEFAULT_COMMAND_TIMEOUT_S,
                )
                if proc.returncode == 0:
                    mt = _USAGE_TOTAL_RE.search(proc.stdout)
                    mf = _USAGE_FREE_RE.search(proc.stdout)
                    mu = _USAGE_USED_RE.search(proc.stdout)
                    if mt and mf:
                        total_bytes = int(mt.group(1))
                        free_bytes = int(mf.group(1))
                        used_bytes = int(mu.group(1)) if mu else max(0, total_bytes - free_bytes)
                        source = "btrfs_filesystem_usage"
                else:
                    warnings.append(f"btrfs filesystem usage indisponible (code {proc.returncode}) ; repli statvfs.")
            except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
                warnings.append(f"Impossible d'exécuter btrfs filesystem usage ({exc}) ; repli statvfs.")

        if total_bytes is None or free_bytes is None:
            try:
                st = self._statvfs(self.source_mountpoint)
                total_bytes = int(st.f_blocks) * int(st.f_frsize)
                free_bytes = int(st.f_bavail) * int(st.f_frsize)
                used_bytes = max(0, total_bytes - free_bytes)
                source = "statvfs"
                warnings.append("Estimation via statvfs (moins précise que btrfs filesystem usage sur CoW/RAID).")
            except OSError as exc:
                return {
                    "ok": False,
                    "source": "unavailable",
                    "total_bytes": None,
                    "used_bytes": None,
                    "free_bytes": None,
                    "used_percent": None,
                    "max_used_percent": max_pct,
                    "min_free_bytes": min_free,
                    "reason": f"Espace disque indéterminable : {exc}",
                    "warnings": warnings,
                }

        used_percent = round((used_bytes / total_bytes) * 100.0, 2) if total_bytes > 0 else 100.0
        ok = used_percent < max_pct and free_bytes >= min_free
        reason = "Espace Btrfs suffisant."
        if used_percent >= max_pct:
            reason = f"Utilisation Btrfs trop élevée ({used_percent}% >= seuil {max_pct}%)."
        elif free_bytes < min_free:
            reason = f"Espace libre Btrfs insuffisant ({free_bytes} < {min_free} octets)."

        return {
            "ok": ok,
            "source": source,
            "total_bytes": total_bytes,
            "used_bytes": used_bytes,
            "free_bytes": free_bytes,
            "used_percent": used_percent,
            "max_used_percent": max_pct,
            "min_free_bytes": min_free,
            "reason": reason,
            "warnings": warnings,
        }

    def probe(self) -> ProviderProbeResult:
        btrfs_bin = self._which("btrfs")
        layout = self._detect_layout()
        warnings: list[str] = []
        capabilities = ProviderCapabilities(
            supports_dry_run=True,
            supports_read_only_snapshots=True,
            supports_multiple_snapshots=True,
            supports_space_check=True,
            supports_auto_rollback=False,
            requires_root=True,
            requires_reboot_for_rollback=True,
            modifies_partitioning=False,
        )

        if not self.live_tested:
            warnings.append("Fournisseur non testé en direct sur une VM Debian 13 Btrfs réelle.")
        if "/boot/efi" in layout["excluded_mounts"]:
            warnings.append("/boot/efi n'est pas inclus dans un snapshot Btrfs de /.")
        if "/boot" in layout["excluded_mounts"]:
            warnings.append("/boot est monté hors Btrfs : risque de désalignement noyau/initramfs au rollback.")
        if "/home" in layout["excluded_mounts"]:
            warnings.append("/home est séparé du subvolume racine et sera exclu du snapshot.")

        if not btrfs_bin:
            return ProviderProbeResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                enabled=self.enabled,
                enabled_by_default=self.enabled_by_default,
                live_tested=self.live_tested,
                status=STATUS_UNAVAILABLE,
                available=False,
                ready_for_create=False,
                support_state="EXPERIMENTAL_DISABLED" if not self.enabled else "EXPERIMENTAL",
                reason="Binaire 'btrfs' (paquet btrfs-progs) introuvable.",
                detected_binaries={"btrfs": None},
                layout=layout,
                capabilities=capabilities,
                warnings=warnings,
                limits=list(BTRFS_LIMITS),
            )

        if not layout["is_btrfs_root"]:
            return ProviderProbeResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                enabled=self.enabled,
                enabled_by_default=self.enabled_by_default,
                live_tested=self.live_tested,
                status=STATUS_UNSUPPORTED_LAYOUT,
                available=False,
                ready_for_create=False,
                support_state="EXPERIMENTAL_DISABLED" if not self.enabled else "EXPERIMENTAL",
                reason=f"La racine '{self.source_mountpoint}' n'est pas montée en Btrfs ({layout['root_fstype'] or 'inconnu'}).",
                detected_binaries={"btrfs": btrfs_bin},
                layout=layout,
                capabilities=capabilities,
                warnings=warnings,
                limits=list(BTRFS_LIMITS),
            )

        if not layout["has_dedicated_subvol"]:
            return ProviderProbeResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                enabled=self.enabled,
                enabled_by_default=self.enabled_by_default,
                live_tested=self.live_tested,
                status=STATUS_UNSUPPORTED_LAYOUT,
                available=False,
                ready_for_create=False,
                support_state="EXPERIMENTAL_DISABLED" if not self.enabled else "EXPERIMENTAL",
                reason="Layout Btrfs à plat détecté (aucun subvolume dédié de type '@' sur /).",
                detected_binaries={"btrfs": btrfs_bin},
                layout=layout,
                capabilities=capabilities,
                warnings=warnings,
                limits=list(BTRFS_LIMITS),
            )

        if not layout["separate_snapshot_mount"]:
            warnings.append(
                f"Aucun point de montage Btrfs dédié détecté pour '{self.snapshot_root}' : "
                "vérifiez qu'il est hors du subvolume racine photographié."
            )

        space = self.check_space()
        warnings.extend(space.get("warnings") or [])

        if not space.get("ok"):
            return ProviderProbeResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                enabled=self.enabled,
                enabled_by_default=self.enabled_by_default,
                live_tested=self.live_tested,
                status=STATUS_INSUFFICIENT_SPACE,
                available=True,
                ready_for_create=False,
                support_state="EXPERIMENTAL_DISABLED" if not self.enabled else "EXPERIMENTAL",
                reason=str(space.get("reason") or "Espace Btrfs insuffisant."),
                detected_binaries={"btrfs": btrfs_bin},
                layout=layout,
                space=space,
                capabilities=capabilities,
                warnings=warnings,
                limits=list(BTRFS_LIMITS),
            )

        if not self.enabled:
            return ProviderProbeResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                enabled=False,
                enabled_by_default=False,
                live_tested=self.live_tested,
                status=STATUS_DISABLED_BY_DEFAULT,
                available=True,
                ready_for_create=False,
                support_state="EXPERIMENTAL_DISABLED",
                reason="Environnement Btrfs compatible détecté, mais le fournisseur est désactivé par défaut.",
                detected_binaries={"btrfs": btrfs_bin},
                layout=layout,
                space=space,
                capabilities=capabilities,
                warnings=warnings,
                limits=list(BTRFS_LIMITS),
            )

        return ProviderProbeResult(
            provider_id=self.provider_id,
            snapshot_kind=self.snapshot_kind,
            enabled=True,
            enabled_by_default=False,
            live_tested=self.live_tested,
            status=STATUS_AVAILABLE,
            available=True,
            ready_for_create=True,
            support_state="EXPERIMENTAL",
            reason="Fournisseur Btrfs prêt (snapshots en lecture seule -r).",
            detected_binaries={"btrfs": btrfs_bin},
            layout=layout,
            space=space,
            capabilities=capabilities,
            warnings=warnings,
            limits=list(BTRFS_LIMITS),
        )

    def _resolve_target_path(self, ref_or_name: str) -> tuple[str, Path]:
        raw = str(ref_or_name or "").strip()
        if "/" in raw:
            candidate = Path(os.path.normpath(raw))
            if candidate.parent != self.snapshot_root:
                raise ValueError(
                    f"Référence Btrfs hors de '{self.snapshot_root}' refusée : {raw!r}"
                )
            name = candidate.name
        else:
            name = raw
            candidate = self.snapshot_root / name

        validated_name = validate_native_snapshot_name(name)
        ensure_not_dpkg_snapshot_path(candidate, dpkg_base_dir=self._dpkg_base_dir)
        return validated_name, self.snapshot_root / validated_name

    def create(
        self,
        name: str,
        *,
        dry_run: bool = True,
        confirm: bool = False,
        scope: str = "root",
        **options: Any,
    ) -> NativeOperationResult:
        if scope != "root":
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=False,
                status="UNSUPPORTED_SCOPE",
                dry_run=dry_run,
                confirmed=confirm,
                reason=f"Seul le scope 'root' est supporté (reçu : {scope!r}).",
            )

        try:
            snap_name, target_path = self._resolve_target_path(name)
        except ValueError as exc:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=False,
                status="INVALID_NAME",
                dry_run=dry_run,
                confirmed=confirm,
                reason=str(exc),
            )

        probe_res = self.probe()
        btrfs_bin = probe_res.detected_binaries.get("btrfs") or "btrfs"
        cmd = [btrfs_bin, "subvolume", "snapshot", "-r", self.source_mountpoint, str(target_path)]

        if dry_run:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=probe_res.available,
                status="DRY_RUN_OK" if probe_res.available else probe_res.status,
                dry_run=True,
                confirmed=confirm,
                target=str(target_path),
                command_preview=cmd,
                reason=(
                    f"Simulation : {probe_res.reason}"
                    if not probe_res.available
                    else "Simulation réussie (aucune modification effectuée)."
                ),
                warnings=list(probe_res.warnings),
                space=dict(probe_res.space),
                details={"name": snap_name, "enabled": self.enabled, "read_only": True},
            )

        if not self.enabled:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=False,
                status=STATUS_DISABLED_BY_DEFAULT,
                dry_run=False,
                confirmed=confirm,
                target=str(target_path),
                command_preview=cmd,
                reason="Fournisseur Btrfs désactivé : activation explicite requise avant création réelle.",
                warnings=list(probe_res.warnings),
                space=dict(probe_res.space),
            )

        if not confirm:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=False,
                status="CONFIRMATION_REQUIRED",
                dry_run=False,
                confirmed=False,
                target=str(target_path),
                command_preview=cmd,
                reason="Confirmation explicite (confirm=True) requise pour créer un snapshot Btrfs.",
                warnings=list(probe_res.warnings),
                space=dict(probe_res.space),
            )

        if not probe_res.ready_for_create:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=False,
                status=probe_res.status,
                dry_run=False,
                confirmed=True,
                target=str(target_path),
                command_preview=cmd,
                reason=probe_res.reason,
                warnings=list(probe_res.warnings),
                space=dict(probe_res.space),
            )

        if target_path.exists():
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=False,
                status="ALREADY_EXISTS",
                dry_run=False,
                confirmed=True,
                target=str(target_path),
                command_preview=cmd,
                reason=f"Un snapshot nommé '{snap_name}' existe déjà dans '{self.snapshot_root}'.",
            )

        if not self.snapshot_root.is_dir():
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=False,
                status="MISSING_SNAPSHOT_ROOT",
                dry_run=False,
                confirmed=True,
                target=str(target_path),
                command_preview=cmd,
                reason=(
                    f"Le répertoire cible '{self.snapshot_root}' n'existe pas. "
                    "deb-slim ne modifie jamais automatiquement le partitionnement ou les subvolumes."
                ),
            )

        try:
            proc = self._runner(cmd, DEFAULT_COMMAND_TIMEOUT_S)
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=False,
                status="ERROR",
                dry_run=False,
                confirmed=True,
                target=str(target_path),
                command_preview=cmd,
                reason=f"Échec d'exécution Btrfs : {exc}",
            )

        if proc.returncode != 0:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=False,
                status="ERROR",
                dry_run=False,
                confirmed=True,
                target=str(target_path),
                command_preview=cmd,
                reason=(proc.stderr or proc.stdout or f"Code de sortie {proc.returncode}").strip(),
            )

        return NativeOperationResult(
            provider_id=self.provider_id,
            snapshot_kind=self.snapshot_kind,
            operation="create",
            ok=True,
            status="CREATED",
            dry_run=False,
            confirmed=True,
            target=str(target_path),
            command_preview=cmd,
            reason=f"Snapshot Btrfs en lecture seule créé : {target_path}",
            warnings=list(probe_res.warnings),
            space=dict(probe_res.space),
            details={"name": snap_name, "read_only": True},
        )

    def _is_subvolume_read_only(self, target_path: Path) -> bool | None:
        btrfs_bin = self._which("btrfs")
        if not btrfs_bin:
            return None
        try:
            proc = self._runner(
                [btrfs_bin, "property", "get", "-ts", str(target_path), "ro"],
                DEFAULT_COMMAND_TIMEOUT_S,
            )
            if proc.returncode != 0:
                return None
            match = _RO_PROP_RE.search(proc.stdout)
            if not match:
                return None
            return match.group(1).lower() == "true"
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            return None

    def list(self) -> list[NativeSnapshotInfo]:
        if not self.snapshot_root.is_dir():
            return []
        items: list[NativeSnapshotInfo] = []
        for entry in sorted(self.snapshot_root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir() or entry.is_symlink():
                continue
            if not is_owned_native_snapshot_name(entry.name):
                continue
            ro = self._is_subvolume_read_only(entry)
            status = "OK" if ro is not False else "WRITABLE_WARNING"
            items.append(
                NativeSnapshotInfo(
                    provider_id=self.provider_id,
                    snapshot_kind=self.snapshot_kind,
                    ref=str(entry),
                    name=entry.name,
                    source=self.source_mountpoint,
                    read_only=bool(ro) if ro is not None else True,
                    status=status,
                    metadata={"snapshot_root": str(self.snapshot_root)},
                )
            )
        return items

    def verify(self, ref: str) -> dict[str, Any]:
        try:
            snap_name, target_path = self._resolve_target_path(ref)
        except ValueError as exc:
            return {
                "provider_id": self.provider_id,
                "snapshot_kind": self.snapshot_kind,
                "ref": str(ref),
                "valid": False,
                "status": "INVALID_REF",
                "errors": [str(exc)],
                "warnings": [],
                "mixed_with_dpkg_snapshots": False,
            }

        errors: list[str] = []
        warnings: list[str] = []
        if not target_path.exists():
            errors.append(f"Snapshot Btrfs introuvable : {target_path}")
            return {
                "provider_id": self.provider_id,
                "snapshot_kind": self.snapshot_kind,
                "ref": str(target_path),
                "name": snap_name,
                "valid": False,
                "status": "NOT_FOUND",
                "errors": errors,
                "warnings": warnings,
                "mixed_with_dpkg_snapshots": False,
            }

        if target_path.is_symlink() or not target_path.is_dir():
            errors.append(f"Cible Btrfs invalide (doit être un répertoire de subvolume) : {target_path}")
            return {
                "provider_id": self.provider_id,
                "snapshot_kind": self.snapshot_kind,
                "ref": str(target_path),
                "name": snap_name,
                "valid": False,
                "status": "INVALID_TARGET",
                "errors": errors,
                "warnings": warnings,
                "mixed_with_dpkg_snapshots": False,
            }

        btrfs_bin = self._which("btrfs")
        if not btrfs_bin:
            warnings.append("Binaire 'btrfs' absent : propriété lecture seule non vérifiée.")
            ro = None
        else:
            ro = self._is_subvolume_read_only(target_path)
            if ro is False:
                warnings.append("Le snapshot n'est pas en lecture seule (ro=false) : risque de modification accidentelle.")
            elif ro is None:
                warnings.append("Impossible de lire la propriété Btrfs 'ro'.")

        return {
            "provider_id": self.provider_id,
            "snapshot_kind": self.snapshot_kind,
            "ref": str(target_path),
            "name": snap_name,
            "valid": len(errors) == 0,
            "read_only": ro,
            "status": "OK" if ro is not False else "WRITABLE_WARNING",
            "errors": errors,
            "warnings": warnings,
            "mixed_with_dpkg_snapshots": False,
        }

    def delete(
        self,
        ref: str,
        *,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> NativeOperationResult:
        try:
            snap_name, target_path = self._resolve_target_path(ref)
        except ValueError as exc:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="delete",
                ok=False,
                status="INVALID_REF",
                dry_run=dry_run,
                confirmed=confirm,
                reason=str(exc),
            )

        btrfs_bin = self._which("btrfs") or "btrfs"
        cmd = [btrfs_bin, "subvolume", "delete", str(target_path)]

        if dry_run:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="delete",
                ok=True,
                status="DRY_RUN_OK",
                dry_run=True,
                confirmed=confirm,
                target=str(target_path),
                command_preview=cmd,
                reason="Simulation de suppression réussie (aucune modification effectuée).",
                details={"name": snap_name, "prefix_required": NATIVE_SNAPSHOT_PREFIX},
            )

        if not self.enabled:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="delete",
                ok=False,
                status=STATUS_DISABLED_BY_DEFAULT,
                dry_run=False,
                confirmed=confirm,
                target=str(target_path),
                command_preview=cmd,
                reason="Fournisseur Btrfs désactivé : activation explicite requise avant suppression.",
            )

        if not confirm:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="delete",
                ok=False,
                status="CONFIRMATION_REQUIRED",
                dry_run=False,
                confirmed=False,
                target=str(target_path),
                command_preview=cmd,
                reason="Confirmation explicite (confirm=True) requise pour supprimer un snapshot Btrfs.",
            )

        if not self._which("btrfs"):
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="delete",
                ok=False,
                status=STATUS_UNAVAILABLE,
                dry_run=False,
                confirmed=True,
                target=str(target_path),
                command_preview=cmd,
                reason="Binaire 'btrfs' introuvable.",
            )

        if not target_path.exists():
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="delete",
                ok=False,
                status="NOT_FOUND",
                dry_run=False,
                confirmed=True,
                target=str(target_path),
                command_preview=cmd,
                reason=f"Snapshot Btrfs introuvable : {target_path}",
            )

        try:
            proc = self._runner(cmd, DEFAULT_COMMAND_TIMEOUT_S)
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="delete",
                ok=False,
                status="ERROR",
                dry_run=False,
                confirmed=True,
                target=str(target_path),
                command_preview=cmd,
                reason=f"Échec de suppression Btrfs : {exc}",
            )

        if proc.returncode != 0:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="delete",
                ok=False,
                status="ERROR",
                dry_run=False,
                confirmed=True,
                target=str(target_path),
                command_preview=cmd,
                reason=(proc.stderr or proc.stdout or f"Code de sortie {proc.returncode}").strip(),
            )

        return NativeOperationResult(
            provider_id=self.provider_id,
            snapshot_kind=self.snapshot_kind,
            operation="delete",
            ok=True,
            status="DELETED",
            dry_run=False,
            confirmed=True,
            target=str(target_path),
            command_preview=cmd,
            reason=f"Snapshot Btrfs supprimé : {target_path}",
        )

    def check_restore_conditions(self, ref: str) -> RestoreConditionsResult:
        verify_res = self.verify(ref)
        layout = self._detect_layout()
        blocking: list[str] = list(verify_res.get("errors") or [])
        warnings: list[str] = list(verify_res.get("warnings") or [])

        if not layout["is_btrfs_root"]:
            blocking.append("La racine '/' n'est pas montée en Btrfs.")
        if not layout["has_dedicated_subvol"]:
            blocking.append("Aucun subvolume racine dédié ('@') détecté pour une bascule sûre.")
        if verify_res.get("read_only") is False:
            warnings.append("Le snapshot cible est modifiable (ro=false) : vérifiez son intégrité avant rollback.")

        excluded = list(layout.get("excluded_mounts") or [])
        if "/boot/efi" in excluded:
            warnings.append("La partition /boot/efi n'est pas couverte : vérifiez la compatibilité noyau/EFI après rollback.")
        if "/boot" in excluded:
            warnings.append("La partition /boot est séparée : un noyau différent peut nécessiter une réinstallation depuis un live USB.")
        if "/home" in excluded:
            warnings.append("/home est séparé : vos données personnelles ne seront pas affectées par le rollback racine.")

        return RestoreConditionsResult(
            provider_id=self.provider_id,
            snapshot_kind=self.snapshot_kind,
            ref=str(verify_res.get("ref") or ref),
            eligible=len(blocking) == 0,
            safe_to_auto_restore=False,
            requires_root=True,
            requires_reboot=True,
            status="ELIGIBLE_MANUAL_ONLY" if not blocking else "BLOCKED",
            blocking_reasons=blocking,
            warnings=warnings,
            excluded_mounts=excluded,
            rollback_steps=self.rollback_instructions(ref),
        )

    def rollback_instructions(self, ref: str) -> list[str]:
        target = str(ref)
        return [
            "1. Ne lancez jamais de bascule de subvolume automatiquement depuis deb-slim.",
            "2. Redémarrez sur un environnement de secours (live USB Debian) ou via grub-btrfs si configuré.",
            "3. Montez le volume Btrfs racine de niveau supérieur (subvolid=5) sur /mnt.",
            "4. Renommez le subvolume actuel '@' vers '@.broken' (conservez-le comme filet de sécurité).",
            f"5. Créez un clone inscriptible du snapshot : btrfs subvolume snapshot '{target}' /mnt/@",
            "6. Vérifiez la cohérence de /boot et /boot/efi (noyau/initramfs) et la correspondance /etc/fstab.",
            "7. Démontez /mnt et redémarrez le système.",
        ]
