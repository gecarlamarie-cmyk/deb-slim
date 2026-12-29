"""Fournisseur facultatif de snapshots natifs LVM (désactivé par défaut).

Gère la détection séparée de **LVM thin** (recommandé si déjà provisionné)
et de **LVM thick** (ponctuel uniquement, risque d'invalidation).
Ce module est strictement indépendant des snapshots logiques ``dpkg``
(``deb_slim.snapshot``) et ne modifie jamais le partitionnement.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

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
    find_mount,
    is_owned_native_snapshot_name,
    parse_proc_mounts,
    run_safe_command,
    validate_native_snapshot_name,
)

LVM_THIN_MAX_DATA_PERCENT = 80.0
LVM_THIN_MAX_METADATA_PERCENT = 80.0
LVM_DEFAULT_THICK_SIZE_MB = 2048  # 2 Gio par défaut pour snapshot thick ponctuel

_MAPPER_LV_RE = re.compile(r"^/dev/mapper/(.+)-(.+)$")
_DEV_VG_LV_RE = re.compile(r"^/dev/([^/]+)/([^/]+)$")

LVM_LIMITS: tuple[str, ...] = (
    "Désactivé par défaut tant qu'il n'est pas validé sur une VM Debian 13 LVM réelle.",
    "Ne couvre pas /boot ni /boot/efi lorsqu'ils sont montés hors LVM (cas standard Debian 13).",
    "Ne couvre pas /home s'il réside sur un LV séparé (préserve les données utilisateur au rollback).",
    "LVM thin : une saturation data_percent ou metadata_percent à 100 % peut figer le système racine.",
    "LVM thick : si la réserve -L est dépassée, LVM marque irréversiblement le snapshot comme 'invalid'.",
    "Aucun rollback automatique : 'lvconvert --merge' exige une action root et un redémarrage.",
)


def _parse_vg_lv_from_device(device: str) -> tuple[str, str] | None:
    """Extrait ``(vg_name, lv_name)`` depuis ``/dev/mapper/<vg>-<lv>`` ou ``/dev/<vg>/<lv>``."""
    raw = str(device or "").strip()
    if not raw.startswith("/dev/"):
        return None
    if raw.startswith("/dev/mapper/"):
        body = raw[len("/dev/mapper/"):]
        if body == "control" or "-" not in body:
            return None
        # LVM échappe '-' littéral en '--' dans /dev/mapper/.
        sentinel = "\x00"
        safe = body.replace("--", sentinel)
        parts = safe.split("-")
        if len(parts) != 2:
            return None
        vg = parts[0].replace(sentinel, "-")
        lv = parts[1].replace(sentinel, "-")
        if not vg or not lv:
            return None
        return vg, lv
    match = _DEV_VG_LV_RE.match(raw)
    if match:
        vg, lv = match.group(1), match.group(2)
        if vg in ("disk", "block", "mapper", "pts", "shm"):
            return None
        return vg, lv
    return None


def _parse_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(str(value).strip().rstrip("%"))
    except ValueError:
        return None


def _parse_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(float(str(value).strip().rstrip("bB")))
    except ValueError:
        return None


def _parse_lvm_json_rows(stdout: str, key: str) -> list[dict[str, Any]]:
    data = json.loads(stdout)
    reports = data.get("report")
    if not isinstance(reports, list) or not reports:
        return []
    rows = reports[0].get(key)
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, dict)]


class LvmSnapshotProvider(SnapshotProvider):
    """Fournisseur LVM (détection thin pool et thick) strictement opt-in."""

    enabled_by_default: bool = False
    live_tested: bool = False

    def __init__(
        self,
        *,
        enabled: bool = False,
        source_mountpoint: str = "/",
        thin_max_data_percent: float = LVM_THIN_MAX_DATA_PERCENT,
        thin_max_metadata_percent: float = LVM_THIN_MAX_METADATA_PERCENT,
        thick_snapshot_size_mb: int = LVM_DEFAULT_THICK_SIZE_MB,
        mounts_path: Path | str = "/proc/mounts",
        which_fn: Callable[[str], str | None] = shutil.which,
        runner: CommandRunner = run_safe_command,
    ) -> None:
        super().__init__(enabled=enabled)
        self.source_mountpoint = source_mountpoint
        self.thin_max_data_percent = float(thin_max_data_percent)
        self.thin_max_metadata_percent = float(thin_max_metadata_percent)
        self.thick_snapshot_size_mb = max(64, int(thick_snapshot_size_mb))
        self.mounts_path = Path(mounts_path)
        self._which = which_fn
        self._runner = runner

    @property
    def provider_id(self) -> str:
        return "lvm"

    @property
    def snapshot_kind(self) -> str:
        return "native_lvm"

    def _detect_binaries(self) -> dict[str, str | None]:
        return {
            name: self._which(name)
            for name in ("lvs", "vgs", "lvcreate", "lvremove")
        }

    def _detect_mounts_layout(self) -> dict[str, Any]:
        entries = parse_proc_mounts(self.mounts_path)
        root_mount = find_mount(entries, self.source_mountpoint)
        boot_mount = find_mount(entries, "/boot")
        efi_mount = find_mount(entries, "/boot/efi")
        home_mount = find_mount(entries, "/home")

        root_device = root_mount.device if root_mount else None
        vg_lv = _parse_vg_lv_from_device(root_device or "")
        excluded: list[str] = []
        if efi_mount is not None:
            excluded.append("/boot/efi")
        if boot_mount is not None:
            excluded.append("/boot")
        if home_mount is not None and home_mount.device != root_device:
            excluded.append("/home")

        return {
            "root_device": root_device,
            "root_fstype": root_mount.fstype if root_mount else None,
            "vg_name": vg_lv[0] if vg_lv else None,
            "lv_name": vg_lv[1] if vg_lv else None,
            "is_lvm_root": vg_lv is not None,
            "boot_device": boot_mount.device if boot_mount else None,
            "efi_device": efi_mount.device if efi_mount else None,
            "home_device": home_mount.device if home_mount else None,
            "excluded_mounts": excluded,
        }

    def _query_lvs(self, vg_name: str | None = None) -> tuple[list[dict[str, Any]], str | None]:
        lvs_bin = self._which("lvs")
        if not lvs_bin:
            return [], "Binaire 'lvs' introuvable."
        cmd = [
            lvs_bin,
            "--reportformat",
            "json",
            "--units",
            "b",
            "--nosuffix",
            "-o",
            "vg_name,lv_name,lv_attr,segtype,pool_lv,origin,lv_size,data_percent,metadata_percent,snap_percent",
        ]
        if vg_name:
            cmd.append(vg_name)
        try:
            proc = self._runner(cmd, DEFAULT_COMMAND_TIMEOUT_S)
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
            return [], f"Échec lvs : {exc}"
        if proc.returncode != 0:
            return [], (proc.stderr or proc.stdout or f"lvs code {proc.returncode}").strip()
        try:
            return _parse_lvm_json_rows(proc.stdout, "lv"), None
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return [], f"Sortie JSON lvs invalide : {exc}"

    def _query_vg_free_bytes(self, vg_name: str) -> tuple[int | None, str | None]:
        vgs_bin = self._which("vgs")
        if not vgs_bin:
            return None, "Binaire 'vgs' introuvable."
        cmd = [
            vgs_bin,
            "--reportformat",
            "json",
            "--units",
            "b",
            "--nosuffix",
            "-o",
            "vg_name,vg_free,vg_size",
            vg_name,
        ]
        try:
            proc = self._runner(cmd, DEFAULT_COMMAND_TIMEOUT_S)
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
            return None, f"Échec vgs : {exc}"
        if proc.returncode != 0:
            return None, (proc.stderr or proc.stdout or f"vgs code {proc.returncode}").strip()
        try:
            rows = _parse_lvm_json_rows(proc.stdout, "vg")
            if not rows:
                return None, f"VG '{vg_name}' introuvable."
            return _parse_int(rows[0].get("vg_free")), None
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return None, f"Sortie JSON vgs invalide : {exc}"

    def _inspect_root_lv(self, layout: dict[str, Any]) -> tuple[dict[str, Any] | None, list[dict[str, Any]], str | None]:
        vg_name = layout.get("vg_name")
        lv_name = layout.get("lv_name")
        if not vg_name or not lv_name:
            return None, [], "La racine '/' ne semble pas montée sur un volume logique LVM."
        rows, err = self._query_lvs(vg_name)
        if err:
            return None, [], err
        root_row = next(
            (r for r in rows if r.get("vg_name") == vg_name and r.get("lv_name") == lv_name),
            None,
        )
        if root_row is None:
            return None, rows, f"Volume logique racine '{vg_name}/{lv_name}' introuvable dans lvs."
        return root_row, rows, None

    def check_space(
        self,
        *,
        required_free_bytes: int | None = None,
        max_used_percent: float | None = None,
    ) -> dict[str, Any]:
        layout = self._detect_mounts_layout()
        if not layout["is_lvm_root"]:
            return {
                "ok": False,
                "mode": None,
                "reason": "La racine '/' n'est pas sur LVM.",
                "warnings": [],
            }

        root_row, all_rows, err = self._inspect_root_lv(layout)
        if err or root_row is None:
            return {
                "ok": False,
                "mode": None,
                "reason": err or "Impossible d'inspecter le LV racine.",
                "warnings": [],
            }

        segtype = str(root_row.get("segtype") or "").strip().lower()
        pool_lv = str(root_row.get("pool_lv") or "").strip()
        is_thin = segtype == "thin" or bool(pool_lv)
        warnings: list[str] = []

        if is_thin:
            max_data = self.thin_max_data_percent if max_used_percent is None else float(max_used_percent)
            max_meta = self.thin_max_metadata_percent if max_used_percent is None else float(max_used_percent)
            pool_row = next(
                (r for r in all_rows if r.get("vg_name") == layout["vg_name"] and r.get("lv_name") == pool_lv),
                root_row,
            )
            data_pct = _parse_float(pool_row.get("data_percent"))
            meta_pct = _parse_float(pool_row.get("metadata_percent"))
            if data_pct is None or meta_pct is None:
                return {
                    "ok": False,
                    "mode": "thin",
                    "pool_lv": pool_lv or None,
                    "data_percent": data_pct,
                    "metadata_percent": meta_pct,
                    "max_data_percent": max_data,
                    "max_metadata_percent": max_meta,
                    "reason": "Métriques thin pool incomplètes (data_percent/metadata_percent manquantes).",
                    "warnings": warnings,
                }
            ok = data_pct < max_data and meta_pct < max_meta
            reason = "Espace thin pool LVM suffisant."
            if data_pct >= max_data:
                reason = f"Saturation data thin pool ({data_pct}% >= seuil {max_data}%)."
            elif meta_pct >= max_meta:
                reason = f"Saturation metadata thin pool ({meta_pct}% >= seuil {max_meta}%)."
            return {
                "ok": ok,
                "mode": "thin",
                "pool_lv": pool_lv or None,
                "data_percent": data_pct,
                "metadata_percent": meta_pct,
                "max_data_percent": max_data,
                "max_metadata_percent": max_meta,
                "reason": reason,
                "warnings": warnings,
            }

        # Mode LVM classique (thick)
        needed = (
            self.thick_snapshot_size_mb * 1024 * 1024
            if required_free_bytes is None
            else int(required_free_bytes)
        )
        vg_free, vg_err = self._query_vg_free_bytes(str(layout["vg_name"]))
        if vg_err or vg_free is None:
            return {
                "ok": False,
                "mode": "thick",
                "vg_free_bytes": None,
                "required_free_bytes": needed,
                "reason": vg_err or "Espace libre VG indéterminable.",
                "warnings": warnings,
            }

        warnings.append(
            "LVM thick : un seul snapshot simultané recommandé (amplification d'écriture et risque d'invalidation)."
        )
        ok = vg_free >= needed
        return {
            "ok": ok,
            "mode": "thick",
            "vg_free_bytes": vg_free,
            "required_free_bytes": needed,
            "snapshot_size_mb": max(64, needed // (1024 * 1024)),
            "reason": (
                "Espace libre VG suffisant pour un snapshot LVM thick ponctuel."
                if ok
                else f"Espace libre VG insuffisant ({vg_free} < {needed} octets)."
            ),
            "warnings": warnings,
        }

    def probe(self) -> ProviderProbeResult:
        binaries = self._detect_binaries()
        missing = [name for name, path in binaries.items() if not path]
        layout = self._detect_mounts_layout()
        warnings: list[str] = []

        if not self.live_tested:
            warnings.append("Fournisseur non testé en direct sur une VM Debian 13 LVM réelle.")
        if "/boot/efi" in layout["excluded_mounts"]:
            warnings.append("/boot/efi est hors LVM et ne sera pas couvert par le snapshot.")
        if "/boot" in layout["excluded_mounts"]:
            warnings.append("/boot est hors LVM : risque de désalignement noyau/initramfs au merge.")
        if "/home" in layout["excluded_mounts"]:
            warnings.append("/home est séparé du LV racine et ne sera pas affecté par le rollback.")

        capabilities = ProviderCapabilities(
            supports_dry_run=True,
            supports_read_only_snapshots=False,
            supports_multiple_snapshots=False,
            supports_space_check=True,
            supports_auto_rollback=False,
            requires_root=True,
            requires_reboot_for_rollback=True,
            modifies_partitioning=False,
        )

        if missing:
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
                reason=f"Outils LVM manquants (paquet lvm2) : {', '.join(missing)}.",
                detected_binaries=binaries,
                layout=layout,
                capabilities=capabilities,
                warnings=warnings,
                limits=list(LVM_LIMITS),
            )

        if not layout["is_lvm_root"]:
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
                reason=f"La racine '{self.source_mountpoint}' n'est pas montée sur un LV LVM ({layout['root_device'] or 'inconnu'}).",
                detected_binaries=binaries,
                layout=layout,
                capabilities=capabilities,
                warnings=warnings,
                limits=list(LVM_LIMITS),
            )

        space = self.check_space()
        lvm_mode = space.get("mode")
        layout["lvm_mode"] = lvm_mode
        if lvm_mode == "thin":
            capabilities.supports_multiple_snapshots = True
            capabilities.supports_read_only_snapshots = True
        elif lvm_mode == "thick":
            warnings.extend(space.get("warnings") or [])

        if not space.get("ok"):
            return ProviderProbeResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                enabled=self.enabled,
                enabled_by_default=self.enabled_by_default,
                live_tested=self.live_tested,
                status=STATUS_INSUFFICIENT_SPACE,
                available=lvm_mode is not None,
                ready_for_create=False,
                support_state="EXPERIMENTAL_DISABLED" if not self.enabled else "EXPERIMENTAL",
                reason=str(space.get("reason") or "Espace LVM insuffisant."),
                detected_binaries=binaries,
                layout=layout,
                space=space,
                capabilities=capabilities,
                warnings=warnings,
                limits=list(LVM_LIMITS),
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
                reason=f"Environnement LVM ({lvm_mode}) détecté, mais le fournisseur est désactivé par défaut.",
                detected_binaries=binaries,
                layout=layout,
                space=space,
                capabilities=capabilities,
                warnings=warnings,
                limits=list(LVM_LIMITS),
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
            reason=f"Fournisseur LVM ({lvm_mode}) prêt.",
            detected_binaries=binaries,
            layout=layout,
            space=space,
            capabilities=capabilities,
            warnings=warnings,
            limits=list(LVM_LIMITS),
        )

    def _resolve_ref(self, ref_or_name: str, default_vg: str | None = None) -> tuple[str, str]:
        raw = str(ref_or_name or "").strip()
        if "/" in raw:
            parts = raw.split("/")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValueError(f"Référence LVM invalide : {raw!r}")
            vg_name, lv_name = parts
        else:
            if not default_vg:
                layout = self._detect_mounts_layout()
                default_vg = layout.get("vg_name")
            if not default_vg:
                raise ValueError("Impossible de déterminer le Volume Group (VG) LVM.")
            vg_name, lv_name = default_vg, raw

        validated_lv = validate_native_snapshot_name(lv_name)
        return vg_name, validated_lv

    def _build_create_command(
        self,
        *,
        lvcreate_bin: str,
        vg_name: str,
        lv_name: str,
        snap_name: str,
        lvm_mode: str | None,
        size_mb: int,
    ) -> list[str]:
        origin = f"{vg_name}/{lv_name}"
        if lvm_mode == "thin":
            return [lvcreate_bin, "-s", "--name", snap_name, origin]
        return [lvcreate_bin, "-s", "-L", f"{size_mb}M", "-n", snap_name, origin]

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
            snap_name = validate_native_snapshot_name(name)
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

        size_mb = max(64, int(options.get("size_mb", self.thick_snapshot_size_mb)))
        probe_res = self.probe()
        vg_name = probe_res.layout.get("vg_name") or "<vg>"
        lv_name = probe_res.layout.get("lv_name") or "<lv>"
        lvm_mode = probe_res.layout.get("lvm_mode") or "thick"
        lvcreate_bin = probe_res.detected_binaries.get("lvcreate") or "lvcreate"
        cmd = self._build_create_command(
            lvcreate_bin=lvcreate_bin,
            vg_name=vg_name,
            lv_name=lv_name,
            snap_name=snap_name,
            lvm_mode=lvm_mode,
            size_mb=size_mb,
        )
        target = f"{vg_name}/{snap_name}"

        if dry_run:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="create",
                ok=probe_res.available,
                status="DRY_RUN_OK" if probe_res.available else probe_res.status,
                dry_run=True,
                confirmed=confirm,
                target=target,
                command_preview=cmd,
                reason=(
                    f"Simulation : {probe_res.reason}"
                    if not probe_res.available
                    else f"Simulation réussie ({lvm_mode}, aucune modification effectuée)."
                ),
                warnings=list(probe_res.warnings),
                space=dict(probe_res.space),
                details={"name": snap_name, "lvm_mode": lvm_mode, "enabled": self.enabled},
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
                target=target,
                command_preview=cmd,
                reason="Fournisseur LVM désactivé : activation explicite requise avant création réelle.",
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
                target=target,
                command_preview=cmd,
                reason="Confirmation explicite (confirm=True) requise pour créer un snapshot LVM.",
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
                target=target,
                command_preview=cmd,
                reason=probe_res.reason,
                warnings=list(probe_res.warnings),
                space=dict(probe_res.space),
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
                target=target,
                command_preview=cmd,
                reason=f"Échec d'exécution lvcreate : {exc}",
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
                target=target,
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
            target=target,
            command_preview=cmd,
            reason=f"Snapshot LVM ({lvm_mode}) créé : {target}",
            warnings=list(probe_res.warnings),
            space=dict(probe_res.space),
            details={"name": snap_name, "lvm_mode": lvm_mode},
        )

    def _is_row_invalid(self, row: dict[str, Any]) -> bool:
        attr = str(row.get("lv_attr") or "")
        snap_pct = _parse_float(row.get("snap_percent"))
        # Dans lv_attr LVM, 'I' en position 5 (index 4) indique un snapshot invalidé.
        if len(attr) >= 5 and attr[4] == "I":
            return True
        if snap_pct is not None and snap_pct >= 100.0:
            return True
        return False

    def list(self) -> list[NativeSnapshotInfo]:
        layout = self._detect_mounts_layout()
        if not layout["is_lvm_root"]:
            return []
        rows, err = self._query_lvs(str(layout["vg_name"]))
        if err:
            return []
        items: list[NativeSnapshotInfo] = []
        for row in rows:
            lv_name = str(row.get("lv_name") or "")
            origin = str(row.get("origin") or "")
            if not origin or not is_owned_native_snapshot_name(lv_name):
                continue
            vg_name = str(row.get("vg_name") or layout["vg_name"])
            invalid = self._is_row_invalid(row)
            items.append(
                NativeSnapshotInfo(
                    provider_id=self.provider_id,
                    snapshot_kind=self.snapshot_kind,
                    ref=f"{vg_name}/{lv_name}",
                    name=lv_name,
                    source=f"{vg_name}/{origin}",
                    read_only="r" in str(row.get("lv_attr") or "")[:2],
                    status="INVALID" if invalid else "OK",
                    size_bytes=_parse_int(row.get("lv_size")),
                    metadata={
                        "segtype": row.get("segtype"),
                        "lv_attr": row.get("lv_attr"),
                        "snap_percent": _parse_float(row.get("snap_percent")),
                        "data_percent": _parse_float(row.get("data_percent")),
                        "metadata_percent": _parse_float(row.get("metadata_percent")),
                    },
                )
            )
        return sorted(items, key=lambda s: s.name)

    def verify(self, ref: str) -> dict[str, Any]:
        layout = self._detect_mounts_layout()
        try:
            vg_name, lv_name = self._resolve_ref(ref, default_vg=layout.get("vg_name"))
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

        target = f"{vg_name}/{lv_name}"
        rows, err = self._query_lvs(vg_name)
        if err:
            return {
                "provider_id": self.provider_id,
                "snapshot_kind": self.snapshot_kind,
                "ref": target,
                "name": lv_name,
                "valid": False,
                "status": STATUS_UNAVAILABLE,
                "errors": [err],
                "warnings": [],
                "mixed_with_dpkg_snapshots": False,
            }

        row = next(
            (r for r in rows if r.get("vg_name") == vg_name and r.get("lv_name") == lv_name),
            None,
        )
        if row is None:
            return {
                "provider_id": self.provider_id,
                "snapshot_kind": self.snapshot_kind,
                "ref": target,
                "name": lv_name,
                "valid": False,
                "status": "NOT_FOUND",
                "errors": [f"Snapshot LVM introuvable : {target}"],
                "warnings": [],
                "mixed_with_dpkg_snapshots": False,
            }

        errors: list[str] = []
        warnings: list[str] = []
        if not row.get("origin"):
            errors.append(f"Le volume '{target}' n'est pas un snapshot LVM (champ origin vide).")
        if self._is_row_invalid(row):
            errors.append(f"Snapshot LVM '{target}' marqué INVALID (débordement COW irréversible).")

        snap_pct = _parse_float(row.get("snap_percent"))
        if snap_pct is not None and 80.0 <= snap_pct < 100.0:
            warnings.append(f"Snapshot thick fortement rempli ({snap_pct}%) : risque d'invalidation proche.")

        return {
            "provider_id": self.provider_id,
            "snapshot_kind": self.snapshot_kind,
            "ref": target,
            "name": lv_name,
            "origin": row.get("origin"),
            "valid": len(errors) == 0,
            "status": "OK" if not errors else "INVALID",
            "lv_attr": row.get("lv_attr"),
            "snap_percent": snap_pct,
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
        layout = self._detect_mounts_layout()
        try:
            vg_name, lv_name = self._resolve_ref(ref, default_vg=layout.get("vg_name"))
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

        target = f"{vg_name}/{lv_name}"
        lvremove_bin = self._which("lvremove") or "lvremove"
        cmd = [lvremove_bin, "-f", target]

        if dry_run:
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="delete",
                ok=True,
                status="DRY_RUN_OK",
                dry_run=True,
                confirmed=confirm,
                target=target,
                command_preview=cmd,
                reason="Simulation de suppression réussie (aucune modification effectuée).",
                details={"name": lv_name, "prefix_required": NATIVE_SNAPSHOT_PREFIX},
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
                target=target,
                command_preview=cmd,
                reason="Fournisseur LVM désactivé : activation explicite requise avant suppression.",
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
                target=target,
                command_preview=cmd,
                reason="Confirmation explicite (confirm=True) requise pour supprimer un snapshot LVM.",
            )

        if not self._which("lvremove"):
            return NativeOperationResult(
                provider_id=self.provider_id,
                snapshot_kind=self.snapshot_kind,
                operation="delete",
                ok=False,
                status=STATUS_UNAVAILABLE,
                dry_run=False,
                confirmed=True,
                target=target,
                command_preview=cmd,
                reason="Binaire 'lvremove' introuvable.",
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
                target=target,
                command_preview=cmd,
                reason=f"Échec lvremove : {exc}",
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
                target=target,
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
            target=target,
            command_preview=cmd,
            reason=f"Snapshot LVM supprimé : {target}",
        )

    def check_restore_conditions(self, ref: str) -> RestoreConditionsResult:
        verify_res = self.verify(ref)
        layout = self._detect_mounts_layout()
        blocking: list[str] = list(verify_res.get("errors") or [])
        warnings: list[str] = list(verify_res.get("warnings") or [])

        if not layout["is_lvm_root"]:
            blocking.append("La racine '/' n'est pas montée sur LVM.")

        space = self.check_space() if layout["is_lvm_root"] else {"ok": False}
        if space.get("mode") == "thin" and not space.get("ok"):
            blocking.append(str(space.get("reason") or "Thin pool LVM saturé."))

        excluded = list(layout.get("excluded_mounts") or [])
        if "/boot/efi" in excluded:
            warnings.append("/boot/efi est hors LVM : vérifiez la compatibilité noyau/EFI après fusion.")
        if "/boot" in excluded:
            warnings.append("/boot est hors LVM : un désalignement noyau/initramfs peut nécessiter un live USB.")
        if "/home" in excluded:
            warnings.append("/home est séparé du LV racine : vos données utilisateur ne seront pas modifiées.")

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
            "1. Ne lancez jamais lvconvert --merge automatiquement depuis deb-slim.",
            f"2. Vérifiez l'état sain du snapshot : lvs {target}",
            "3. Assurez-vous que vos fichiers importants sur / sont sauvegardés (la fusion est destructive et consomme le snapshot).",
            f"4. En tant que root, programmez la fusion : lvconvert --merge {target}",
            "5. Redémarrez le système pour que LVM fusionne le volume racine avant le montage.",
            "6. Vérifiez la cohérence de /boot et /boot/efi après redémarrage.",
        ]
