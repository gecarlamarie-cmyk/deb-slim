"""Moteur de snapshot deb-slim v2.0 avec compatibilité de lecture v1.

Un snapshot logique dpkg v2 enregistre :
- Les paquets installés et leurs versions/architectures exactes (`packages.tsv`)
- Les sélections `manual`, `auto` et `hold` (`selections/`)
- Les dépôts et préférences APT expurgés de tout identifiant (`apt/`)
- Les noyaux installés, le noyau actif et les métadonnées système (`system/`)
- La configuration effective des règles/protections deb-slim (`deb_slim/`)
- Optionnellement des fichiers de configuration explicitement sélectionnés (`configs/`),
  strictement filtrés (jamais de secrets ni de clés privées)
- Le résumé des opérations précédentes (`deb_slim/operations.json`)
- Les empreintes SHA-256 de chaque fichier et du manifeste canonique (`manifest.json`)

IMPORTANT : Un snapshot logique dpkg NE PERMET PAS une restauration intégrale
du système (`full_system_restore_capable` est toujours `False`). Il ne couvre
ni `/home`, ni les bases de données, ni `/opt`, ni les fichiers `/etc` non
sélectionnés, ni les versions de paquets absentes des dépôts APT.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from deb_slim.meta_detector import GNOME_CRITICAL_PACKAGES, detect_meta_packages
from deb_slim.version import VERSION

_logger = logging.getLogger("deb-slim")

SCHEMA_VERSION = "2.0"
LEGACY_SCHEMA_VERSION = "1.0-legacy"

DEFAULT_SNAPSHOT_DIR = Path("/var/backups/deb-slim")
FALLBACK_SNAPSHOT_DIR = Path.home() / ".local" / "share" / "deb-slim" / "snapshots"
SNAPSHOT_RETENTION_DAYS = 30
MIN_KEEP_HEALTHY = 1
STAGING_ORPHAN_GRACE_MINUTES = 60
MAX_ID_ATTEMPTS = 5
MAX_MANIFEST_BYTES = 2 * 1024 * 1024  # 2 Mio
MAX_RULES_COPY_BYTES = 1 * 1024 * 1024  # 1 Mio
MAX_APT_FILE_BYTES = 512 * 1024  # 512 Kio
MAX_CONFIG_FILE_BYTES = 1 * 1024 * 1024  # 1 Mio
MAX_CONFIG_TOTAL_BYTES = 10 * 1024 * 1024  # 10 Mio
MAX_CONFIG_FILES = 100
MAX_HISTORY_ENTRIES = 20

STATE_COMPLETE = "COMPLETE"
STATE_DEGRADED = "DEGRADED"
STATE_INCOMPLETE = "INCOMPLETE"
STATE_CORRUPTED = "CORRUPTED"
STATE_LEGACY_V1 = "LEGACY_V1"
STATE_UNSUPPORTED_SCHEMA = "UNSUPPORTED_SCHEMA"
STATE_NOT_FOUND = "NOT_FOUND"

_VALID_STATES = frozenset({STATE_COMPLETE, STATE_DEGRADED, STATE_LEGACY_V1})

SNAPSHOT_ID_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{6}Z)-([0-9a-f]{8})$")
LEGACY_TIMESTAMP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}_\d{6})(?:_([0-9]+))?$")

# URL avec identifiants (user:pass@host) à expurger dans les sources APT
_URL_CREDENTIALS_RE = re.compile(r"(https?|ftp|ssh|sftp)://[^/\s:@]+:[^/\s@]*@", re.IGNORECASE)
_PRIVATE_KEY_MARKER_RE = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

# Chemins / motifs absolument interdits lors de la sauvegarde sélective de configs
_FORBIDDEN_CONFIG_PREFIXES: tuple[str, ...] = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ssl/private",
    "/etc/apt/auth.conf",
    "/etc/NetworkManager/system-connections",
    "/etc/ssh/ssh_host_",
    "/proc",
    "/sys",
    "/dev",
)
_FORBIDDEN_CONFIG_PARTS: frozenset[str] = frozenset({
    ".ssh",
    "keyrings",
    "private",
})
_FORBIDDEN_CONFIG_NAMES: frozenset[str] = frozenset({
    ".git-credentials",
    ".netrc",
    ".pgpass",
    ".env",
    "auth.conf",
    "shadow",
    "gshadow",
    "sudoers",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
})
_FORBIDDEN_CONFIG_SUFFIXES: tuple[str, ...] = (
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
)

_APT_SOURCES_DIR_DEFAULT = Path("/etc/apt")
_REBOOT_REQUIRED_FILE = Path("/var/run/reboot-required")
_REBOOT_REQUIRED_PKGS = Path("/var/run/reboot-required.pkgs")
_OS_RELEASE_FILE = Path("/etc/os-release")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _snapshots_subdir(base_dir: Path) -> Path:
    return base_dir / "snapshots"


def _staging_subdir(base_dir: Path) -> Path:
    return base_dir / ".staging"


def _trash_subdir(base_dir: Path) -> Path:
    return base_dir / ".trash"


def _pins_file(base_dir: Path) -> Path:
    return base_dir / "pins.json"


def _select_snapshot_dir(snapshot_dir: Path | None = None, *, for_write: bool = False) -> Path:
    """Sélectionne le dossier de snapshots.

    En contexte privilégié (uid=0) sans chemin explicite, aucun repli silencieux
    vers `~/.local/share/...` n'est effectué en écriture.
    """
    if snapshot_dir is not None:
        return Path(snapshot_dir)

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        DEFAULT_SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True, mode=0o750)
        if for_write:
            fd, tmp_name = tempfile.mkstemp(dir=str(DEFAULT_SNAPSHOT_DIR), prefix=".write_test.")
            os.close(fd)
            Path(tmp_name).unlink(missing_ok=True)
        else:
            test_file = DEFAULT_SNAPSHOT_DIR / ".write_test"
            try:
                test_file.touch()
                test_file.unlink()
            except OSError:
                if not is_root:
                    raise
        return DEFAULT_SNAPSHOT_DIR
    except OSError as exc:
        if is_root and for_write:
            raise RuntimeError(
                f"Dossier de snapshots privilégié inaccessible ({DEFAULT_SNAPSHOT_DIR}) : {exc}"
            ) from exc
        if is_root and DEFAULT_SNAPSHOT_DIR.is_dir():
            return DEFAULT_SNAPSHOT_DIR
        FALLBACK_SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True, mode=0o750)
        return FALLBACK_SNAPSHOT_DIR


def get_snapshot_dir(snapshot_dir: Path | None = None) -> Path:
    """Retourne le dossier de snapshots effectivement utilisé."""
    return _select_snapshot_dir(snapshot_dir, for_write=False)


def is_valid_snapshot_id(snapshot_id: str) -> bool:
    """Valide un identifiant v2 ou un timestamp legacy v1 (aucun traversal possible)."""
    if not isinstance(snapshot_id, str) or not snapshot_id:
        return False
    return bool(SNAPSHOT_ID_RE.match(snapshot_id) or LEGACY_TIMESTAMP_RE.match(snapshot_id))


def _parse_snapshot_timestamp(identifier: str) -> datetime | None:
    """Valide strictement un ID v2 ou un timestamp legacy v1 et retourne sa date UTC."""
    if not isinstance(identifier, str):
        return None
    m_v2 = SNAPSHOT_ID_RE.match(identifier)
    if m_v2:
        try:
            return datetime.strptime(m_v2.group(1), "%Y-%m-%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    m_v1 = LEGACY_TIMESTAMP_RE.match(identifier)
    if m_v1:
        try:
            return datetime.strptime(m_v1.group(1), "%Y-%m-%d_%H%M%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _fsync_dir(path: Path) -> None:
    """Fsync un répertoire pour garantir la persistance des renommages POSIX."""
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        # Certains systèmes de fichiers virtuels ne supportent pas fsync sur dossier.
        pass


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o640) -> None:
    """Écrit un fichier binaire de façon atomique avec fsync et mode restrictif."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def _atomic_write_text(path: Path, content: str, mode: int = 0o640) -> None:
    _atomic_write_bytes(path, content.encode("utf-8"), mode=mode)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> tuple[str, int]:
    """Calcule (sha256_hex, size_bytes) d'un fichier régulier sans suivre les symlinks."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    digest = hashlib.sha256()
    total = 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Non-regular file: {path}")
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest(), total


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    """Sérialisation JSON canonique utilisée pour l'empreinte du manifeste."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _compute_manifest_digest(manifest: dict[str, Any]) -> str:
    clone = dict(manifest)
    integrity = dict(clone.get("integrity") or {})
    integrity["manifest_canonical_sha256"] = None
    clone["integrity"] = integrity
    return _sha256_bytes(_canonical_json_bytes(clone))


def _safe_rmtree(path: Path, *, expected_parent: Path) -> None:
    """Supprime récursivement un dossier strictement situé sous expected_parent sans suivre les symlinks."""
    parent_resolved = expected_parent.resolve()
    if path.is_symlink():
        path.unlink(missing_ok=True)
        return
    try:
        resolved = path.resolve()
    except OSError:
        return
    if resolved == parent_resolved or parent_resolved not in resolved.parents:
        raise ValueError(f"Refus de suppression hors répertoire autorisé : {path}")
    shutil.rmtree(path, ignore_errors=False)


def _dir_size_bytes(path: Path) -> int:
    """Calcule la taille totale d'un dossier de snapshot sans suivre les symlinks."""
    if not path.exists() or path.is_symlink():
        return 0
    total = 0
    for root, dirs, files in os.walk(path, followlinks=False):
        root_p = Path(root)
        # Ne jamais descendre dans un symlink de répertoire
        dirs[:] = [d for d in dirs if not (root_p / d).is_symlink()]
        for fname in files:
            fpath = root_p / fname
            try:
                st = os.lstat(fpath)
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
            except OSError:
                continue
    return total


def _reserve_staging_dir(base_dir: Path) -> tuple[str, Path]:
    """Réserve atomiquement un identifiant unique dans .staging/ (sans TOCTOU)."""
    staging_root = _staging_subdir(base_dir)
    snapshots_root = _snapshots_subdir(base_dir)
    trash_root = _trash_subdir(base_dir)
    staging_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    snapshots_root.mkdir(parents=True, exist_ok=True, mode=0o750)
    try:
        os.chmod(staging_root, 0o700)
    except OSError:
        pass

    base_ts = _utc_now().strftime("%Y-%m-%dT%H%M%SZ")
    for _ in range(MAX_ID_ATTEMPTS):
        snap_id = f"{base_ts}-{secrets.token_hex(4)}"
        if (snapshots_root / snap_id).exists() or (trash_root / snap_id).exists():
            continue
        candidate = staging_root / snap_id
        try:
            os.mkdir(str(candidate), 0o700)
            return snap_id, candidate
        except FileExistsError:
            continue
    raise RuntimeError("Impossible de réserver un identifiant de snapshot unique après plusieurs tentatives.")


def _parse_packages_tsv(text: str) -> list[dict[str, str]]:
    """Parse un packages.tsv v2 (6 colonnes) ou legacy v1 (3 colonnes)."""
    rows: list[dict[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = raw_line.split("\t")
        if len(parts) >= 4:
            # v2 : Package, Architecture, Version, Status, [Priority], [Source]
            rows.append({
                "package": parts[0].strip(),
                "arch": parts[1].strip(),
                "version": parts[2].strip(),
                "status": parts[3].strip(),
                "priority": parts[4].strip() if len(parts) >= 5 else "",
                "source": parts[5].strip() if len(parts) >= 6 else "",
            })
        elif len(parts) == 3:
            # v1 : Package, Version, Status
            rows.append({
                "package": parts[0].strip(),
                "arch": "",
                "version": parts[1].strip(),
                "status": parts[2].strip(),
                "priority": "",
                "source": "",
            })
    return rows


def _is_installed_status(status: str) -> bool:
    return "install ok installed" in status


def _is_hold_status(status: str) -> bool:
    tokens = status.strip().split()
    return bool(tokens and tokens[0] == "hold")


def _sort_lines(text: str) -> list[str]:
    return sorted({line.strip() for line in text.splitlines() if line.strip()})


def redact_apt_text(text: str) -> tuple[str, bool]:
    """Expurge tout identifiant `user:pass@` dans un fichier de dépôt APT."""
    redacted_text, count = _URL_CREDENTIALS_RE.subn(r"\1://[REDACTED]@", text)
    return redacted_text, count > 0


def _collect_apt_info(apt_root: Path = _APT_SOURCES_DIR_DEFAULT) -> tuple[dict[str, Any], dict[str, bytes], list[str]]:
    """Collecte les sources et préférences APT en lecture seule avec expurgation des secrets."""
    warnings: list[str] = []
    sources_meta: list[dict[str, Any]] = []
    prefs_meta: list[dict[str, Any]] = []
    keyrings_meta: list[dict[str, Any]] = []
    files_to_store: dict[str, bytes] = {}
    any_redacted = False

    candidates: list[tuple[str, Path]] = []
    main_list = apt_root / "sources.list"
    if main_list.is_file() and not main_list.is_symlink():
        candidates.append(("sources.list", main_list))
    sources_d = apt_root / "sources.list.d"
    if sources_d.is_dir() and not sources_d.is_symlink():
        for entry in sorted(sources_d.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.suffix in (".list", ".sources"):
                candidates.append((f"sources.list.d__{entry.name}", entry))

    for stored_name, path in candidates:
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > MAX_APT_FILE_BYTES:
                warnings.append(f"Source APT ignorée (taille > {MAX_APT_FILE_BYTES} o) : {path.name}")
                continue
            raw = path.read_bytes().decode("utf-8", errors="replace")
            cleaned, redacted = redact_apt_text(raw)
            if redacted:
                any_redacted = True
            encoded = cleaned.encode("utf-8")
            files_to_store[stored_name] = encoded
            sources_meta.append({
                "origin": str(path),
                "stored_as": f"apt/sources/{stored_name}",
                "size_bytes": len(encoded),
                "sha256": _sha256_bytes(encoded),
                "redacted": redacted,
            })
        except OSError as exc:
            warnings.append(f"Lecture source APT impossible ({path.name}) : {exc}")

    pref_candidates: list[tuple[str, Path]] = []
    main_pref = apt_root / "preferences"
    if main_pref.is_file() and not main_pref.is_symlink():
        pref_candidates.append(("preferences", main_pref))
    prefs_d = apt_root / "preferences.d"
    if prefs_d.is_dir() and not prefs_d.is_symlink():
        for entry in sorted(prefs_d.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or not entry.is_file():
                continue
            pref_candidates.append((f"preferences.d__{entry.name}", entry))

    for stored_name, path in pref_candidates:
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_APT_FILE_BYTES:
                continue
            raw_bytes = path.read_bytes()
            if _PRIVATE_KEY_MARKER_RE.search(raw_bytes):
                warnings.append(f"Fichier APT ignoré (clé privée détectée) : {path.name}")
                continue
            files_to_store[stored_name] = raw_bytes
            prefs_meta.append({
                "origin": str(path),
                "stored_as": f"apt/sources/{stored_name}",
                "size_bytes": len(raw_bytes),
                "sha256": _sha256_bytes(raw_bytes),
            })
        except OSError as exc:
            warnings.append(f"Lecture préférences APT impossible ({path.name}) : {exc}")

    # Métadonnées seules des trousseaux publics APT (jamais de clés privées ni auth.conf)
    trusted_d = apt_root / "trusted.gpg.d"
    if trusted_d.is_dir() and not trusted_d.is_symlink():
        for entry in sorted(trusted_d.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or not entry.is_file():
                continue
            try:
                sha, sz = _sha256_file(entry)
                keyrings_meta.append({"name": entry.name, "size_bytes": sz, "sha256": sha})
            except OSError:
                continue

    repo_doc = {
        "apt_root": str(apt_root),
        "sources_count": len(sources_meta),
        "preferences_count": len(prefs_meta),
        "credentials_redacted": any_redacted,
        "auth_conf_excluded": True,
        "sources": sources_meta,
        "preferences": prefs_meta,
        "trusted_keyrings_metadata": keyrings_meta,
    }
    return repo_doc, files_to_store, warnings


def _is_forbidden_config_path(raw_path: str, resolved_path: Path) -> str | None:
    """Retourne un motif de refus si un fichier de configuration contient ou risque des secrets."""
    for candidate in (raw_path, str(resolved_path)):
        norm = os.path.normpath(candidate)
        for prefix in _FORBIDDEN_CONFIG_PREFIXES:
            if norm == prefix or norm.startswith(prefix + "/") or (prefix.endswith("_") and norm.startswith(prefix)):
                return f"Chemin sensible interdit ({prefix})"
        p = Path(norm)
        if p.name in _FORBIDDEN_CONFIG_NAMES or p.name.startswith("id_rsa") or p.name.startswith("id_ed25519"):
            return f"Nom de fichier sensible interdit ({p.name})"
        if any(part in _FORBIDDEN_CONFIG_PARTS for part in p.parts):
            return "Répertoire sensible interdit"
        if norm.lower().endswith(_FORBIDDEN_CONFIG_SUFFIXES):
            return f"Extension de clé/certificat interdite ({p.suffix})"
    return None


def _collect_selected_configs(
    config_paths: list[str | Path] | None,
) -> tuple[dict[str, Any] | None, dict[str, bytes], list[str]]:
    """Sauvegarde sélective strictement filtrée des fichiers de configuration explicites."""
    if not config_paths:
        return None, {}, []

    warnings: list[str] = []
    entries: list[dict[str, Any]] = []
    files_to_store: dict[str, bytes] = {}
    total_bytes = 0
    seen: set[str] = set()
    counter = 0

    for raw in config_paths:
        raw_str = str(raw).strip()
        if not raw_str:
            continue
        if len(entries) >= MAX_CONFIG_FILES:
            warnings.append(f"Limite atteinte ({MAX_CONFIG_FILES} fichiers de configuration).")
            break
        if "\x00" in raw_str or not os.path.isabs(raw_str) or ".." in Path(raw_str).parts:
            entries.append({"origin_path": raw_str, "status": "REFUSED_PATH", "reason": "Chemin invalide ou relatif."})
            warnings.append(f"Configuration refusée (chemin invalide) : {raw_str}")
            continue
        if raw_str in seen:
            continue
        seen.add(raw_str)

        p = Path(raw_str)
        # Vérification pré-ouverture (avant même lstat si nom interdit)
        prelim_reason = _is_forbidden_config_path(raw_str, p)
        if prelim_reason:
            entries.append({"origin_path": raw_str, "status": "REFUSED_SECRET", "reason": prelim_reason})
            warnings.append(f"Configuration refusée ({prelim_reason}) : {raw_str}")
            continue

        try:
            st_link = os.lstat(p)
        except FileNotFoundError:
            entries.append({"origin_path": raw_str, "status": "MISSING", "reason": "Fichier absent."})
            continue
        except OSError as exc:
            entries.append({"origin_path": raw_str, "status": "ERROR", "reason": str(exc)})
            warnings.append(f"Configuration illisible ({raw_str}) : {exc}")
            continue

        if stat.S_ISLNK(st_link.st_mode):
            entries.append({"origin_path": raw_str, "status": "REFUSED_SYMLINK", "reason": "Lien symbolique refusé."})
            warnings.append(f"Configuration refusée (lien symbolique) : {raw_str}")
            continue
        if not stat.S_ISREG(st_link.st_mode):
            entries.append({"origin_path": raw_str, "status": "REFUSED_TYPE", "reason": "Fichier non régulier."})
            warnings.append(f"Configuration refusée (type non régulier) : {raw_str}")
            continue

        try:
            resolved = p.resolve(strict=True)
        except OSError as exc:
            entries.append({"origin_path": raw_str, "status": "ERROR", "reason": str(exc)})
            continue

        resolved_reason = _is_forbidden_config_path(raw_str, resolved)
        if resolved_reason:
            entries.append({"origin_path": raw_str, "status": "REFUSED_SECRET", "reason": resolved_reason})
            warnings.append(f"Configuration refusée ({resolved_reason}) : {raw_str}")
            continue

        if st_link.st_size > MAX_CONFIG_FILE_BYTES:
            entries.append({
                "origin_path": raw_str,
                "status": "REFUSED_SIZE",
                "reason": f"Taille > {MAX_CONFIG_FILE_BYTES} octets.",
                "size_bytes": st_link.st_size,
            })
            warnings.append(f"Configuration refusée (trop volumineuse) : {raw_str}")
            continue
        if total_bytes + st_link.st_size > MAX_CONFIG_TOTAL_BYTES:
            entries.append({
                "origin_path": raw_str,
                "status": "REFUSED_QUOTA",
                "reason": f"Quota cumulé configs dépassé ({MAX_CONFIG_TOTAL_BYTES} octets).",
            })
            warnings.append(f"Configuration refusée (quota cumulé atteint) : {raw_str}")
            continue

        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(p), flags)
            try:
                st_fd = os.fstat(fd)
                if not stat.S_ISREG(st_fd.st_mode):
                    entries.append({"origin_path": raw_str, "status": "REFUSED_TYPE", "reason": "Fichier non régulier."})
                    continue
                if st_fd.st_size > MAX_CONFIG_FILE_BYTES:
                    entries.append({"origin_path": raw_str, "status": "REFUSED_SIZE", "reason": "Taille modifiée > limite."})
                    continue
                chunks: list[bytes] = []
                read_len = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    read_len += len(chunk)
                    if read_len > MAX_CONFIG_FILE_BYTES:
                        raise ValueError("Dépassement de taille pendant lecture")
                    chunks.append(chunk)
                data = b"".join(chunks)
            finally:
                os.close(fd)
        except ValueError as exc:
            entries.append({"origin_path": raw_str, "status": "REFUSED_SIZE", "reason": str(exc)})
            continue
        except OSError as exc:
            entries.append({"origin_path": raw_str, "status": "ERROR", "reason": str(exc)})
            warnings.append(f"Lecture configuration impossible ({raw_str}) : {exc}")
            continue

        if _PRIVATE_KEY_MARKER_RE.search(data):
            entries.append({
                "origin_path": raw_str,
                "status": "REFUSED_SECRET",
                "reason": "Clé privée détectée dans le contenu.",
            })
            warnings.append(f"Configuration refusée (clé privée détectée) : {raw_str}")
            continue

        counter += 1
        stored_name = f"{counter:04d}.bin"
        files_to_store[stored_name] = data
        total_bytes += len(data)
        entries.append({
            "origin_path": raw_str,
            "stored_name": stored_name,
            "stored_as": f"configs/files/{stored_name}",
            "status": "CAPTURED",
            "size_bytes": len(data),
            "sha256": _sha256_bytes(data),
            "mode": oct(stat.S_IMODE(st_fd.st_mode)),
            "uid": st_fd.st_uid,
            "gid": st_fd.st_gid,
            "mtime_utc": datetime.fromtimestamp(st_fd.st_mtime, tz=timezone.utc).isoformat(),
            "redacted": False,
        })

    index_doc = {
        "captured_count": counter,
        "requested_count": len(config_paths),
        "total_bytes": total_bytes,
        "entries": entries,
    }
    return index_doc, files_to_store, warnings


def _read_os_release() -> dict[str, str]:
    info: dict[str, str] = {}
    if not _OS_RELEASE_FILE.is_file():
        return info
    try:
        for line in _OS_RELEASE_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "=" not in line or line.strip().startswith("#"):
                continue
            k, v = line.split("=", 1)
            info[k.strip()] = v.strip().strip('"')
    except OSError:
        return {}
    return info


def _collect_disk_usage_map() -> dict[str, dict[str, int]]:
    mounts: dict[str, dict[str, int]] = {}
    seen_devs: set[int] = set()
    for path_str in ("/", "/var", "/boot", "/home"):
        p = Path(path_str)
        if not p.exists():
            continue
        try:
            dev = os.stat(p).st_dev
            if dev in seen_devs:
                continue
            seen_devs.add(dev)
            du = shutil.disk_usage(p)
            mounts[path_str] = {"total": du.total, "used": du.used, "free": du.free}
        except OSError:
            continue
    return mounts


def _collect_dpkg_architectures() -> tuple[str, list[str]]:
    arch = ""
    foreign: list[str] = []
    try:
        arch = subprocess.check_output(
            ["dpkg", "--print-architecture"], text=True, timeout=10,
        ).strip()
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        pass
    try:
        out = subprocess.check_output(
            ["dpkg", "--print-foreign-architectures"], text=True, timeout=10,
        )
        foreign = _sort_lines(out)
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        pass
    return arch, foreign


def _collect_kernel_info(packages_rows: list[dict[str, str]]) -> dict[str, Any]:
    running = os.uname().release
    installed_images: list[str] = []
    installed_headers: list[str] = []
    installed_modules: list[str] = []
    for row in packages_rows:
        if not _is_installed_status(row["status"]):
            continue
        pkg = row["package"]
        if pkg.startswith("linux-image-"):
            installed_images.append(pkg)
        elif pkg.startswith("linux-headers-"):
            installed_headers.append(pkg)
        elif pkg.startswith("linux-modules-"):
            installed_modules.append(pkg)
    reboot_required = _REBOOT_REQUIRED_FILE.is_file()
    reboot_pkgs: list[str] = []
    if _REBOOT_REQUIRED_PKGS.is_file():
        try:
            reboot_pkgs = _sort_lines(_REBOOT_REQUIRED_PKGS.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            pass
    return {
        "running_kernel": running,
        "installed_images": sorted(installed_images),
        "installed_headers": sorted(installed_headers),
        "installed_modules": sorted(installed_modules),
        "installed_count": len(installed_images),
        "reboot_required": reboot_required,
        "reboot_required_pkgs": reboot_pkgs,
    }


def _collect_previous_operations(parent_snapshot_id: str | None) -> dict[str, Any]:
    recent: list[dict[str, Any]] = []
    try:
        from deb_slim.logger import load_history
        raw_entries = load_history(limit=MAX_HISTORY_ENTRIES)
    except Exception:
        raw_entries = []

    safe_keys = (
        "timestamp", "mode", "status", "profile",
        "selected_count", "removed_count", "error_count",
        "reclaimed_bytes", "snapshot_id", "snapshot_path",
    )
    for entry in raw_entries:
        if isinstance(entry, dict):
            recent.append({k: entry[k] for k in safe_keys if k in entry})

    last = recent[0] if recent else {}
    return {
        "parent_snapshot_id": parent_snapshot_id,
        "last_run_timestamp": last.get("timestamp"),
        "last_run_status": last.get("status"),
        "last_run_profile": last.get("profile"),
        "last_run_reclaimed_bytes": last.get("reclaimed_bytes"),
        "recent_count": len(recent),
        "recent_operations": recent,
    }


def _collect_protections_doc(rules_path: Path | None) -> dict[str, Any]:
    from deb_slim.rules_engine import (
        DEFAULT_PROTECTED_PACKAGES,
        DEFAULT_PROTECTED_PATHS,
        load_rules_config,
    )

    protected_paths = list(DEFAULT_PROTECTED_PATHS)
    protected_packages = list(DEFAULT_PROTECTED_PACKAGES)
    yaml_loaded = False
    if rules_path is not None and rules_path.is_file():
        try:
            cfg = load_rules_config(rules_path)
            yaml_loaded = True
            for entry in cfg.get("protected_paths") or []:
                s = str(entry).strip()
                if s and s not in protected_paths:
                    protected_paths.append(s)
            for entry in cfg.get("protected_packages") or []:
                s = str(entry).strip()
                if s and s not in protected_packages:
                    protected_packages.append(s)
        except Exception:
            pass
    for entry in GNOME_CRITICAL_PACKAGES:
        if entry not in protected_packages:
            protected_packages.append(entry)
    return {
        "yaml_loaded": yaml_loaded,
        "protected_paths": protected_paths,
        "protected_packages": protected_packages,
        "gnome_critical_packages": list(GNOME_CRITICAL_PACKAGES),
    }


def load_pins(snapshot_dir: Path | None = None) -> dict[str, dict[str, Any]]:
    """Charge l'index des snapshots épinglés (`pins.json`), séparé des manifestes immuables."""
    base_dir = _select_snapshot_dir(snapshot_dir, for_write=False)
    pfile = _pins_file(base_dir)
    if not pfile.is_file() or pfile.is_symlink():
        return {}
    try:
        raw = json.loads(pfile.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {}
        pins = raw.get("pins", {})
        if not isinstance(pins, dict):
            return {}
        return {str(k): dict(v) for k, v in pins.items() if isinstance(v, dict) and is_valid_snapshot_id(str(k))}
    except (json.JSONDecodeError, OSError):
        return {}


def pin_snapshot(
    snapshot_id: str,
    reason: str = "",
    snapshot_dir: Path | None = None,
) -> dict[str, Any]:
    """Épingle un snapshot dans `pins.json` sans altérer `manifest.json` ni son SHA-256."""
    if not is_valid_snapshot_id(snapshot_id):
        raise ValueError(f"Identifiant de snapshot invalide : {snapshot_id}")
    base_dir = _select_snapshot_dir(snapshot_dir, for_write=True)
    pins = load_pins(base_dir)
    entry = {
        "pinned": True,
        "reason": str(reason).strip(),
        "pinned_at": _utc_now().isoformat(),
    }
    pins[snapshot_id] = entry
    _atomic_write_text(
        _pins_file(base_dir),
        json.dumps({"schema_version": "1.0", "pins": pins}, indent=2, ensure_ascii=False),
        mode=0o640,
    )
    _fsync_dir(base_dir)
    return entry


def unpin_snapshot(snapshot_id: str, snapshot_dir: Path | None = None) -> bool:
    """Retire l'épinglage d'un snapshot dans `pins.json`."""
    if not is_valid_snapshot_id(snapshot_id):
        raise ValueError(f"Identifiant de snapshot invalide : {snapshot_id}")
    base_dir = _select_snapshot_dir(snapshot_dir, for_write=True)
    pins = load_pins(base_dir)
    if snapshot_id not in pins:
        return False
    pins.pop(snapshot_id)
    _atomic_write_text(
        _pins_file(base_dir),
        json.dumps({"schema_version": "1.0", "pins": pins}, indent=2, ensure_ascii=False),
        mode=0o640,
    )
    _fsync_dir(base_dir)
    return True


def _write_artifact(
    staging_dir: Path,
    rel_path: str,
    data: bytes,
    *,
    role: str,
    required: bool,
    fmt: str,
    sensitive: bool = False,
    mode: int = 0o640,
    line_count: int | None = None,
) -> dict[str, Any]:
    target = staging_dir / rel_path
    _atomic_write_bytes(target, data, mode=mode)
    entry: dict[str, Any] = {
        "path": rel_path,
        "role": role,
        "required": required,
        "size_bytes": len(data),
        "sha256": _sha256_bytes(data),
        "format": fmt,
        "sensitive": sensitive,
    }
    if line_count is not None:
        entry["line_count"] = line_count
    return entry


def _find_latest_parent_id(base_dir: Path) -> str | None:
    try:
        snaps = list_snapshots(snapshot_dir=base_dir, include_invalid=False)
        return snaps[0]["snapshot_id"] if snaps else None
    except Exception:
        return None


def create_snapshot(
    snapshot_dir: Path | None = None,
    enabled_rules: list[dict[str, Any]] | None = None,
    rules_path: Path | None = None,
    *,
    config_paths: list[str | Path] | None = None,
    trigger_type: str = "pre_apply",
    actor: str | None = None,
    profile: str | None = None,
    pre_execution_digest: str | None = None,
    reason: str = "",
    apt_root: Path | None = None,
) -> Path:
    """Crée un snapshot logique v2.0 atomique et vérifiable.

    Écrit tous les artefacts dans `.staging/<snapshot_id>/`, écrit `manifest.json`
    et `manifest.sha256` en dernier, fsync puis `os.replace()` vers
    `snapshots/<snapshot_id>/`.

    Retourne le chemin du fichier `manifest.json`.
    """
    started_at = _utc_now()
    base_dir = _select_snapshot_dir(snapshot_dir, for_write=True)
    snapshots_root = _snapshots_subdir(base_dir)

    # 1. Capture des paquets installés (obligatoire et non vide)
    try:
        packages_raw = subprocess.check_output(
            [
                "dpkg-query",
                "-W",
                "-f",
                "${Package}\t${Architecture}\t${Version}\t${Status}\t${Priority}\t${Source}\n",
            ],
            text=True,
            timeout=30,
        )
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        raise RuntimeError(f"Échec de capture dpkg-query pour le snapshot : {exc}") from exc

    if not packages_raw.strip():
        raise RuntimeError("Échec du snapshot : dpkg-query a retourné une liste de paquets vide.")

    packages_rows = _parse_packages_tsv(packages_raw)
    installed_count = sum(1 for r in packages_rows if _is_installed_status(r["status"]))
    if installed_count == 0:
        raise RuntimeError("Échec du snapshot : aucun paquet 'install ok installed' retourné par dpkg-query.")
    packages_lines = sorted(line for line in packages_raw.splitlines() if line.strip())
    packages_text = "\n".join(packages_lines) + "\n"

    # 2. Sélections manual (obligatoire), auto (optionnel), hold (combiné)
    try:
        manual_raw = subprocess.check_output(["apt-mark", "showmanual"], text=True, timeout=15)
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        raise RuntimeError(f"Échec de capture apt-mark showmanual pour le snapshot : {exc}") from exc
    manual_lines = _sort_lines(manual_raw)
    manual_text = ("\n".join(manual_lines) + "\n") if manual_lines else ""

    warnings: list[str] = []
    auto_lines: list[str] | None = None
    try:
        auto_raw = subprocess.check_output(["apt-mark", "showauto"], text=True, timeout=15)
        auto_lines = _sort_lines(auto_raw)
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        warnings.append(f"Capture apt-mark showauto indisponible : {exc}")

    holds_set: set[str] = {r["package"] for r in packages_rows if _is_hold_status(r["status"])}
    try:
        hold_raw = subprocess.check_output(["apt-mark", "showhold"], text=True, timeout=15)
        holds_set.update(_sort_lines(hold_raw))
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        warnings.append(f"Capture apt-mark showhold partielle (statuts dpkg conservés) : {exc}")
    holds_lines = sorted(holds_set)
    holds_text = ("\n".join(holds_lines) + "\n") if holds_lines else ""

    # 3. Collectes complémentaires en lecture seule (jamais de secrets)
    if rules_path is None:
        from deb_slim.version import resolve_rules_path
        rules_path = resolve_rules_path()

    apt_doc, apt_files, apt_warnings = _collect_apt_info(apt_root or _APT_SOURCES_DIR_DEFAULT)
    warnings.extend(apt_warnings)

    config_index, config_files, cfg_warnings = _collect_selected_configs(config_paths)
    warnings.extend(cfg_warnings)

    os_release = _read_os_release()
    arch, foreign_archs = _collect_dpkg_architectures()
    kernel_doc = _collect_kernel_info(packages_rows)
    disk_usage_map = _collect_disk_usage_map()
    protections_doc = _collect_protections_doc(rules_path)
    parent_id = _find_latest_parent_id(base_dir)
    operations_doc = _collect_previous_operations(parent_id)

    rules_bytes: bytes | None = None
    rules_sha256: str | None = None
    if rules_path is not None and rules_path.is_file() and not rules_path.is_symlink():
        try:
            st_r = os.lstat(rules_path)
            if stat.S_ISREG(st_r.st_mode) and st_r.st_size <= MAX_RULES_COPY_BYTES:
                rules_bytes = rules_path.read_bytes()
                rules_sha256 = _sha256_bytes(rules_bytes)
            else:
                rules_sha256, _ = _sha256_file(rules_path)
        except OSError:
            pass

    meta_packages = detect_meta_packages()
    rules_selected = [str(r.get("id", "")) for r in (enabled_rules or []) if r.get("id")]

    system_meta_doc = {
        "hostname": socket.gethostname(),
        "os_id": os_release.get("ID", ""),
        "os_version_codename": os_release.get("VERSION_CODENAME", ""),
        "os_version_id": os_release.get("VERSION_ID", ""),
        "os_pretty_name": os_release.get("PRETTY_NAME", ""),
        "architecture": arch,
        "foreign_architectures": foreign_archs,
        "kernel_running": kernel_doc["running_kernel"],
        "deb_slim_version": VERSION,
        "meta_packages_detected": meta_packages,
        "disk_usage_before": disk_usage_map,
    }

    # 4. Réservation atomique du dossier .staging/<snapshot_id>/ et écriture des artefacts
    base_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    snapshots_root.mkdir(parents=True, exist_ok=True, mode=0o750)
    snap_id, staging_dir = _reserve_staging_dir(base_dir)
    final_dir = snapshots_root / snap_id
    artifacts: list[dict[str, Any]] = []
    has_configs = bool(config_index is not None)

    try:
        artifacts.append(_write_artifact(
            staging_dir, "packages.tsv", packages_text.encode("utf-8"),
            role="packages", required=True, fmt="tsv", line_count=installed_count,
        ))
        artifacts.append(_write_artifact(
            staging_dir, "selections/manual.txt", manual_text.encode("utf-8"),
            role="manual_selections", required=True, fmt="text", line_count=len(manual_lines),
        ))
        if auto_lines is not None:
            auto_text = ("\n".join(auto_lines) + "\n") if auto_lines else ""
            artifacts.append(_write_artifact(
                staging_dir, "selections/auto.txt", auto_text.encode("utf-8"),
                role="auto_selections", required=False, fmt="text", line_count=len(auto_lines),
            ))
        artifacts.append(_write_artifact(
            staging_dir, "selections/holds.txt", holds_text.encode("utf-8"),
            role="hold_selections", required=True, fmt="text", line_count=len(holds_lines),
        ))
        artifacts.append(_write_artifact(
            staging_dir, "apt/repositories.json",
            json.dumps(apt_doc, indent=2, ensure_ascii=False).encode("utf-8"),
            role="apt_repositories", required=False, fmt="json",
        ))
        for stored_name, raw_bytes in sorted(apt_files.items()):
            artifacts.append(_write_artifact(
                staging_dir, f"apt/sources/{stored_name}", raw_bytes,
                role="apt_source_file", required=False, fmt="text",
            ))
        artifacts.append(_write_artifact(
            staging_dir, "system/metadata.json",
            json.dumps(system_meta_doc, indent=2, ensure_ascii=False).encode("utf-8"),
            role="system_metadata", required=True, fmt="json",
        ))
        artifacts.append(_write_artifact(
            staging_dir, "system/kernels.json",
            json.dumps(kernel_doc, indent=2, ensure_ascii=False).encode("utf-8"),
            role="kernels", required=True, fmt="json",
        ))
        artifacts.append(_write_artifact(
            staging_dir, "deb_slim/protections.json",
            json.dumps(protections_doc, indent=2, ensure_ascii=False).encode("utf-8"),
            role="protections", required=True, fmt="json",
        ))
        if rules_bytes is not None:
            artifacts.append(_write_artifact(
                staging_dir, "deb_slim/rules_snapshot.yaml", rules_bytes,
                role="rules_snapshot", required=False, fmt="yaml",
            ))
        artifacts.append(_write_artifact(
            staging_dir, "deb_slim/operations.json",
            json.dumps(operations_doc, indent=2, ensure_ascii=False).encode("utf-8"),
            role="previous_operations", required=False, fmt="json",
        ))
        if config_index is not None:
            artifacts.append(_write_artifact(
                staging_dir, "configs/index.json",
                json.dumps(config_index, indent=2, ensure_ascii=False).encode("utf-8"),
                role="selected_configs_index", required=False, fmt="json",
                sensitive=True, mode=0o600,
            ))
            for stored_name, raw_bytes in sorted(config_files.items()):
                artifacts.append(_write_artifact(
                    staging_dir, f"configs/files/{stored_name}", raw_bytes,
                    role="selected_config_file", required=False, fmt="binary",
                    sensitive=True, mode=0o600,
                ))
            for cfg_dir in (staging_dir / "configs", staging_dir / "configs" / "files"):
                if cfg_dir.is_dir():
                    os.chmod(cfg_dir, 0o700)

        committed_at = _utc_now()
        duration_ms = max(0, int((committed_at - started_at).total_seconds() * 1000))
        expires_at = (started_at + timedelta(days=SNAPSHOT_RETENTION_DAYS)).isoformat()

        manifest: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "snapshot_id": snap_id,
            "timestamp": snap_id,
            "state": "COMMITTED",
            "created_at": started_at.isoformat(),
            "committed_at": committed_at.isoformat(),
            "capture_duration_ms": duration_ms,
            "snapshot_kind": "logical_dpkg_v2",
            "full_system_restore_capable": False,
            "trigger": {
                "type": trigger_type,
                "actor": actor,
                "profile": profile,
                "pre_execution_digest": pre_execution_digest,
                "reason": reason,
            },
            "parent_snapshot_id": parent_id,
            "deb_slim": {
                "version": VERSION,
                "rules_path": str(rules_path) if rules_path is not None else None,
                "rules_sha256": rules_sha256,
                "rules_selected": rules_selected,
            },
            "system": {
                "hostname": system_meta_doc["hostname"],
                "os_id": system_meta_doc["os_id"],
                "os_version_codename": system_meta_doc["os_version_codename"],
                "os_version_id": system_meta_doc["os_version_id"],
                "kernel_running": kernel_doc["running_kernel"],
                "architecture": arch,
                "foreign_architectures": foreign_archs,
                "reboot_required": kernel_doc["reboot_required"],
                "meta_packages_detected": meta_packages,
                "disk_usage_before": disk_usage_map.get("/", {}),
                "disk_usage_mounts": disk_usage_map,
            },
            "summary": {
                "packages_installed_count": installed_count,
                "packages_manual_count": len(manual_lines),
                "packages_auto_count": len(auto_lines) if auto_lines is not None else None,
                "packages_hold_count": len(holds_lines),
                "apt_sources_count": apt_doc["sources_count"],
                "kernels_installed_count": kernel_doc["installed_count"],
                "selected_configs_count": config_index["captured_count"] if config_index else 0,
                "warnings": warnings,
            },
            "retention": {
                "retention_class": "extended" if trigger_type in ("manual", "pre_upgrade") else "pre_apply",
                "expires_at": expires_at,
            },
            "previous_operations": {
                "last_run_timestamp": operations_doc.get("last_run_timestamp"),
                "last_run_status": operations_doc.get("last_run_status"),
                "last_run_profile": operations_doc.get("last_run_profile"),
                "last_run_reclaimed_bytes": operations_doc.get("last_run_reclaimed_bytes"),
                "recent_count": operations_doc.get("recent_count", 0),
            },
            "external_provider": {
                "type": "none",
                "ref": None,
                "covers_root": False,
                "covers_home": False,
            },
            "artifacts": artifacts,
            "integrity": {
                "algorithm": "sha256",
                "manifest_canonical_sha256": None,
            },
        }
        manifest_digest = _compute_manifest_digest(manifest)
        manifest["integrity"]["manifest_canonical_sha256"] = manifest_digest

        manifest_bytes = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")
        # Écriture finale : manifest.json est le point de commit logique
        _atomic_write_bytes(staging_dir / "manifest.json", manifest_bytes, mode=0o640)
        _atomic_write_text(staging_dir / "manifest.sha256", f"{manifest_digest}  manifest.json\n", mode=0o640)

        # Durcir les permissions des sous-répertoires avant le commit atomique
        for root, dirs, _ in os.walk(staging_dir, followlinks=False):
            rp = Path(root)
            if rp == staging_dir / "configs" or (staging_dir / "configs") in rp.parents:
                os.chmod(rp, 0o700)
            else:
                os.chmod(rp, 0o750)
            _fsync_dir(rp)
        os.chmod(staging_dir, 0o750)
        if has_configs:
            os.chmod(staging_dir / "configs", 0o700)
        _fsync_dir(staging_dir)

        # Commit atomique POSIX
        os.replace(staging_dir, final_dir)
        _fsync_dir(snapshots_root)
    except BaseException as exc:
        try:
            _safe_rmtree(staging_dir, expected_parent=_staging_subdir(base_dir))
        except OSError:
            pass
        if isinstance(exc, KeyboardInterrupt):
            raise
        if isinstance(exc, RuntimeError):
            raise
        raise RuntimeError(f"Échec d'écriture atomique du snapshot v2 : {exc}") from exc

    return final_dir / "manifest.json"


def _is_safe_artifact_relpath(rel_path: str) -> bool:
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        return False
    if os.path.isabs(rel_path) or rel_path.startswith("\\"):
        return False
    norm = os.path.normpath(rel_path)
    if norm in (".", "..") or norm.startswith("../") or "/../" in norm:
        return False
    return True


def _verify_v2_dir(snap_dir: Path, expected_id: str, *, strict: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = {
        "valid": False,
        "status": STATE_INCOMPLETE,
        "snapshot_id": expected_id,
        "schema_version": None,
        "integrity_status": "INVALID",
        "full_system_restore_capable": False,
        "checked_files": 0,
        "errors": [],
        "warnings": [],
        "missing_artifacts": [],
        "mismatched_artifacts": [],
        "unexpected_files": [],
    }
    if snap_dir.is_symlink() or not snap_dir.is_dir():
        result["status"] = STATE_CORRUPTED if snap_dir.is_symlink() else STATE_NOT_FOUND
        result["errors"].append("Répertoire snapshot absent ou lien symbolique interdit.")
        return result

    manifest_path = snap_dir / "manifest.json"
    if manifest_path.is_symlink():
        result["status"] = STATE_CORRUPTED
        result["errors"].append("manifest.json est un lien symbolique interdit.")
        return result
    if not manifest_path.is_file():
        result["status"] = STATE_INCOMPLETE
        result["errors"].append("manifest.json manquant (snapshot incomplet).")
        return result

    try:
        st_m = os.lstat(manifest_path)
        if not stat.S_ISREG(st_m.st_mode) or st_m.st_size == 0 or st_m.st_size > MAX_MANIFEST_BYTES:
            result["status"] = STATE_CORRUPTED
            result["errors"].append("manifest.json vide, trop volumineux ou non régulier.")
            return result
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        result["status"] = STATE_CORRUPTED
        result["errors"].append(f"manifest.json illisible ou JSON invalide : {exc}")
        return result

    if not isinstance(manifest, dict):
        result["status"] = STATE_CORRUPTED
        result["errors"].append("manifest.json doit être un objet JSON.")
        return result

    schema_ver = str(manifest.get("schema_version") or "")
    result["schema_version"] = schema_ver
    if not schema_ver.startswith("2."):
        result["status"] = STATE_UNSUPPORTED_SCHEMA
        result["errors"].append(f"Version de schéma non prise en charge : '{schema_ver}'.")
        return result

    if manifest.get("snapshot_id") != expected_id:
        result["status"] = STATE_CORRUPTED
        result["errors"].append(
            f"Incohérence snapshot_id : manifeste='{manifest.get('snapshot_id')}', dossier='{expected_id}'."
        )
        return result

    if manifest.get("state") != "COMMITTED":
        result["status"] = STATE_INCOMPLETE
        result["errors"].append(f"État du manifeste non committé : '{manifest.get('state')}'.")
        return result

    # Vérification de l'empreinte canonique du manifeste
    integrity = manifest.get("integrity")
    if not isinstance(integrity, dict) or integrity.get("algorithm") != "sha256":
        result["status"] = STATE_CORRUPTED
        result["errors"].append("Bloc integrity SHA-256 manquant ou invalide.")
        return result

    declared_digest = str(integrity.get("manifest_canonical_sha256") or "")
    computed_digest = _compute_manifest_digest(manifest)
    if not declared_digest or not hmac.compare_digest(declared_digest, computed_digest):
        result["status"] = STATE_CORRUPTED
        result["errors"].append("Empreinte canonique de manifest.json invalide.")
        result["mismatched_artifacts"].append("manifest.json")
        return result

    # Vérification facultative de manifest.sha256
    sha_sidecar = snap_dir / "manifest.sha256"
    if sha_sidecar.is_symlink():
        result["status"] = STATE_CORRUPTED
        result["errors"].append("manifest.sha256 est un lien symbolique interdit.")
        return result
    if sha_sidecar.is_file():
        try:
            first_token = sha_sidecar.read_text(encoding="utf-8").strip().split()[0]
            if not hmac.compare_digest(first_token, declared_digest):
                result["status"] = STATE_CORRUPTED
                result["errors"].append("manifest.sha256 ne correspond pas au manifeste.")
                result["mismatched_artifacts"].append("manifest.sha256")
                return result
        except (IndexError, OSError, UnicodeDecodeError) as exc:
            result["status"] = STATE_CORRUPTED
            result["errors"].append(f"manifest.sha256 invalide : {exc}")
            return result

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        result["status"] = STATE_INCOMPLETE
        result["errors"].append("Liste artifacts absente ou vide.")
        return result

    snap_resolved = snap_dir.resolve()
    expected_relpaths: set[str] = {"manifest.json", "manifest.sha256"}
    has_required_error = False
    has_corruption = False
    has_optional_missing = False
    pkg_text_content: str | None = None

    for item in artifacts:
        if not isinstance(item, dict):
            has_corruption = True
            result["errors"].append("Entrée d'artefact non-objet dans manifest.json.")
            continue
        rel = str(item.get("path") or "")
        required = bool(item.get("required", False))
        expected_sha = str(item.get("sha256") or "")
        expected_size = item.get("size_bytes")
        fmt = str(item.get("format") or "")

        if not _is_safe_artifact_relpath(rel):
            has_corruption = True
            result["errors"].append(f"Chemin d'artefact invalide : '{rel}'.")
            continue
        expected_relpaths.add(os.path.normpath(rel))
        fpath = snap_dir / rel
        if fpath.is_symlink():
            has_corruption = True
            result["errors"].append(f"Artefact lien symbolique interdit : '{rel}'.")
            result["mismatched_artifacts"].append(rel)
            continue
        try:
            resolved = fpath.resolve(strict=True)
            if snap_resolved not in resolved.parents:
                has_corruption = True
                result["errors"].append(f"Artefact hors dossier snapshot : '{rel}'.")
                result["mismatched_artifacts"].append(rel)
                continue
        except FileNotFoundError:
            result["missing_artifacts"].append(rel)
            if required:
                has_required_error = True
                result["errors"].append(f"Artefact requis manquant : '{rel}'.")
            else:
                has_optional_missing = True
                result["warnings"].append(f"Artefact optionnel manquant : '{rel}'.")
            continue
        except OSError as exc:
            has_corruption = True
            result["errors"].append(f"Artefact inaccessible '{rel}' : {exc}")
            continue

        try:
            actual_sha, actual_size = _sha256_file(fpath)
            result["checked_files"] += 1
        except OSError as exc:
            has_corruption = True
            result["errors"].append(f"Lecture artefact impossible '{rel}' : {exc}")
            continue

        if expected_size is not None and actual_size != int(expected_size):
            has_corruption = True
            result["mismatched_artifacts"].append(rel)
            result["errors"].append(
                f"Taille modifiée pour '{rel}' (attendu {expected_size} o, réel {actual_size} o)."
            )
            continue
        if not expected_sha or not hmac.compare_digest(actual_sha, expected_sha):
            has_corruption = True
            result["mismatched_artifacts"].append(rel)
            result["errors"].append(f"Empreinte SHA-256 invalide pour '{rel}'.")
            continue

        if fmt == "json":
            try:
                json.loads(fpath.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                has_corruption = True
                result["mismatched_artifacts"].append(rel)
                result["errors"].append(f"JSON invalide dans '{rel}' : {exc}")
        elif rel == "packages.tsv":
            try:
                pkg_text_content = fpath.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError) as exc:
                has_corruption = True
                result["errors"].append(f"packages.tsv illisible : {exc}")

    # Vérification métier de packages.tsv
    if pkg_text_content is None:
        if "packages.tsv" not in result["missing_artifacts"] and "packages.tsv" not in result["mismatched_artifacts"]:
            has_required_error = True
            result["errors"].append("Artefact packages.tsv non validé.")
    else:
        rows = _parse_packages_tsv(pkg_text_content)
        installed_n = sum(1 for r in rows if _is_installed_status(r["status"]))
        if installed_n == 0:
            has_corruption = True
            result["errors"].append("packages.tsv ne contient aucun paquet 'install ok installed'.")
        expected_n = (manifest.get("summary") or {}).get("packages_installed_count")
        if expected_n is not None and int(expected_n) != installed_n:
            has_corruption = True
            result["errors"].append(
                f"Compteur packages incohérent (manifeste={expected_n}, réel={installed_n})."
            )

    # Détection de fichiers inattendus non référencés dans manifest.json
    for root, dirs, files in os.walk(snap_dir, followlinks=False):
        rp = Path(root)
        for d in list(dirs):
            dp = rp / d
            if dp.is_symlink():
                rel_d = os.path.normpath(str(dp.relative_to(snap_dir)))
                result["unexpected_files"].append(rel_d)
                dirs.remove(d)
        for fname in files:
            fp = rp / fname
            rel_f = os.path.normpath(str(fp.relative_to(snap_dir)))
            if rel_f not in expected_relpaths:
                result["unexpected_files"].append(rel_f)

    if result["unexpected_files"]:
        msg = f"Fichier(s) inattendu(s) dans le snapshot : {', '.join(sorted(result['unexpected_files'])[:5])}"
        if strict:
            has_corruption = True
            result["errors"].append(msg)
        else:
            result["warnings"].append(msg)

    # Propagations d'avertissements de capture
    for w in (manifest.get("summary") or {}).get("warnings") or []:
        result["warnings"].append(str(w))

    if has_corruption:
        result["status"] = STATE_CORRUPTED
        result["integrity_status"] = "CORRUPTED"
        result["valid"] = False
    elif has_required_error:
        result["status"] = STATE_INCOMPLETE
        result["integrity_status"] = "INCOMPLETE"
        result["valid"] = False
    elif has_optional_missing or ((manifest.get("summary") or {}).get("warnings")):
        result["status"] = STATE_DEGRADED
        result["integrity_status"] = "VERIFIED_DEGRADED"
        result["valid"] = True
    else:
        result["status"] = STATE_COMPLETE
        result["integrity_status"] = "VERIFIED"
        result["valid"] = True

    return result


def _verify_legacy_v1(base_dir: Path, timestamp: str) -> dict[str, Any]:
    meta_file = base_dir / f"meta-{timestamp}.json"
    pkg_file = base_dir / f"packages-{timestamp}.tsv"
    manual_file = base_dir / f"manual-{timestamp}.txt"
    result: dict[str, Any] = {
        "valid": False,
        "status": STATE_INCOMPLETE,
        "snapshot_id": timestamp,
        "schema_version": LEGACY_SCHEMA_VERSION,
        "integrity_status": "UNVERIFIED_LEGACY",
        "full_system_restore_capable": False,
        "checked_files": 0,
        "errors": [],
        "warnings": ["Snapshot legacy v1 : aucune empreinte SHA-256 disponible pour vérifier l'intégrité."],
        "missing_artifacts": [],
        "mismatched_artifacts": [],
        "unexpected_files": [],
    }
    if not meta_file.is_file() or meta_file.is_symlink():
        result["status"] = STATE_NOT_FOUND
        result["errors"].append("Fichier meta-*.json introuvable ou lien symbolique.")
        return result
    try:
        data = json.loads(meta_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            result["status"] = STATE_CORRUPTED
            result["errors"].append("meta-*.json invalide.")
            return result
        result["checked_files"] += 1
    except (json.JSONDecodeError, OSError) as exc:
        result["status"] = STATE_CORRUPTED
        result["errors"].append(f"meta-*.json illisible : {exc}")
        return result

    if not pkg_file.is_file() or pkg_file.is_symlink() or pkg_file.stat().st_size == 0:
        result["missing_artifacts"].append(pkg_file.name)
        result["status"] = STATE_INCOMPLETE
        result["errors"].append("packages-*.tsv manquant ou vide.")
        return result

    try:
        rows = _parse_packages_tsv(pkg_file.read_text(encoding="utf-8"))
        if not any(_is_installed_status(r["status"]) for r in rows):
            result["status"] = STATE_CORRUPTED
            result["errors"].append("packages-*.tsv ne contient aucun paquet installé valide.")
            return result
        result["checked_files"] += 1
    except (UnicodeDecodeError, OSError) as exc:
        result["status"] = STATE_CORRUPTED
        result["errors"].append(f"packages-*.tsv illisible : {exc}")
        return result

    if not manual_file.is_file():
        result["missing_artifacts"].append(manual_file.name)
        result["warnings"].append("manual-*.txt absent.")
    else:
        result["checked_files"] += 1

    result["valid"] = True
    result["status"] = STATE_LEGACY_V1
    return result


def verify_snapshot(
    snapshot_id: str,
    snapshot_dir: Path | None = None,
    *,
    strict: bool = False,
) -> dict[str, Any]:
    """Vérifie l'intégrité et la complétude d'un snapshot v2 (ou v1 legacy)."""
    if not is_valid_snapshot_id(snapshot_id):
        return {
            "valid": False,
            "status": STATE_CORRUPTED,
            "snapshot_id": snapshot_id,
            "schema_version": None,
            "integrity_status": "INVALID_ID",
            "full_system_restore_capable": False,
            "checked_files": 0,
            "errors": ["Identifiant de snapshot invalide."],
            "warnings": [],
            "missing_artifacts": [],
            "mismatched_artifacts": [],
            "unexpected_files": [],
        }

    base_dir = _select_snapshot_dir(snapshot_dir, for_write=False)
    if SNAPSHOT_ID_RE.match(snapshot_id):
        return _verify_v2_dir(_snapshots_subdir(base_dir) / snapshot_id, snapshot_id, strict=strict)
    return _verify_legacy_v1(base_dir, snapshot_id)


def _compute_age_and_badge(snap_dt: datetime, status: str) -> tuple[int, str]:
    age_days = max(0, (_utc_now() - snap_dt).days)
    if status == STATE_CORRUPTED:
        return age_days, "corrupted"
    if status == STATE_INCOMPLETE:
        return age_days, "incomplete"
    if age_days < 7:
        return age_days, "recent"
    if age_days <= SNAPSHOT_RETENTION_DAYS:
        return age_days, "old"
    return age_days, "expired"


def _build_v2_summary(snap_dir: Path, pins: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    snap_id = snap_dir.name
    if not SNAPSHOT_ID_RE.match(snap_id):
        return None
    snap_dt = _parse_snapshot_timestamp(snap_id)
    if snap_dt is None:
        return None

    pin_info = pins.get(snap_id)
    pinned = bool(pin_info and pin_info.get("pinned"))
    pinned_reason = str(pin_info.get("reason") or "") if pinned else None

    if snap_dir.is_symlink():
        age_days, _ = _compute_age_and_badge(snap_dt, STATE_CORRUPTED)
        return {
            "snapshot_id": snap_id,
            "timestamp": snap_id,
            "schema_version": SCHEMA_VERSION,
            "status": STATE_CORRUPTED,
            "integrity_status": "SYMLINK_FORBIDDEN",
            "badge": "corrupted",
            "age_days": age_days,
            "pinned": pinned,
            "pinned_reason": pinned_reason,
            "full_system_restore_capable": False,
            "meta_file": None,
            "packages_file": None,
            "manual_file": None,
            "auto_file": None,
            "holds_file": None,
            "deb_slim_version": "unknown",
            "rules_applied": [],
            "meta_packages_detected": [],
            "disk_usage_before": {},
            "hostname": "",
            "kernel": "",
            "apt_sources_count": 0,
            "selected_configs_count": 0,
            "size_bytes": 0,
            "warnings": ["Répertoire snapshot lien symbolique interdit."],
        }

    manifest_path = snap_dir / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        status = STATE_CORRUPTED if manifest_path.is_symlink() else STATE_INCOMPLETE
        age_days, badge = _compute_age_and_badge(snap_dt, status)
        return {
            "snapshot_id": snap_id,
            "timestamp": snap_id,
            "schema_version": SCHEMA_VERSION,
            "status": status,
            "integrity_status": status,
            "badge": badge,
            "age_days": age_days,
            "pinned": pinned,
            "pinned_reason": pinned_reason,
            "full_system_restore_capable": False,
            "meta_file": None,
            "packages_file": None,
            "manual_file": None,
            "auto_file": None,
            "holds_file": None,
            "deb_slim_version": "unknown",
            "rules_applied": [],
            "meta_packages_detected": [],
            "disk_usage_before": {},
            "hostname": "",
            "kernel": "",
            "apt_sources_count": 0,
            "selected_configs_count": 0,
            "size_bytes": _dir_size_bytes(snap_dir),
            "warnings": ["manifest.json manquant ou invalide."],
        }

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("manifest non-dict")
    except (json.JSONDecodeError, UnicodeDecodeError, OSError, ValueError):
        age_days, badge = _compute_age_and_badge(snap_dt, STATE_CORRUPTED)
        return {
            "snapshot_id": snap_id,
            "timestamp": snap_id,
            "schema_version": SCHEMA_VERSION,
            "status": STATE_CORRUPTED,
            "integrity_status": "CORRUPTED",
            "badge": badge,
            "age_days": age_days,
            "pinned": pinned,
            "pinned_reason": pinned_reason,
            "full_system_restore_capable": False,
            "meta_file": str(manifest_path),
            "packages_file": None,
            "manual_file": None,
            "auto_file": None,
            "holds_file": None,
            "deb_slim_version": "unknown",
            "rules_applied": [],
            "meta_packages_detected": [],
            "disk_usage_before": {},
            "hostname": "",
            "kernel": "",
            "apt_sources_count": 0,
            "selected_configs_count": 0,
            "size_bytes": _dir_size_bytes(snap_dir),
            "warnings": ["manifest.json corrompu."],
        }

    ver = _verify_v2_dir(snap_dir, snap_id, strict=False)
    status = ver["status"]
    age_days, badge = _compute_age_and_badge(snap_dt, status)

    pkg_file = snap_dir / "packages.tsv"
    manual_file = snap_dir / "selections" / "manual.txt"
    auto_file = snap_dir / "selections" / "auto.txt"
    holds_file = snap_dir / "selections" / "holds.txt"
    deb_slim_info = manifest.get("deb_slim") or {}
    sys_info = manifest.get("system") or {}
    summary_info = manifest.get("summary") or {}

    return {
        "snapshot_id": snap_id,
        "timestamp": snap_id,
        "created_at": manifest.get("created_at", snap_dt.isoformat()),
        "schema_version": str(manifest.get("schema_version") or SCHEMA_VERSION),
        "status": status,
        "integrity_status": ver["integrity_status"],
        "badge": badge,
        "age_days": age_days,
        "pinned": pinned,
        "pinned_reason": pinned_reason,
        "full_system_restore_capable": False,
        "meta_file": str(manifest_path),
        "packages_file": str(pkg_file) if (pkg_file.is_file() and pkg_file.stat().st_size > 0 and ver["valid"]) else None,
        "manual_file": str(manual_file) if manual_file.is_file() else None,
        "auto_file": str(auto_file) if auto_file.is_file() else None,
        "holds_file": str(holds_file) if holds_file.is_file() else None,
        "deb_slim_version": deb_slim_info.get("version", "unknown"),
        "rules_applied": list(deb_slim_info.get("rules_selected") or []),
        "meta_packages_detected": list(sys_info.get("meta_packages_detected") or []),
        "disk_usage_before": dict(sys_info.get("disk_usage_before") or {}),
        "hostname": sys_info.get("hostname", ""),
        "kernel": sys_info.get("kernel_running", ""),
        "apt_sources_count": summary_info.get("apt_sources_count", 0),
        "selected_configs_count": summary_info.get("selected_configs_count", 0),
        "size_bytes": _dir_size_bytes(snap_dir),
        "summary": summary_info,
        "warnings": ver["warnings"] + ver["errors"],
    }


def list_snapshots(
    snapshot_dir: Path | None = None,
    *,
    include_invalid: bool = False,
) -> list[dict[str, Any]]:
    """Liste les snapshots v2 et legacy v1 (plus récents d'abord).

    Par défaut (`include_invalid=False`), exclut les snapshots `INCOMPLETE` et
    `CORRUPTED` afin qu'aucun appelant ne sélectionne un snapshot invalide.
    Utilisez `include_invalid=True` pour l'audit / `deb-slim snapshot list`.
    """
    base_dir = _select_snapshot_dir(snapshot_dir, for_write=False)
    pins = load_pins(base_dir)
    entries: list[tuple[datetime, dict[str, Any]]] = []

    # 1. Snapshots v2 dans snapshots/<snapshot_id>/
    v2_root = _snapshots_subdir(base_dir)
    if v2_root.is_dir() and not v2_root.is_symlink():
        for child in sorted(v2_root.iterdir(), key=lambda p: p.name, reverse=True):
            if not SNAPSHOT_ID_RE.match(child.name):
                continue
            item = _build_v2_summary(child, pins)
            if item is None:
                continue
            if not include_invalid and item["status"] not in _VALID_STATES:
                continue
            dt = _parse_snapshot_timestamp(item["snapshot_id"]) or _utc_now()
            entries.append((dt, item))

    # 2. Snapshots legacy v1 à la racine (compatibilité de lecture)
    for meta_file in sorted(base_dir.glob("meta-*.json"), reverse=True):
        if meta_file.is_symlink():
            continue
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            timestamp = str(data.get("timestamp", ""))
            snap_dt = _parse_snapshot_timestamp(timestamp)
            if snap_dt is None or not LEGACY_TIMESTAMP_RE.match(timestamp):
                continue

            pin_info = pins.get(timestamp)
            pinned = bool(pin_info and pin_info.get("pinned"))
            age_days, badge = _compute_age_and_badge(snap_dt, STATE_LEGACY_V1)

            pkg_file = base_dir / f"packages-{timestamp}.tsv"
            manual_file = base_dir / f"manual-{timestamp}.txt"
            pkg_valid = pkg_file.is_file() and not pkg_file.is_symlink() and pkg_file.stat().st_size > 0
            size_b = 0
            for f in (meta_file, pkg_file, manual_file):
                if f.is_file() and not f.is_symlink():
                    size_b += f.stat().st_size

            entries.append((snap_dt, {
                "snapshot_id": timestamp,
                "timestamp": timestamp,
                "created_at": data.get("created_at", snap_dt.isoformat()),
                "schema_version": LEGACY_SCHEMA_VERSION,
                "status": STATE_LEGACY_V1,
                "integrity_status": "UNVERIFIED_LEGACY",
                "badge": badge,
                "age_days": age_days,
                "pinned": pinned,
                "pinned_reason": str(pin_info.get("reason") or "") if pinned else None,
                "full_system_restore_capable": False,
                "meta_file": str(meta_file),
                "packages_file": str(pkg_file) if pkg_valid else None,
                "manual_file": str(manual_file) if manual_file.is_file() else None,
                "auto_file": None,
                "holds_file": None,
                "deb_slim_version": data.get("deb_slim_version", "unknown"),
                "rules_applied": data.get("rules_applied", []),
                "meta_packages_detected": data.get("meta_packages_detected", []),
                "disk_usage_before": data.get("disk_usage_before", {}),
                "hostname": data.get("hostname", ""),
                "kernel": data.get("kernel", ""),
                "apt_sources_count": 0,
                "selected_configs_count": 0,
                "size_bytes": size_b,
                "warnings": ["Snapshot legacy v1 sans empreinte SHA-256."],
            }))
        except (json.JSONDecodeError, OSError):
            continue

    entries.sort(key=lambda pair: (pair[0], pair[1]["snapshot_id"]), reverse=True)
    return [pair[1] for pair in entries]


def get_latest_snapshot(snapshot_dir: Path | None = None) -> dict[str, Any] | None:
    """Retourne le snapshot sain le plus récent, ou None s'il n'y en a pas."""
    snapshots = list_snapshots(snapshot_dir, include_invalid=False)
    return snapshots[0] if snapshots else None


def find_snapshot(
    timestamp: str,
    snapshot_dir: Path | None = None,
    *,
    include_invalid: bool = False,
) -> dict[str, Any] | None:
    """Trouve un snapshot par son `snapshot_id` ou `timestamp` legacy."""
    for snap in list_snapshots(snapshot_dir, include_invalid=include_invalid):
        if snap["snapshot_id"] == timestamp or snap["timestamp"] == timestamp:
            return snap
    return None


def migrate_legacy_snapshot(
    timestamp: str,
    snapshot_dir: Path | None = None,
    *,
    keep_legacy: bool = True,
) -> dict[str, Any]:
    """Migre un snapshot legacy v1 valide vers le format v2.0 (sans perte par défaut)."""
    if not LEGACY_TIMESTAMP_RE.match(timestamp):
        raise ValueError(f"Timestamp legacy v1 invalide : {timestamp}")
    base_dir = _select_snapshot_dir(snapshot_dir, for_write=True)
    ver = _verify_legacy_v1(base_dir, timestamp)
    if not ver["valid"]:
        raise RuntimeError(f"Migration refusée : snapshot v1 '{timestamp}' invalide ({'; '.join(ver['errors'])})")

    meta_file = base_dir / f"meta-{timestamp}.json"
    pkg_file = base_dir / f"packages-{timestamp}.tsv"
    manual_file = base_dir / f"manual-{timestamp}.txt"
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    pkg_bytes = pkg_file.read_bytes()
    rows = _parse_packages_tsv(pkg_bytes.decode("utf-8"))
    installed_count = sum(1 for r in rows if _is_installed_status(r["status"]))
    manual_bytes = manual_file.read_bytes() if manual_file.is_file() else b""
    manual_lines = _sort_lines(manual_bytes.decode("utf-8", errors="ignore"))
    holds_lines = sorted({r["package"] for r in rows if _is_hold_status(r["status"])})
    holds_bytes = ("\n".join(holds_lines) + "\n").encode("utf-8") if holds_lines else b""

    orig_dt = _parse_snapshot_timestamp(timestamp) or _utc_now()
    snap_id = f"{orig_dt.strftime('%Y-%m-%dT%H%M%SZ')}-{secrets.token_hex(4)}"
    staging_root = _staging_subdir(base_dir)
    staging_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    snapshots_root = _snapshots_subdir(base_dir)
    snapshots_root.mkdir(parents=True, exist_ok=True, mode=0o750)
    staging_dir = staging_root / snap_id
    final_dir = snapshots_root / snap_id
    os.mkdir(str(staging_dir), 0o700)

    try:
        artifacts = [
            _write_artifact(staging_dir, "packages.tsv", pkg_bytes, role="packages", required=True, fmt="tsv", line_count=installed_count),
            _write_artifact(staging_dir, "selections/manual.txt", manual_bytes, role="manual_selections", required=True, fmt="text", line_count=len(manual_lines)),
            _write_artifact(staging_dir, "selections/holds.txt", holds_bytes, role="hold_selections", required=True, fmt="text", line_count=len(holds_lines)),
            _write_artifact(
                staging_dir, "system/metadata.json",
                json.dumps({
                    "hostname": meta.get("hostname", ""),
                    "kernel_running": meta.get("kernel", ""),
                    "deb_slim_version": meta.get("deb_slim_version", "unknown"),
                    "meta_packages_detected": meta.get("meta_packages_detected", []),
                    "disk_usage_before": meta.get("disk_usage_before", {}),
                }, indent=2, ensure_ascii=False).encode("utf-8"),
                role="system_metadata", required=True, fmt="json",
            ),
            _write_artifact(
                staging_dir, "system/kernels.json",
                json.dumps({
                    "running_kernel": meta.get("kernel", ""),
                    "installed_images": sorted({r["package"] for r in rows if _is_installed_status(r["status"]) and r["package"].startswith("linux-image-")}),
                    "installed_headers": [],
                    "installed_modules": [],
                    "installed_count": sum(1 for r in rows if _is_installed_status(r["status"]) and r["package"].startswith("linux-image-")),
                    "reboot_required": False,
                    "reboot_required_pkgs": [],
                }, indent=2, ensure_ascii=False).encode("utf-8"),
                role="kernels", required=True, fmt="json",
            ),
            _write_artifact(
                staging_dir, "deb_slim/protections.json",
                json.dumps(_collect_protections_doc(None), indent=2, ensure_ascii=False).encode("utf-8"),
                role="protections", required=True, fmt="json",
            ),
        ]

        manifest: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "snapshot_id": snap_id,
            "timestamp": snap_id,
            "migrated_from_timestamp": timestamp,
            "state": "COMMITTED",
            "created_at": meta.get("created_at", orig_dt.isoformat()),
            "committed_at": _utc_now().isoformat(),
            "capture_duration_ms": 0,
            "snapshot_kind": "logical_dpkg_v2",
            "full_system_restore_capable": False,
            "trigger": {"type": "migrated_from_v1", "actor": None, "profile": None, "pre_execution_digest": None, "reason": f"Migration depuis v1 {timestamp}"},
            "parent_snapshot_id": None,
            "deb_slim": {
                "version": meta.get("deb_slim_version", "unknown"),
                "rules_path": None,
                "rules_sha256": meta.get("rules_hash"),
                "rules_selected": list(meta.get("rules_applied") or []),
            },
            "system": {
                "hostname": meta.get("hostname", ""),
                "kernel_running": meta.get("kernel", ""),
                "meta_packages_detected": list(meta.get("meta_packages_detected") or []),
                "disk_usage_before": dict(meta.get("disk_usage_before") or {}),
            },
            "summary": {
                "packages_installed_count": installed_count,
                "packages_manual_count": len(manual_lines),
                "packages_auto_count": None,
                "packages_hold_count": len(holds_lines),
                "apt_sources_count": 0,
                "kernels_installed_count": 0,
                "selected_configs_count": 0,
                "warnings": ["Migré depuis snapshot legacy v1 (selections/auto.txt et dépôts APT absents à l'origine)."],
            },
            "retention": {"retention_class": "pre_apply", "expires_at": (orig_dt + timedelta(days=SNAPSHOT_RETENTION_DAYS)).isoformat()},
            "previous_operations": {"recent_count": 0},
            "external_provider": {"type": "none", "ref": None, "covers_root": False, "covers_home": False},
            "artifacts": artifacts,
            "integrity": {"algorithm": "sha256", "manifest_canonical_sha256": None},
        }
        digest = _compute_manifest_digest(manifest)
        manifest["integrity"]["manifest_canonical_sha256"] = digest
        _atomic_write_bytes(staging_dir / "manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"), mode=0o640)
        _atomic_write_text(staging_dir / "manifest.sha256", f"{digest}  manifest.json\n", mode=0o640)
        for root, _, _ in os.walk(staging_dir, followlinks=False):
            os.chmod(root, 0o750)
            _fsync_dir(Path(root))
        os.replace(staging_dir, final_dir)
        _fsync_dir(snapshots_root)
    except BaseException:
        try:
            _safe_rmtree(staging_dir, expected_parent=staging_root)
        except OSError:
            pass
        raise

    if not keep_legacy:
        for f in (meta_file, pkg_file, manual_file):
            if f.is_file() and not f.is_symlink():
                f.unlink(missing_ok=True)

    return {
        "snapshot_id": snap_id,
        "migrated_from": timestamp,
        "manifest_path": str(final_dir / "manifest.json"),
        "kept_legacy": keep_legacy,
    }


def plan_rotation(
    snapshot_dir: Path | None = None,
    retention_days: int = SNAPSHOT_RETENTION_DAYS,
    *,
    min_keep_healthy: int = MIN_KEEP_HEALTHY,
    max_total_bytes: int | None = None,
) -> dict[str, Any]:
    """Planifie la rotation sans rien supprimer.

    Invariants :
    - Ne supprime JAMAIS un snapshot `INCOMPLETE` ou `CORRUPTED` non examiné.
    - Ne supprime JAMAIS un snapshot épinglé (`pins.json`).
    - Conserve au moins `min_keep_healthy` snapshots sains.
    """
    base_dir = _select_snapshot_dir(snapshot_dir, for_write=False)
    cutoff = _utc_now() - timedelta(days=retention_days)
    all_snaps = list_snapshots(base_dir, include_invalid=True)

    keep: list[dict[str, Any]] = []
    remove: list[dict[str, Any]] = []
    skipped_invalid: list[dict[str, Any]] = []

    healthy = [s for s in all_snaps if s["status"] in _VALID_STATES]
    protected_healthy_ids = {s["snapshot_id"] for s in healthy[: max(0, min_keep_healthy)]}

    running_bytes = sum(int(s.get("size_bytes") or 0) for s in all_snaps)
    # Parcours du plus ancien au plus récent pour appliquer âge puis quota éventuel
    for snap in reversed(all_snaps):
        sid = snap["snapshot_id"]
        st = snap["status"]
        snap_dt = _parse_snapshot_timestamp(sid)
        size_b = int(snap.get("size_bytes") or 0)

        if st not in _VALID_STATES:
            skipped_invalid.append({"snapshot_id": sid, "status": st, "reason": "kept_invalid_unexamined"})
            continue
        if snap.get("pinned"):
            keep.append({"snapshot_id": sid, "status": st, "reason": "kept_pinned"})
            continue
        if sid in protected_healthy_ids:
            keep.append({"snapshot_id": sid, "status": st, "reason": "kept_min_healthy"})
            continue
        if snap_dt is not None and snap_dt < cutoff:
            remove.append({"snapshot_id": sid, "status": st, "schema_version": snap["schema_version"], "size_bytes": size_b, "reason": "remove_expired"})
            running_bytes = max(0, running_bytes - size_b)
        elif max_total_bytes is not None and running_bytes > max_total_bytes:
            remove.append({"snapshot_id": sid, "status": st, "schema_version": snap["schema_version"], "size_bytes": size_b, "reason": "remove_quota"})
            running_bytes = max(0, running_bytes - size_b)
        else:
            keep.append({"snapshot_id": sid, "status": st, "reason": "kept_recent"})

    quota_exceeded_protected = bool(max_total_bytes is not None and running_bytes > max_total_bytes)
    return {
        "snapshot_dir": str(base_dir),
        "retention_days": retention_days,
        "min_keep_healthy": min_keep_healthy,
        "max_total_bytes": max_total_bytes,
        "remove": remove,
        "keep": keep,
        "skipped_invalid": skipped_invalid,
        "quota_exceeded_protected": quota_exceeded_protected,
    }


def rotate_snapshots_detailed(
    snapshot_dir: Path | None = None,
    retention_days: int = SNAPSHOT_RETENTION_DAYS,
    *,
    min_keep_healthy: int = MIN_KEEP_HEALTHY,
    max_total_bytes: int | None = None,
    cleanup_staging: bool = True,
    staging_grace_minutes: int = STAGING_ORPHAN_GRACE_MINUTES,
) -> dict[str, Any]:
    """Exécute la rotation en deux phases via `.trash/` sans supprimer les invalides."""
    base_dir = _select_snapshot_dir(snapshot_dir, for_write=False)
    plan = plan_rotation(
        base_dir,
        retention_days=retention_days,
        min_keep_healthy=min_keep_healthy,
        max_total_bytes=max_total_bytes,
    )
    removed: list[str] = []
    failed: list[dict[str, str]] = []
    freed_bytes = 0
    staging_cleaned: list[str] = []

    snapshots_root = _snapshots_subdir(base_dir)
    trash_root = _trash_subdir(base_dir)

    for item in plan["remove"]:
        sid = item["snapshot_id"]
        if not is_valid_snapshot_id(sid):
            continue
        try:
            if SNAPSHOT_ID_RE.match(sid):
                src = snapshots_root / sid
                if not src.exists() or src.is_symlink():
                    continue
                trash_root.mkdir(parents=True, exist_ok=True, mode=0o700)
                dst = trash_root / f"{sid}-{secrets.token_hex(2)}"
                os.replace(src, dst)
                _safe_rmtree(dst, expected_parent=trash_root)
                _fsync_dir(snapshots_root)
            else:
                for suffix, ext in (("meta", ".json"), ("packages", ".tsv"), ("manual", ".txt")):
                    f = base_dir / f"{suffix}-{sid}{ext}"
                    if f.is_file() and not f.is_symlink():
                        f.unlink()
            removed.append(sid)
            freed_bytes += int(item.get("size_bytes") or 0)
            _logger.info("Rotation snapshot : '%s' supprimé (%s)", sid, item["reason"])
        except OSError as exc:
            failed.append({"snapshot_id": sid, "error": str(exc)})
            _logger.warning("Échec suppression snapshot '%s' : %s", sid, exc)

    if cleanup_staging:
        staging_root = _staging_subdir(base_dir)
        if staging_root.is_dir() and not staging_root.is_symlink():
            cutoff_st = _utc_now() - timedelta(minutes=staging_grace_minutes)
            for child in list(staging_root.iterdir()):
                try:
                    mtime = datetime.fromtimestamp(os.lstat(child).st_mtime, tz=timezone.utc)
                    if mtime < cutoff_st:
                        _safe_rmtree(child, expected_parent=staging_root)
                        staging_cleaned.append(child.name)
                except (OSError, ValueError):
                    continue

    return {
        "removed": removed,
        "failed": failed,
        "freed_bytes": freed_bytes,
        "kept": plan["keep"],
        "skipped_invalid": plan["skipped_invalid"],
        "staging_cleaned": staging_cleaned,
        "quota_exceeded_protected": plan["quota_exceeded_protected"],
    }


def rotate_snapshots(
    snapshot_dir: Path | None = None,
    retention_days: int = SNAPSHOT_RETENTION_DAYS,
    *,
    min_keep_healthy: int = MIN_KEEP_HEALTHY,
    max_total_bytes: int | None = None,
) -> list[str]:
    """Supprime les snapshots éligibles à la rotation et retourne la liste des IDs supprimés.

    Ne supprime jamais un snapshot `INCOMPLETE`, `CORRUPTED` ou épinglé (`pins.json`).
    """
    report = rotate_snapshots_detailed(
        snapshot_dir=snapshot_dir,
        retention_days=retention_days,
        min_keep_healthy=min_keep_healthy,
        max_total_bytes=max_total_bytes,
    )
    return report["removed"]


_MAX_DIFF_ITEMS = 200


def _load_snapshot_compare_view(base_dir: Path, entry: dict[str, Any]) -> dict[str, Any]:
    """Charge une vue comparable en lecture seule (jamais le contenu brut des configs)."""
    sid = entry["snapshot_id"]
    schema = entry.get("schema_version") or "1.0"
    is_v2 = str(schema).startswith("2")

    packages: dict[str, str] = {}
    manual: set[str] = set()
    auto: set[str] = set()
    holds: set[str] = set()
    configs: dict[str, str] = {}
    kernel_release: str | None = None
    rules_sha256: str | None = None
    apt_sources_count = 0

    if is_v2:
        snap_dir = _snapshots_subdir(base_dir) / sid
        manifest_path = snap_dir / "manifest.json"
        if manifest_path.is_file() and not manifest_path.is_symlink():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            sys_info = manifest.get("system") if isinstance(manifest.get("system"), dict) else {}
            kernel_release = sys_info.get("kernel_running") or None
            deb_info = manifest.get("deb_slim") if isinstance(manifest.get("deb_slim"), dict) else {}
            rules_sha256 = deb_info.get("rules_sha256")
            summary_info = manifest.get("summary") if isinstance(manifest.get("summary"), dict) else {}
            apt_sources_count = int(summary_info.get("apt_sources_count") or 0)

        pkg_file = snap_dir / "packages.tsv"
        if pkg_file.is_file() and not pkg_file.is_symlink():
            for row in _parse_packages_tsv(pkg_file.read_text(encoding="utf-8", errors="ignore")):
                if _is_installed_status(row["status"]):
                    packages[row["package"]] = row.get("version") or ""
                if _is_hold_status(row["status"]):
                    holds.add(row["package"])

        man_file = snap_dir / "selections" / "manual.txt"
        if man_file.is_file() and not man_file.is_symlink():
            manual = set(_sort_lines(man_file.read_text(encoding="utf-8", errors="ignore")))

        auto_file = snap_dir / "selections" / "auto.txt"
        if auto_file.is_file() and not auto_file.is_symlink():
            auto = set(_sort_lines(auto_file.read_text(encoding="utf-8", errors="ignore")))

        holds_file = snap_dir / "selections" / "holds.txt"
        if holds_file.is_file() and not holds_file.is_symlink():
            holds.update(_sort_lines(holds_file.read_text(encoding="utf-8", errors="ignore")))

        cfg_idx = snap_dir / "configs" / "index.json"
        if cfg_idx.is_file() and not cfg_idx.is_symlink():
            idx_data = json.loads(cfg_idx.read_text(encoding="utf-8"))
            for item in idx_data.get("files") or []:
                if isinstance(item, dict) and item.get("path"):
                    configs[str(item["path"])] = str(item.get("sha256") or "")
    else:
        meta_file = base_dir / f"meta-{sid}.json"
        if meta_file.is_file() and not meta_file.is_symlink():
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            kernel_release = meta.get("kernel")
            rules_sha256 = meta.get("rules_sha256")

        pkg_file = base_dir / f"packages-{sid}.tsv"
        if pkg_file.is_file() and not pkg_file.is_symlink():
            for row in _parse_packages_tsv(pkg_file.read_text(encoding="utf-8", errors="ignore")):
                if _is_installed_status(row["status"]):
                    packages[row["package"]] = row.get("version") or ""
                if _is_hold_status(row["status"]):
                    holds.add(row["package"])

        man_file = base_dir / f"manual-{sid}.txt"
        if man_file.is_file() and not man_file.is_symlink():
            manual = set(_sort_lines(man_file.read_text(encoding="utf-8", errors="ignore")))

    return {
        "summary": {
            "snapshot_id": sid,
            "schema_version": schema,
            "status": entry.get("status") or "UNKNOWN",
            "kernel": kernel_release,
            "rules_sha256": rules_sha256,
            "apt_sources_count": apt_sources_count,
            "packages_count": len(packages),
            "configs_count": len(configs),
        },
        "packages": packages,
        "manual": manual,
        "auto": auto,
        "holds": holds,
        "configs": configs,
    }


def _cap_list(items: list[Any], limit: int = _MAX_DIFF_ITEMS) -> tuple[list[Any], bool]:
    if len(items) <= limit:
        return items, False
    return items[:limit], True


def compare_snapshots(
    base_id: str,
    target_id: str,
    snapshot_dir: Path | None = None,
) -> dict[str, Any]:
    """Compare deux snapshots logiques dpkg (v1 ou v2) sans exposer le contenu des fichiers."""
    base_dir = _select_snapshot_dir(snapshot_dir, for_write=False)
    base_entry = find_snapshot(base_id, base_dir, include_invalid=True)
    if base_entry is None:
        raise FileNotFoundError(f"Snapshot de référence introuvable : {base_id}")
    target_entry = find_snapshot(target_id, base_dir, include_invalid=True)
    if target_entry is None:
        raise FileNotFoundError(f"Snapshot cible introuvable : {target_id}")

    a = _load_snapshot_compare_view(base_dir, base_entry)
    b = _load_snapshot_compare_view(base_dir, target_entry)

    a_pkgs, b_pkgs = a["packages"], b["packages"]
    added_names = sorted(set(b_pkgs) - set(a_pkgs))
    removed_names = sorted(set(a_pkgs) - set(b_pkgs))
    changed_names = sorted(name for name in (set(a_pkgs) & set(b_pkgs)) if a_pkgs[name] != b_pkgs[name])

    added_capped, added_trunc = _cap_list([{"package": p, "version": b_pkgs[p]} for p in added_names])
    removed_capped, removed_trunc = _cap_list([{"package": p, "version": a_pkgs[p]} for p in removed_names])
    changed_capped, changed_trunc = _cap_list(
        [{"package": p, "from_version": a_pkgs[p], "to_version": b_pkgs[p]} for p in changed_names]
    )

    cfg_a, cfg_b = a["configs"], b["configs"]
    cfg_added = sorted(set(cfg_b) - set(cfg_a))
    cfg_removed = sorted(set(cfg_a) - set(cfg_b))
    cfg_modified = sorted(path for path in (set(cfg_a) & set(cfg_b)) if cfg_a[path] != cfg_b[path])

    man_add, man_add_t = _cap_list(sorted(b["manual"] - a["manual"]))
    man_rem, man_rem_t = _cap_list(sorted(a["manual"] - b["manual"]))
    auto_add, auto_add_t = _cap_list(sorted(b["auto"] - a["auto"]))
    auto_rem, auto_rem_t = _cap_list(sorted(a["auto"] - b["auto"]))
    hold_add, hold_add_t = _cap_list(sorted(b["holds"] - a["holds"]))
    hold_rem, hold_rem_t = _cap_list(sorted(a["holds"] - b["holds"]))

    return {
        "base": a["summary"],
        "target": b["summary"],
        "full_system_restore_capable": False,
        "packages": {
            "added_count": len(added_names),
            "removed_count": len(removed_names),
            "changed_count": len(changed_names),
            "added": added_capped,
            "removed": removed_capped,
            "changed": changed_capped,
            "truncated": added_trunc or removed_trunc or changed_trunc,
        },
        "selections": {
            "manual_added": man_add,
            "manual_removed": man_rem,
            "auto_added": auto_add,
            "auto_removed": auto_rem,
            "holds_added": hold_add,
            "holds_removed": hold_rem,
            "truncated": man_add_t or man_rem_t or auto_add_t or auto_rem_t or hold_add_t or hold_rem_t,
        },
        "configs": {
            "added": cfg_added[:_MAX_DIFF_ITEMS],
            "removed": cfg_removed[:_MAX_DIFF_ITEMS],
            "modified": [
                {"path": p, "from_sha256": cfg_a[p], "to_sha256": cfg_b[p]}
                for p in cfg_modified[:_MAX_DIFF_ITEMS]
            ],
            "content_exposed": False,
        },
        "metadata_changes": {
            "kernel_changed": a["summary"]["kernel"] != b["summary"]["kernel"],
            "rules_sha256_changed": a["summary"]["rules_sha256"] != b["summary"]["rules_sha256"],
            "apt_sources_delta": b["summary"]["apt_sources_count"] - a["summary"]["apt_sources_count"],
        },
    }

