# Diagnostic `storage`

Sous-module : `deb_slim.diagnostics.storage` (`run_storage_diagnostics(timeout=10.0)`).

## Contrôles

| ID | Description | Source | Seuils / gravité | Remédiation possible |
| :--- | :--- | :--- | :--- | :--- |
| `storage.block_devices` | Inventaire des disques et partitions (limité à 64 entrées). | `lsblk -J -b` (fallback `/proc/partitions`) | `INFO` si collecté ; `UNAVAILABLE`/`TIMEOUT`/`ERROR` si source absente ou illisible | Non (`NONE`) |
| `storage.disk_usage` | Occupation espace des systèmes de fichiers persistants (systèmes virtuels ignorés : `proc`, `sysfs`, `tmpfs`, `overlay`, etc.). | `/proc/self/mounts` + `os.statvfs` | `>= 95%` : `FAIL`/`CRITICAL` ; `>= 80%` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`DEB_SLIM_RULE`: `caches_users`) |
| `storage.inodes_usage` | Occupation des inodes par point de montage persistant. | `/proc/self/mounts` + `os.statvfs` | `>= 95%` : `FAIL`/`CRITICAL` ; `>= 80%` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`DEB_SLIM_RULE`: `caches_users`) |
| `storage.mount_options` | Détection des montages critiques (`/`, `/var`, `/boot`) passés en lecture seule (`ro`) et remplissage `/boot`. | `/proc/self/mounts` | `/` en `ro` : `FAIL`/`CRITICAL` ; `/var` ou `/boot` en `ro` ou `/boot >= 85%` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |

## Limites

- Sur les conteneurs où `/` est de type `overlay`, aucun point de montage persistant n'apparaît dans `storage.disk_usage` (la liste `mounts` est alors vide sans erreur).
- Aucune écriture ni analyse récursive de fichiers utilisateur n'est effectuée.
