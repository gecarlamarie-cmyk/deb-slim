# Rapport L4.4 — Architecture extensible de snapshots natifs (`Btrfs` / `LVM`)

## 1. Objectif et séparation stricte

L4.4 introduit le sous-paquet indépendant `deb_slim/snapshot_providers/` afin de supporter, de manière **strictement optionnelle et désactivée par défaut**, des snapshots natifs système (système de fichiers / bloc) sans jamais les mélanger avec les snapshots logiques `dpkg` v2 (`deb_slim/snapshot.py`).

- Catégorie logique : `logical_dpkg_v2` (`/var/backups/deb-slim/snapshots/`).
- Catégorie native : `native_system` (`native_btrfs` / `native_lvm`).
- `mixed_with_dpkg_snapshots` vaut systématiquement `false`.
- `ensure_not_dpkg_snapshot_path()` refuse toute cible Btrfs placée dans `/var/backups/deb-slim/`.
- Aucun message ne prétend qu'un snapshot `dpkg` permet une restauration complète du système.

## 2. Architecture `SnapshotProvider`

Fichiers ajoutés :

| Fichier | Rôle |
| --- | --- |
| `deb_slim/snapshot_providers/base.py` | Interface abstraite `SnapshotProvider`, dataclasses (`ProviderProbeResult`, `NativeSnapshotInfo`, `NativeOperationResult`, `RestoreConditionsResult`), validation stricte du préfixe `deb-slim-`, interdiction des commandes de partitionnement (`FORBIDDEN_PARTITION_COMMANDS`), runner `shell=False` à environnement assaini (`LC_ALL=C`, `PATH` minimal). |
| `deb_slim/snapshot_providers/btrfs_provider.py` | Fournisseur `BtrfsSnapshotProvider` (snapshots subvolume en lecture seule `-r`). |
| `deb_slim/snapshot_providers/lvm_provider.py` | Fournisseur `LvmSnapshotProvider` (détection séparée **thin pool** et **thick**). |
| `deb_slim/snapshot_providers/registry.py` | `get_providers()`, `get_provider()`, `probe_all_providers()` — **tous désactivés par défaut**. |
| `deb_slim/snapshot_providers/__init__.py` | Exports publics. |

Contrat commun : `probe()`, `check_space()`, `create()`, `list()`, `verify()`, `delete()`, `check_restore_conditions()`, `rollback_instructions()`.

## 3. État des fournisseurs (désactivés par défaut)

| Fournisseur | `enabled_by_default` | `live_tested` | Statut | Raison |
| --- | --- | --- | --- | --- |
| `btrfs` (`native_btrfs`) | `false` | `false` | `EXPERIMENTAL_DISABLED` | Aucun subvolume Btrfs réel dans l'environnement de développement ; testé par mocks uniquement. |
| `lvm` (`native_lvm`) | `false` | `false` | `EXPERIMENTAL_DISABLED` | Aucun VG/thin pool LVM réel dans l'environnement de développement ; testé par mocks uniquement. |

## 4. Limites, risques et prérequis

### Btrfs
- Requiert `btrfs-progs` (`btrfs`), une racine montée en `btrfs` sur un **subvolume dédié** (ex. `@`), et un répertoire cible hors du subvolume photographié (idéalement `@snapshots`).
- Refuse tout layout à plat (sans subvolume dédié) et ne crée jamais de subvolumes ni de partitions.
- Garde-fou d'espace CoW : bloque au-delà de `85 %` d'utilisation ou sous `2 Gio` libres (`ENOSPC` CoW peut figer ou passer `/` en lecture seule).
- Exclus : `/boot/efi` (FAT32), `/boot` (si hors Btrfs), `@home` (si monté séparément).
- Rollback manuel uniquement (`safe_to_auto_restore: false`) : procédure live USB / `grub-btrfs` + redémarrage.

### LVM (Thin & Thick)
- Requiert `lvm2` (`lvs`, `vgs`, `lvcreate`, `lvremove`) et une racine sur `/dev/mapper/<vg>-<lv>`.
- **Thin** : bloque si `data_percent >= 80 %` ou `metadata_percent >= 80 %` (une saturation à 100 % peut figer le système racine). Commande : `lvcreate -s --name deb-slim-... <vg>/<lv>`.
- **Thick** : exige `vg_free >= taille_snapshot` (défaut `2048M`). Risque d'amplification d'écriture et d'invalidation irréversible (`lv_attr` `'I'` / `snap_percent >= 100 %`). Détecté et bloqué par `verify()` et `check_restore_conditions()`.
- Exclus : `/boot`, `/boot/efi`, `/home` s'ils sont hors du LV racine.
- Rollback manuel uniquement (`safe_to_auto_restore: false`) : `lvconvert --merge <vg>/<snap>` (destructif) + redémarrage.

### Sécurité commune & systemd
- Simulation par défaut (`dry_run=True`) ; `confirm=True` **et** activation explicite (`enabled=True`) obligatoires pour créer ou supprimer.
- `list()`, `verify()` et `delete()` ne manipulent **jamais** de snapshots ne commençant pas par `deb-slim-`.
- L'activation réelle côté worker `systemd` exigera un override explicite documenté (`CAP_SYS_ADMIN` / accès `/dev/mapper`), jamais activé par défaut.

## 5. CLI ajoutée (lecture seule)

```bash
deb-slim snapshot providers [--json]
```

Affiche l'état détecté de `btrfs` et `lvm` en lecture seule, clairement séparé des snapshots logiques `dpkg`.

## 6. Vérification

- Nouvelle suite de tests : `deb-slim/tests/test_snapshot_providers.py` (11 tests isolés avec mocks, répertoires temporaires et `/proc/mounts` simulés).
- Résultat global : **`Ran 222 tests in 23.327s — OK (skipped=2)`** (`PyYAML` non installé dans le conteneur).
- Validation syntaxique : **`AST OK: 68 files`**.
- Validation restante avant activation par défaut : essais manuels réels sur deux VMs **Debian 13 (`trixie`)** dédiées (Btrfs subvolumes `@`/`@home`/`@snapshots` et LVM thin pool + LVM thick).
