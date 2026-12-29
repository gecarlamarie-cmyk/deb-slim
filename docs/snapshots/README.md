# Snapshots `deb-slim` v2.0

Un snapshot logique `deb-slim` v2.0 conserve dans `/var/backups/deb-slim/snapshots/<snapshot_id>/` (repli utilisateur hors root uniquement) :

- `manifest.json` (`schema_version: "2.0"`) et `manifest.sha256` ;
- `packages.tsv` (paquets, architecture, version exacte, statut, priorité, source) ;
- `selections/manual.txt`, `selections/auto.txt`, `selections/holds.txt` ;
- `apt/repositories.json` et `apt/sources/*` (identifiants `user:pass@` expurgés, `auth.conf*` exclu) ;
- `system/metadata.json` et `system/kernels.json` ;
- `deb_slim/protections.json`, `deb_slim/rules_snapshot.yaml` (si lisible) et `deb_slim/operations.json` ;
- `configs/` (optionnel, opt-in strict, permissions `0700`/`0600`, refus des secrets, clés privées, liens symboliques et traversals).

Les snapshots legacy v1 (`meta-*.json`, `packages-*.tsv`, `manual-*.txt`) restent lisibles et peuvent être migrés sans perte via `migrate_legacy_snapshot()`.

## Avertissement important

Un snapshot logique `dpkg` **ne permet pas une restauration intégrale du système** (`full_system_restore_capable: false`). Il ne sauvegarde ni `/home`, ni les bases de données, ni `/opt`, ni les fichiers `/etc` non sélectionnés, ni les versions de paquets absentes des dépôts APT.

## Commandes CLI

```bash
deb-slim snapshot create [--config /chemin/absolu ...] [--reason TEXT] [--snapshot-dir DIR] [--json]
deb-slim snapshot list [--valid-only] [--snapshot-dir DIR] [--json]
deb-slim snapshot verify [SNAPSHOT_ID] [--strict] [--snapshot-dir DIR] [--json]
```

- `create` écrit dans `.staging/<id>/` avec `fsync` puis commit atomique via `os.replace()`.
- `list` affiche par défaut les snapshots valides et invalides avec leur schéma et leur état (`COMPLETE`, `DEGRADED`, `INCOMPLETE`, `CORRUPTED`, `LEGACY_V1`).
- `verify` contrôle l'empreinte canonique de `manifest.json`, la taille et le SHA-256 de chaque fichier listé, la cohérence de `packages.tsv` et les fichiers inattendus (`--strict`).

## Restauration contrôlée (L4.3)

```bash
deb-slim restore verify [--snapshot ID] [--snapshot-dir DIR] [--json]
deb-slim restore plan   [--snapshot ID] [--snapshot-dir DIR] [--restore-configs] [--json]
deb-slim restore apply  [--snapshot ID] [--snapshot-dir DIR] [--restore-configs] [--backup-dir DIR] [--confirm] [--json]
```

Le mode simulation est le comportement par défaut : aucune modification réelle n'est effectuée sans `--confirm`.

## Rotation et protection

- L'épinglage est enregistré dans `pins.json` afin de ne jamais modifier `manifest.json` ni son SHA-256.
- La rotation s'exécute **après** le commit réussi d'un nouveau snapshot (dans `executor.py` et `analysis/execution.py`).
- La rotation ne supprime **jamais** un snapshot `INCOMPLETE`, `CORRUPTED`, épinglé, ou le dernier snapshot sain.

## Fournisseurs natifs système (L4.4 — Btrfs / LVM)

Les fournisseurs natifs (`deb_slim/snapshot_providers/`) sont **strictement séparés** des snapshots logiques `dpkg` et **désactivés par défaut** tant qu'ils ne sont pas validés sur des VMs Debian 13 dédiées :

```bash
deb-slim snapshot providers [--json]
```

Voir `L4_4_NATIVE_PROVIDERS_REPORT.md` pour l'architecture `SnapshotProvider`, les prérequis, les seuils d'espace, les limites et les risques.

