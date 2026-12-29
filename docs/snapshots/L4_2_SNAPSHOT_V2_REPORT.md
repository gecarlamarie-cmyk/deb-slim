# Rapport d'implémentation — deb-slim L4.2 (Snapshot v2.0)

## Livrables réalisés

- **Moteur snapshot v2** (`deb_slim/snapshot.py`) :
  - Manifeste versionné `schema_version: "2.0"` + `manifest.sha256` canonique.
  - Capture atomique en `.staging/<snapshot_id>/` (`fsync` fichiers et répertoires, `os.replace()` final vers `snapshots/<snapshot_id>/`, nettoyage automatique sur erreur ou interruption).
  - Identifiants uniques anti-collision (`YYYY-MM-DDTHHMMSSZ-<hex8>`) avec réservation atomique `os.mkdir(..., 0o700)`.
  - Paquets et versions/architectures exactes (`packages.tsv` 6 colonnes, lecture compatible 3 colonnes v1), sélections `manual`, `auto` et `hold`.
  - Sources et préférences APT (`apt/`) avec expurgation des identifiants `user:pass@` et exclusion stricte de `/etc/apt/auth.conf*`.
  - Sauvegarde sélective opt-in des configurations (`configs/`, permissions `0700`/`0600`) avec refus strict des secrets, clés privées, liens symboliques, chemins relatifs/`..` et dépassements de taille/quota.
  - Empreinte SHA-256 pour chaque fichier sauvegardé et `verify_snapshot()` (mode normal et `--strict`).
  - Compatibilité de lecture et migration non destructive v1 → v2 (`migrate_legacy_snapshot()`).
  - Épinglage immuable via `pins.json` (sans altérer `manifest.json`).
  - Rotation fiable en deux phases via `.trash/` préservant systématiquement les snapshots `INCOMPLETE`, `CORRUPTED`, épinglés et le dernier snapshot sain.
  - Indicateur `full_system_restore_capable` toujours à `false` pour un snapshot logique `dpkg`.
- **Restauration & IPC** (`deb_slim/restore.py`, `deb_slim/ipc_protocol.py`, `deb_slim/executor.py`, `deb_slim/analysis/execution.py`) :
  - Vérification d'intégrité systématique avant restauration (refus `CORRUPTED_SNAPSHOT` et `INVALID_SNAPSHOT`).
  - Support TSV v2 (6 colonnes) et legacy v1 (3 colonnes), environnement assaini dans `execute_restore()`, messages explicites de restauration partielle de paquets.
  - Rotation déplacée **après** le commit réussi du nouveau snapshot dans `executor.py` et `analysis/execution.py`.
  - Validation IPC `_SNAPSHOT_TS_RE` étendue aux identifiants v2 (traversal toujours refusé).
- **CLI** (`deb_slim/cli.py`) :
  - `deb-slim snapshot create` (`--config`, `--reason`, `--snapshot-dir`, `--json`)
  - `deb-slim snapshot list` (`--valid-only`, `--snapshot-dir`, `--json`)
  - `deb-slim snapshot verify` (`[SNAPSHOT_ID]`, `--strict`, `--snapshot-dir`, `--json`)
- **Documentation** : `docs/snapshots/README.md` et le présent rapport.

## Validation

- Commande exécutée : `PYTHONPATH=deb-slim python3 -m unittest discover -s deb-slim/tests -q` + vérification AST Python sur l'ensemble de `deb-slim/`.
- Résultat : **206 tests exécutés — OK (`skipped=2`, liés à l'absence de `PyYAML` dans l'environnement)**, **AST OK : 61 fichiers**.
- Nouveaux scénarios couverts (`tests/test_snapshot_v2.py` et `tests/test_snapshot.py`) : manifeste v2 et SHA-256, expurgation APT, refus secrets/clés privées/symlinks/traversal, erreurs disque (`ENOSPC`), interruptions (`KeyboardInterrupt`), fichiers manquants (`INCOMPLETE`), corruption d'octets (`CORRUPTED`), fichiers inattendus (`--strict`), collisions dans la même seconde, rotation préservant les invalides et épinglés, migration v1 → v2, validation IPC, refus de restauration sur snapshot corrompu/incomplet, et commandes CLI `create` / `list` / `verify`.
