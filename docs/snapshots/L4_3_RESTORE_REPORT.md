# Rapport d'implémentation et limites de récupération — deb-slim L4.3

## Restauration contrôlée en 4 phases (`deb_slim/restore.py`)

1. **Analyse du snapshot (`analyze_snapshot`)** : localisation (v2.0 ou legacy v1), contrôle d'expiration et vérification d'intégrité SHA-256 (`verify_snapshot()`). Refuse tout snapshot `CORRUPTED` ou `INCOMPLETE`.
2. **Calcul des différences (`compute_controlled_diff`)** :
   - Paquets manquants (excluant les paquets protégés), paquets ajoutés depuis le snapshot et écarts de versions exactes classés via `dpkg --compare-versions` (`upgraded_since_snapshot` / `downgraded_since_snapshot`).
   - Comparaison des sélections `manual` et `auto` (`apt-mark showmanual` / `showauto`) et transitions `manual ↔ auto` (signalées `UNAVAILABLE_IN_LEGACY_V1` si absentes en v1).
   - Comparaison par empreinte SHA-256 expurgée des dépôts APT (`apt/repositories.json` vs `/etc/apt/sources.list(.d)/*`).
   - Comparaison des fichiers de configuration explicitement sauvegardés (`configs/index.json`).
   - Inventaire explicite de tous les éléments impossibles à restaurer automatiquement (`unrestorable_items`).
3. **Simulation et validation (`simulate_and_validate_restore`)** :
   - Vérification de disponibilité des paquets et de leurs versions exactes via `apt-cache policy` (paquet absent = blocage ; version différente = avertissement explicite).
   - Simulation `apt-get install --simulate` avec environnement assaini et analyse complète (`parse_apt_simulate_details`).
   - Refus immédiat de toute suppression ou purge (`Remv`/`Purg`) d'un paquet protégé ou de toute erreur APT.
   - Validation SHA-256 de chaque fichier de configuration source avant toute restauration.
4. **Exécution confirmée (`execute_controlled_restore`)** :
   - Mode simulation (`dry_run=True`) **par défaut** ; sans confirmation explicite (`confirm=True`), retourne `CONFIRMATION_REQUIRED`.
   - Re-vérification d'intégrité du snapshot immédiatement avant toute écriture réelle.
   - Sauvegarde préalable atomique des fichiers de configuration actuels (`restore-backups/<timestamp>-<snapshot_id>/backup_manifest.json` + `.bak` en `0600`) ; annulation immédiate si la sauvegarde échoue.
   - Journalisation dans `deb-slim.log` et `history.jsonl` (`record_run`), avec rapport final précisant `restoration_scope` (`packages_only` ou `packages_and_selected_configs`) et `full_system_restore_capable: false`.

## Commandes CLI (`deb_slim/cli.py`)

```bash
deb-slim restore verify [--snapshot ID] [--snapshot-dir DIR] [--allow-expired] [--json]
deb-slim restore plan   [--snapshot ID] [--snapshot-dir DIR] [--restore-configs] [--allow-expired] [--json]
deb-slim restore apply  [--snapshot ID] [--snapshot-dir DIR] [--restore-configs] [--backup-dir DIR] [--confirm] [--json]
```

Sans `--confirm`, `deb-slim restore apply` reste strictement en **mode simulation**.

## Limites de récupération (rappel strict)

Un snapshot logique `dpkg` / `deb-slim` v2.0 **ne permet jamais une restauration intégrale du système** :
- Les données utilisateur (`/home`), bases de données (`/var/lib/**`), logiciels hors `dpkg` (`/opt`, `/usr/local`), caches et doublons supprimés ne sont pas restaurés.
- Seuls les fichiers de configuration explicitement sélectionnés à la capture (et exempts de secrets/clés privées/symlinks) peuvent être restaurés.
- Les marques `apt-mark manual/auto/hold` et les fichiers de dépôts APT sont comparés mais ne sont pas réappliqués automatiquement.
- Les versions exactes enregistrées ne peuvent être réinstallées que si elles sont toujours disponibles dans les dépôts APT configurés.
- La partition `/boot/efi`, GRUB et la récupération d'un système non amorçable relèvent exclusivement d'un snapshot système Btrfs/LVM ou d'une sauvegarde externe dédiée.
