# deb-slim L4.1 — Conception du modèle de snapshot

**Statut** : Conception (aucune implémentation à cette étape)  
**Cible** : Debian 13 (Trixie) + GNOME  
**Références** : `deb_slim/snapshot.py`, `deb_slim/restore.py`, `deb_slim/executor.py`, `deb_slim/analysis/execution.py`, `deb_slim/logger.py`, `deb_slim/worker.py`, `deb_slim/cli.py`, `docs/architecture/L1_1_SECURITY_DESIGN.md`, `docs/architecture/L1_2_IPC_PROTOCOL.md`, `docs/architecture/L3_1_CLEANING_DESIGN.md`

---

## 1. Objectifs, périmètre et avertissement fondamental

Cette spécification définit l'évolution du système de snapshots de `deb-slim` vers un **modèle versionné, vérifiable, résilient aux interruptions et comparable**, sans rupture avec les snapshots v1 existants ni promesse trompeuse sur la portée réelle de la restauration.

L'étape **L4.1** couvre exclusivement :
1. L'analyse critique de l'implémentation actuelle (`snapshot.py` et `restore.py`).
2. La définition du **contenu enrichi** et du **manifeste versionné v2.0**.
3. La conception des mécanismes de **vérification d'intégrité**, **détection des snapshots incomplets**, **prévention des collisions**, **rotation fiable**, **politique de rétention**, **protection des sauvegardes** et **comparaison entre snapshots**.
4. L'étude **séparée** de **Btrfs** et de **LVM** comme fournisseurs facultatifs complémentaires.
5. L'alignement avec la séparation `deb-slim-web` / `deb-slim-worker` (L1), le moteur de recommandations/exécution intelligente (L3) et la stratégie de migration incrémentale.

> **Avertissement fondamental — Un snapshot `dpkg` ne permet PAS une restauration intégrale du système**  
> Même enrichi au format v2.0, un snapshot logique `deb-slim` (paquets, versions, marques `manual`/`auto`/`hold`, dépôts APT, noyau, règles `deb-slim` et quelques fichiers de configuration explicitement sélectionnés) **ne constitue pas une image système complète** :
> - il ne sauvegarde **ni** `/home`, **ni** les données applicatives (`/var/lib/**`), **ni** les bases de données, **ni** les fichiers de `/opt` ou `/usr/local`, **ni** les fichiers de `/etc` non explicitement sélectionnés ;
> - il ne garantit **pas** la réinstallation des versions exactes enregistrées si ces versions ont été retirées des dépôts APT courants (hors cache local ou miroir d'archive type `snapshot.debian.org`) ;
> - il ne restaure **ni** les caches/doublons `.AppImage`/`.deb` supprimés, **ni** l'historique utilisateur effacé (`vibe-history`, corbeille) ;
> - il ne permet **pas** de revenir en arrière sur un système qui ne démarre plus (casse `grub`, `initramfs`, `systemd`, `fstab`, partition ESP `/boot/efi`).
>
> Une restauration complète à l'instant *T* relève uniquement d'un fournisseur bloc/système de fichiers (Btrfs, LVM, ou sauvegarde externe dédiée) — et même dans ce cas, le périmètre dépend des sous-volumes/volumes logiques effectivement inclus (voir sections 12 et 13).

> **Hors périmètre L4.1** : aucune modification de code Python, de l'API web, du protocole IPC, de la CLI, des tests ou des unités systemd n'est réalisée à cette étape.

---

## 2. Analyse de l'existant (`snapshot.py` et `restore.py`)

### 2.1 Architecture actuelle (format v1)

Aujourd'hui, `deb_slim/snapshot.py` stocke chaque snapshot à plat dans `/var/backups/deb-slim/` (repli vers `~/.local/share/deb-slim/snapshots/`) sous la forme de **3 fichiers indépendants** :

- `packages-<timestamp>.tsv` : sortie de `dpkg-query -W -f '${Package}\t${Version}\t${Status}\n'` (délai 30 s, refusé si vide).
- `manual-<timestamp>.txt` : sortie de `apt-mark showmanual` (délai 15 s).
- `meta-<timestamp>.json` : `timestamp`, `created_at`, `deb_slim_version`, `rules_hash` (SHA-256 de `rules.yaml`), `hostname`, `kernel` (`os.uname().release`), `meta_packages_detected`, `rules_applied`, `disk_usage_before` (`/` uniquement).

Les écritures passent par `_atomic_write_text()` (`NamedTemporaryFile` + `flush` + `fsync` + `chmod 0o640` + `os.replace`) avec suppression de rattrapage des fichiers déjà écrits en cas d'`OSError`.

### 2.2 Points forts à conserver

- Écriture atomique par fichier individuel avec `fsync` et permissions `0o640` (répertoire `0o750`).
- Validation stricte du format de timestamp (`_TIMESTAMP_RE`) contre le *path traversal*.
- Refus bloquant de `apply` / `execute_recommendations` si `create_snapshot()` échoue (`executor.py`, `analysis/execution.py`).
- Capture `dpkg-query` obligatoire et non vide.
- Simulation systématique (`apt-get install --simulate`) et vérification des paquets protégés dans `restore.py` avant toute réinstallation.
- Refus par défaut des snapshots expirés (> 30 jours), avec `allow_expired` réservé à `root` (`uid=0`) côté worker IPC (`worker.py:798-803`, `918-919`).

### 2.3 Limites et vulnérabilités identifiées

L'inspection de `snapshot.py`, `restore.py`, `executor.py`, `analysis/execution.py`, `worker.py` et `cli.py` met en évidence **14 lacunes concrètes** :

| # | Domaine | Constat exact dans l'existant | Impact |
| --- | --- | --- | --- |
| 1 | **Informations partielles** | Pas de capture de `apt-mark showauto`, ni de `apt-mark showhold`, ni des architectures (`dpkg --print-architecture` / `--print-foreign-architectures`), ni de `/etc/os-release`. | Impossible de reconstruire les marques d'installation, les holds ou un diagnostic de contexte multi-arch. |
| 2 | **Dépôts APT absents** | Aucune trace de `/etc/apt/sources.list`, `/etc/apt/sources.list.d/*` ni `/etc/apt/preferences*`. | Impossible d'expliquer pourquoi une version était disponible ou a disparu lors d'une restauration. |
| 3 | **Noyaux incomplets** | Seul `os.uname().release` est mémorisé (pas les noyaux installés ni `reboot-required`). | Impossible de comparer les noyaux présents avant/après `kernels-prune-old`. |
| 4 | **Règles non figées** | Seul `rules_hash` est enregistré, sans copie de la configuration de règles ni des protections actives. | Après modification de `rules.yaml`, impossible de relire le contexte exact qui a produit le nettoyage. |
| 5 | **Configs non couvertes** | Aucun mécanisme pour archiver une liste explicite de fichiers de configuration ciblés. | Aucune traçabilité sur une modification de config APT/deb-slim/locale liée à une opération. |
| 6 | **Absence d'intégrité** | Aucune empreinte SHA-256 pour `packages-*.tsv`, `manual-*.txt` ou `meta-*.json`. | Une troncature ou corruption silencieuse passe inaperçue (la seule vérification est `st_size > 0`). |
| 7 | **Pas de chaînage historique** | Aucun lien vers l'entrée précédente de `history.jsonl` ni le résultat du dernier run (`run_id`, statut, erreurs). | Analyse post-incident difficile quand plusieurs opérations s'enchaînent. |
| 8 | **Atomicity inter-fichiers** | Les 3 fichiers sont écrits séquentiellement dans le dossier cible. Un `SIGKILL` ou une coupure de courant après `packages` et `manual` laisse des fichiers orphelins invisibles dans `list_snapshots()`. | Fuites disque et risque de jeu de fichiers partiel si `meta` est écrit en premier ou corrompu ensuite. |
| 9 | **Collision de noms (TOCTOU)** | `_unique_timestamp()` vérifie `.exists()` puis crée les fichiers plus tard, sans création atomique réservée (`mkdir(exist_ok=False)`). | Deux créations simultanées (ex. CLI + worker si verrou contourné ou chemin partagé) peuvent choisir le même nom et s'écraser mutuellement. |
| 10 | **Écriture de `deb_slim` / `meta` non filtrée** | `list_snapshots()` ignore silencieusement (`except (JSONDecodeError, OSError): continue`) tout `meta-*.json` cassé et ne signale ni fichiers orphelins ni `manual-*.txt` manquant/corrompu. | Un snapshot incomplet ou altéré disparaît sans alerte au lieu d'apparaître en `INCOMPLETE`/`CORRUPTED`. |
| 11 | **Rotation fragile** | `rotate_snapshots()` appelle `unlink()` dès `snap_dt < cutoff` sans vérifier qu'il reste au moins 1 snapshot sain, sans notion d'épinglage, sans quota disque, et avant la création du nouveau snapshot dans `executor.py:93` et `execution.py:869`. | Si le nouveau snapshot échoue après la rotation, l'utilisateur peut perdre ses seuls points de référence valides. |
| 12 | **Repli silencieux de dossier** | `_select_snapshot_dir()` bascule silencieusement vers `FALLBACK_SNAPSHOT_DIR` sur toute `OSError` (même pour une lecture/liste ou un disque plein temporaire). | Risque de split-brain entre `/var/backups/deb-slim` et `~/.local/share/deb-slim/snapshots`. |
| 13 | **Pas de comparaison** | Aucune fonction `diff_snapshots()` n'existe entre deux snapshots. | Impossible d'auditer précisément l'impact entre deux exécutions. |
| 14 | **Incohérence docstring / réalité** | La docstring de `snapshot.py:3` évoque encore « une restauration complète », alors que `restore.py:6-13` documente honnêtement les limites (`manual` non réappliqué, versions non épinglées, configs/fichiers non couverts). | Risque de mauvaise compréhension utilisateur et de sur-confiance dans les snapshots `dpkg`. |

**Limites spécifiques de `restore.py` à traiter explicitement (hors implémentation L4.1)** :
- `_load_snapshot_packages()` ignore la colonne `${Version}` et ne charge que le nom de paquet (`parts[0]`).
- `compute_restore_diff()` ne calcule que `snapshot_packages - current_packages` (pas les paquets *ajoutés* ni les *changements de version* ni les *changements `manual`/`auto`/`hold`*).
- `execute_restore()` utilise `env={**os.environ, ...}` alors que `simulate_restore()` assainit l'environnement (`LC_ALL`, `DEBIAN_FRONTEND`, `PATH` minimal) — incohérence à corriger lors de L4.2/L4.3.
- `restore_from_snapshot()` ne vérifie aucune empreinte cryptographique avant de consommer `packages-*.tsv`.
- `list_snapshots()` expose directement les chemins absolus (`meta_file`, `packages_file`, `manual_file`), ce qui doit être filtré côté IPC/API web (les détails de stockage privilégié ne doivent pas être nécessaires aux clients non privilégiés).
- **Correction documentaire** : dans `restore.py` comme dans la documentation CLI/Web, le message affiché doit indiquer explicitement « restauration partielle de paquets via APT » et non « restauration du système ».

---

## 3. Architecture cible du modèle v2.0

### 3.1 Disposition sur disque (un répertoire par snapshot)

Pour supprimer le scatter de fichiers à plat et garantir une validation atomique de l'ensemble du snapshot, chaque snapshot v2 réside dans **son propre répertoire immuable** :

```text
/var/backups/deb-slim/
├── .staging/                              # Captures en cours (0700), jamais listées comme valides
│   └── 2026-12-27T023000Z-a1b2c3d4/
├── .trash/                                # Suppression en 2 phases pendant la rotation (0700)
├── index.json                             # Cache optionnel reconstructible (jamais source de vérité)
├── snapshots/
│   ├── 2026-12-27T021512Z-7f3a91c0/       # Snapshot v2 complet (0750 root:deb-slim)
│   │   ├── manifest.json                  # Manifeste v2.0 écrit EN DERNIER (point de commit)
│   │   ├── manifest.sha256                # Empreinte SHA-256 canonique du manifeste (optionnel / vérif rapide)
│   │   ├── packages.tsv                   # Paquets installés, versions, arch, statut, priorité, source
│   │   ├── selections/
│   │   │   ├── manual.txt                 # apt-mark showmanual (trié)
│   │   │   ├── auto.txt                   # apt-mark showauto (trié)
│   │   │   └── holds.txt                  # apt-mark showhold + dpkg status hold (trié)
│   │   ├── apt/
│   │   │   ├── repositories.json          # Sources APT parsées + expurgées des secrets
│   │   │   └── sources/                   # Copies expurgées de sources.list(.d)/* et preferences*
│   │   ├── system/
│   │   │   ├── metadata.json              # os-release, hostname, architectures, disques, noyau
│   │   │   └── kernels.json               # Noyau actif + paquets linux-image/headers/modules + reboot_required
│   │   ├── deb_slim/
│   │   │   ├── rules_snapshot.yaml        # Copie figée de la configuration des règles (si lisible)
│   │   │   ├── protections.json           # Union effective protected_paths/packages + GNOME_CRITICAL_PACKAGES
│   │   │   └── operations.json            # Contexte de l'opération courante + résumé des opérations précédentes
│   │   ├── configs/                       # Présent uniquement si des fichiers ont été explicitement sélectionnés
│   │   │   ├── index.json                 # Inventaire (chemin origine, mode, uid, gid, sha256, statut expurgation)
│   │   │   └── files/                     # Copies indexées par identifiant sûr (jamais par chemin brut)
│   │   └── provider/                      # Présent uniquement si un fournisseur Btrfs ou LVM a été invoqué
│   │       └── external.json              # Référence au snapshot Btrfs/LVM (read-only metadata)
│   └── ...
├── meta-2026-12-20_101500.json            # Snapshots legacy v1 conservés à la racine (lecture seule)
├── packages-2026-12-20_101500.tsv
└── manual-2026-12-20_101500.txt
```

**Avantages clés** :
- Le répertoire `.staging/<id>` isole totalement les écritures partielles de la vue `list_snapshots()`.
- Les fichiers `configs/files/` sont stockés sous un identifiant plat (ex. `0001.bin`, `0002.bin` ou par SHA-256) et référencés dans `configs/index.json` : aucune extraction de chemin arbitraire n'est possible.
- Les snapshots legacy v1 (`meta-*.json`, `packages-*.tsv`, `manual-*.txt`) restent à la racine et demeurent **lisibles et comparables** sans migration destructive.

### 3.2 Convention d'identifiant (`snapshot_id`)

Format canonique strict :

```text
<YYYY-MM-DD>T<HHMMSS>Z-<8 hex minuscules>
Exemple : 2026-12-27T021512Z-7f3a91c0
```

Regex de validation : `^(\d{4}-\d{2}-\d{2}T\d{6}Z)-([0-9a-f]{8})$` (les IDs legacy v1 restent reconnus séparément via l'ancienne regex `^\d{4}-\d{2}-\d{2}_\d{6}(?:_[0-9]+)?$`).

### 3.3 Règle de résolution du répertoire de snapshots

- En contexte privilégié (`root` / `deb-slim-worker`), **aucun repli silencieux** vers `~/.local/share/deb-slim/snapshots/` : si `/var/backups/deb-slim` est inaccessible ou plein, la création échoue explicitement et bloque l'opération.
- Le répertoire utilisateur `~/.local/share/deb-slim/snapshots` n'est utilisé qu'en mode utilisateur explicite (CLI non-root / tests / environnement sans privilèges), avec indication claire du `snapshot_dir` actif dans le manifeste et la réponse API.

---

## 4. Contenu détaillé à conserver

| Catégorie | Artefact | Source de collecte (read-only, `shell=False`) | Obligatoire ? | Remarques de sécurité / fiabilité |
| --- | --- | --- | --- | --- |
| **Paquets installés et versions exactes** | `packages.tsv` | `dpkg-query -W -f '${Package}\t${Architecture}\t${Version}\t${Status}\t${Priority}\t${Source}\n'` (délai 30 s) | **Oui** (bloquant si vide/échec) | Tri déterministe (`LC_ALL=C`). Conserve l'architecture pour Debian 13 multi-arch (`amd64`/`i386`). |
| **Paquets manuels** | `selections/manual.txt` | `apt-mark showmanual` (délai 15 s) | **Oui** (bloquant si échec) | Tri déterministe, UTF-8, un paquet par ligne. |
| **Paquets automatiques** | `selections/auto.txt` | `apt-mark showauto` (délai 15 s) | **Oui** (ou `DEGRADED` documenté si absent) | Complète `manual.txt` pour distinguer les paquets sans marque connue ou modifiés entre deux états. |
| **Paquets retenus (`hold`)** | `selections/holds.txt` | `apt-mark showhold` + extraction des statuts `hold` dans `packages.tsv` (délai 15 s) | **Oui** (vide autorisé si aucun hold) | Un fichier vide valide a une empreinte SHA-256 explicite (`e3b0c442...`) et `line_count: 0`. |
| **Dépôts APT** | `apt/repositories.json` + `apt/sources/*` | Lecture bornée de `/etc/apt/sources.list`, `/etc/apt/sources.list.d/*.list`, `*.sources` (deb822), `/etc/apt/preferences`, `/etc/apt/preferences.d/*`, métadonnées de `/etc/apt/trusted.gpg.d/*` (empreintes uniquement) | Recommandé (avertissement si illisible) | **Expurgation obligatoire** : supprimer/masquer tout `user:pass@` dans les URL. **Exclusion stricte** de `/etc/apt/auth.conf`, `/etc/apt/auth.conf.d/*` et de toute clé privée. |
| **Version du noyau** | `system/kernels.json` | `os.uname().release`, filtrage des paquets `linux-image-*`, `linux-headers-*`, `linux-modules-*` dans `packages.tsv`, détection `/var/run/reboot-required` & `.pkgs`, `statvfs("/boot")` | **Oui** | Permet d'identifier immédiatement le noyau actif, les noyaux de secours et un redémarrage en attente. |
| **Métadonnées système** | `system/metadata.json` | `/etc/os-release`, `socket.gethostname()`, `dpkg --print-architecture`, `dpkg --print-foreign-architectures`, `deb_slim.version.VERSION`, `shutil.disk_usage` sur `/`, `/var`, `/boot`, `/home` (si montage distinct), `detect_meta_packages()`, fuseau/UTC | **Oui** | Aucune variable d'environnement brute, aucun token, aucun contenu `/etc/shadow` ou clé. |
| **Configuration des règles `deb-slim`** | `deb_slim/rules_snapshot.yaml` + `deb_slim/protections.json` | Copie figée de `rules_path` (taille plafonnée ex. 1 Mo), `rules_sha256`, union effective `DEFAULT_PROTECTED_PATHS` + `DEFAULT_PROTECTED_PACKAGES` + `GNOME_CRITICAL_PACKAGES` (incl. `libmutter-*`) + config YAML, `profile`, `rules_selected` / `rules_applied` | **Oui** (`protections.json` toujours présent ; copie YAML si fichier présent) | Garantit la reproductibilité d'audit même si `rules.yaml` évolue ensuite. |
| **Fichiers de configuration explicitement sélectionnés** | `configs/index.json` + `configs/files/*` | Allowlist explicite passée à la création ou définie dans une configuration dédiée (voir section 4.1) | **Non** (opt-in strict) | Jamais de capture récursive non bornée. |
| **Empreintes cryptographiques** | `manifest.json` (`artifacts[].sha256`, `manifest_sha256`) + `manifest.sha256` | `hashlib.sha256` en streaming (blocs de 64 Kio) sur chaque artefact et JSON canonique (`sort_keys=True, separators=(",", ":")`) | **Oui** | Voir section 6 (portée exacte de la garantie). |
| **Résultats des opérations précédentes** | `deb_slim/operations.json` | Lecture bornée des *N* dernières entrées (ex. 20) de `history.jsonl` + référence `parent_snapshot_id` + résumé `trigger_operation` (profil, digest `PreExecutionReport`, règles sélectionnées) | Recommandé (vide si aucun historique) | Filtrage des champs internes/sensibles avant archivage. |

### 4.1 Politique stricte pour les fichiers de configuration explicitement sélectionnés

La capture de fichiers de configuration repose sur une **liste blanche explicite** (aucune heuristique du type « sauvegarder tout `/etc` ») :

- **Interdictions absolues (refus avant lecture)** :
  - `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/*`, `/etc/ssh/ssh_host_*_key`, `/etc/ssl/private/**`, `/etc/apt/auth.conf*`, `/etc/NetworkManager/system-connections/**`, `~/.ssh/**`, keyrings, `*.key`, `*.pem` contenant `PRIVATE KEY`.
  - Chemins relatifs, contenant `..`, ou résolvant hors des répertoires autorisés via lien symbolique (`O_NOFOLLOW` / vérification `realpath` contre le préfixe attendu).
  - Fichiers spéciaux (FIFO, sockets, périphériques bloc/caractère).
- **Garde-fous quantitatifs** :
  - Taille maximale par fichier : **1 Mio** (configurable jusqu'à 5 Mio max côté root).
  - Taille cumulée maximale `configs/` par snapshot : **10 Mio**.
  - Nombre maximal de fichiers sélectionnés : **100**.
- **Métadonnées conservées par fichier** : `origin_path`, `stored_name`, `size_bytes`, `sha256`, `mode` (octal), `uid`, `gid`, `mtime_utc`, `redacted` (`bool`), `status` (`CAPTURED` / `MISSING` / `REFUSED_SECRET` / `REFUSED_SIZE` / `REFUSED_TYPE`).
- **Permissions** : dès qu'un fichier `configs/` est présent, le dossier `configs/` est restreint à `0700` (`root:root`) et ses fichiers à `0600`. Il n'est **jamais** exposé brut via l'API web ou l'IPC non privilégié (seul l'inventaire expurgé `origin_path`, `size_bytes`, `sha256`, `status` est visible).

---

## 5. Format de manifeste versionné (`manifest.json` v2.0)

### 5.1 Schéma JSON v2.0

```json
{
  "schema_version": "2.0",
  "snapshot_id": "2026-12-27T021512Z-7f3a91c0",
  "state": "COMMITTED",
  "created_at": "2026-12-27T02:15:12.482910+00:00",
  "committed_at": "2026-12-27T02:15:14.103224+00:00",
  "capture_duration_ms": 1620,
  "snapshot_kind": "logical_dpkg_v2",
  "full_system_restore_capable": false,
  "trigger": {
    "type": "pre_apply",
    "actor": "local:admin",
    "peer_uid": 998,
    "profile": "AVANCÉ",
    "pre_execution_digest": "3a7f...c91e",
    "reason": "Avant exécution des règles APT sélectionnées"
  },
  "parent_snapshot_id": "2026-12-26T180405Z-91de04ab",
  "deb_slim": {
    "version": "1.x.y",
    "rules_path": "/etc/deb-slim/rules.yaml",
    "rules_sha256": "8c12...e45a",
    "rules_selected": ["apt-clean", "kernels-prune-old"]
  },
  "system": {
    "hostname": "debian-trixie-vm",
    "os_id": "debian",
    "os_version_codename": "trixie",
    "os_version_id": "13",
    "kernel_running": "6.12.10-amd64",
    "architecture": "amd64",
    "foreign_architectures": [],
    "reboot_required": false,
    "storage_scope": "system",
    "disk_usage_before": {
      "/": {"total": 42949672960, "used": 18253611008, "free": 24696061952}
    }
  },
  "summary": {
    "packages_installed_count": 1842,
    "packages_manual_count": 146,
    "packages_auto_count": 1696,
    "packages_hold_count": 2,
    "apt_sources_count": 4,
    "kernels_installed_count": 2,
    "selected_configs_count": 3,
    "warnings": []
  },
  "retention": {
    "pinned": false,
    "protected_reason": null,
    "retention_class": "pre_apply",
    "expires_at": "2027-01-26T02:15:12+00:00"
  },
  "previous_operations": {
    "last_run_timestamp": "2026-12-26T18:04:05+00:00",
    "last_run_status": "OK",
    "last_run_profile": "PRUDENT",
    "last_run_reclaimed_bytes": 412876800,
    "recent_count": 5
  },
  "external_provider": {
    "type": "none",
    "ref": null,
    "covers_root": false,
    "covers_home": false
  },
  "artifacts": [
    {
      "path": "packages.tsv",
      "role": "packages",
      "required": true,
      "size_bytes": 124580,
      "sha256": "f4c9...88b1",
      "format": "tsv",
      "line_count": 1842,
      "sensitive": false
    },
    {
      "path": "selections/manual.txt",
      "role": "manual_selections",
      "required": true,
      "size_bytes": 2194,
      "sha256": "11a2...90de",
      "format": "text",
      "line_count": 146,
      "sensitive": false
    },
    {
      "path": "selections/auto.txt",
      "role": "auto_selections",
      "required": false,
      "size_bytes": 24810,
      "sha256": "77bc...01f4",
      "format": "text",
      "line_count": 1696,
      "sensitive": false
    },
    {
      "path": "selections/holds.txt",
      "role": "hold_selections",
      "required": true,
      "size_bytes": 24,
      "sha256": "44d1...a3c8",
      "format": "text",
      "line_count": 2,
      "sensitive": false
    },
    {
      "path": "apt/repositories.json",
      "role": "apt_repositories",
      "required": false,
      "size_bytes": 1420,
      "sha256": "9b0e...551a",
      "format": "json",
      "sensitive": false
    },
    {
      "path": "system/kernels.json",
      "role": "kernels",
      "required": true,
      "size_bytes": 680,
      "sha256": "5e21...d802",
      "format": "json",
      "sensitive": false
    },
    {
      "path": "system/metadata.json",
      "role": "system_metadata",
      "required": true,
      "size_bytes": 910,
      "sha256": "c20f...77ab",
      "format": "json",
      "sensitive": false
    },
    {
      "path": "deb_slim/protections.json",
      "role": "protections",
      "required": true,
      "size_bytes": 1840,
      "sha256": "a911...3210",
      "format": "json",
      "sensitive": false
    },
    {
      "path": "deb_slim/operations.json",
      "role": "previous_operations",
      "required": false,
      "size_bytes": 2310,
      "sha256": "6d42...be09",
      "format": "json",
      "sensitive": false
    }
  ],
  "integrity": {
    "algorithm": "sha256",
    "manifest_canonical_sha256": "e81d...40fe"
  }
}
```

### 5.2 Règles de versionnement et compatibilité ascendante

- **Format `schema_version` (`MAJOR.MINOR`)** :
  - Un changement mineur (`2.1`) ajoute uniquement des champs facultatifs ignorables par un lecteur `2.0`.
  - Un changement majeur (`3.0`) signale une incompatibilité structurelle ; un lecteur `2.x` doit refuser la restauration automatique et signaler `UNSUPPORTED_SCHEMA`.
- **Lecture des snapshots v1** :
  - Tout trio `meta-*.json` / `packages-*.tsv` / `manual-*.txt` est synthétisé à la lecture avec `schema_version: "1.0-legacy"`, `integrity_status: "UNVERIFIED_LEGACY"`, `full_system_restore_capable: false`.
  - Les snapshots v1 restent restaurables uniquement selon les règles existantes (simulation obligatoire, avertissement explicite d'absence d'empreintes cryptographiques).
- **Champ `full_system_restore_capable`** : **toujours `false`** pour un snapshot logique seul (`external_provider.type == "none"`). Il ne doit jamais passer à `true` sur la seule base d'un snapshot `dpkg`.

---

## 6. Vérification d'intégrité cryptographique

### 6.1 Calcul de l'empreinte du manifeste

Pour calculer `integrity.manifest_canonical_sha256` sans auto-référence :
1. Construire l'objet `manifest` avec `integrity.manifest_canonical_sha256` absent (ou égal à `null`).
2. Sérialiser en JSON canonique UTF-8 : `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`.
3. Calculer le SHA-256 de cette séquence d'octets.
4. Écrire le résultat dans `integrity.manifest_canonical_sha256` dans `manifest.json`, et dupliquer cette valeur (optionnelle, contrôle rapide) dans `manifest.sha256`.

### 6.2 Procédure de vérification (`verify_snapshot(snapshot_id)`)

Exécutée à la demande, avant toute comparaison critique, avant toute restauration, et de façon légère lors de la rotation :

1. **Structure et chemins** : vérifier que `snapshot_id` correspond au regex strict, que le dossier n'est pas un lien symbolique (`O_NOFOLLOW` / `is_symlink() == False`), et que chaque `artifact.path` est relatif, normalisé et résout strictement à l'intérieur du dossier du snapshot.
2. **Manifeste** : parser `manifest.json` (limite de taille ex. 2 Mio), vérifier `schema_version`, `snapshot_id == nom_du_dossier`, `state == "COMMITTED"`, et recalculer `manifest_canonical_sha256` (comparer avec `hmac.compare_digest`). Si `manifest.sha256` existe, vérifier la concordance.
3. **Fichiers artefacts** : pour chaque entrée de `artifacts[]` :
   - vérifier la présence (et `not is_symlink()`),
   - vérifier `size_bytes` exact,
   - recalculer le SHA-256 en streaming et comparer via `hmac.compare_digest`,
   - contrôler la cohérence structurelle minimale selon `format` (`packages.tsv` non vide avec au moins un `install ok installed`, JSON parsables, `line_count` cohérent).
4. **Détection de fichiers inattendus** : signaler tout fichier présent dans le dossier du snapshot qui n'est ni `manifest.json`, ni `manifest.sha256`, ni listé dans `artifacts[]` (`UNEXPECTED_FILES` — avertissement ou `CORRUPTED` en mode strict).
5. **Contrôle de cohérence métier** :
   - vérifier que `summary.packages_installed_count` correspond au nombre réel de paquets `install ok installed` dans `packages.tsv` ;
   - vérifier que les paquets de `selections/holds.txt` existent ou sont mentionnés de manière cohérente.

### 6.3 Limite du modèle de menace cryptographique

Un condensat SHA-256 local détecte de manière fiable :
- une écriture tronquée ou une coupure de courant,
- une altération disque accidentelle (*bit rot*),
- une modification involontaire ou non privilégiée d'un fichier d'archive.

Il **ne garantit pas** l'authentification contre un attaquant déjà `root` qui peut recalculer à la fois les artefacts et le manifeste. Si une preuve d'authenticité hors ligne est souhaitée plus tard, une signature détachée optionnelle (clé hors machine / TPM) pourra être ajoutée en champ `integrity.signature` sans casser `schema_version: "2.0"`.

---

## 7. Détection des snapshots incomplets et cycle de vie

### 7.1 Protocole de commit atomique

```text
1. Acquérir verrou d'écriture (ou créer le staging unique avec mkdir(exist_ok=False))
2. Créer .staging/<snapshot_id>/ (mode 0700)
3. Collecter et écrire chaque artefact (flush + fsync de chaque fichier)
4. Calculer SHA-256, tailles, compteurs et valider les invariants obligatoires
   (packages.tsv non vide, manual.txt présent, kernels.json valide)
5. Écrire manifest.json (state = "COMMITTED") en DERNIER (flush + fsync)
6. Écrire manifest.sha256 (flush + fsync)
7. fsync du répertoire .staging/<snapshot_id>/
8. chmod du dossier final (0750, ou 0700 si configs/ présent)
9. os.replace(".staging/<snapshot_id>", "snapshots/<snapshot_id>")  <-- commit atomique POSIX
10. fsync du répertoire snapshots/
```

**En cas d'erreur / `KeyboardInterrupt` / `SIGTERM` avant l'étape 9** :
- Le dossier `.staging/<snapshot_id>` est supprimé dans le bloc `finally` / `except`.
- Si le processus est tué brutalement (`SIGKILL` / panne électrique), le dossier reste cantonné dans `.staging/`, **invisible** pour `list_snapshots()` et `get_latest_snapshot()`.
- Au passage suivant de maintenance/rotation, tout dossier `.staging/*` âgé de plus de `STAGING_ORPHAN_GRACE_MINUTES` (ex. 60 min) et sans verrou actif est signalé dans les logs puis nettoyé.

### 7.2 Machine à états d'un snapshot

| État | Condition de détection | Sélectionnable par `get_latest_snapshot()` ? | Restaurable ? | Supprimable par rotation ? |
| --- | --- | --- | --- | --- |
| `COMPLETE` | Dans `snapshots/`, `manifest.json` valide, `state == "COMMITTED"`, tous artefacts requis présents et hashes OK (optionnels éventuels absents non critiques consignés en `warnings`) | **Oui** | **Oui** (avec simulation obligatoire) | Oui si hors politique de rétention et non protégé |
| `DEGRADED` | `manifest.json` et artefacts **requis** valides (hashes OK), mais un artefact *optionnel* (ex. `apt/repositories.json` ou `operations.json` ou un fichier `configs/` non capturé) est absent/marqué en avertissement lors de la collecte | Oui (avec badge d'avertissement) | Oui (simulation obligatoire + avertissement) | Oui selon rétention |
| `INCOMPLETE` | Dossier présent dans `snapshots/` sans `manifest.json`, ou `manifest.json` sans `state == "COMMITTED"`, ou artefact **requis** manquant, ou artefact en `.staging/` orphelin | **Non** | **Refusé** (`INVALID_SNAPSHOT`) | Oui après délai de grâce (ex. 24 h) et journalisation |
| `CORRUPTED` | `manifest.json` illisible/JSON invalide, écart de `manifest_canonical_sha256`, écart SHA-256 ou `size_bytes` sur un artefact, `packages.tsv` vide/invalide | **Non** | **Refusé** (`CORRUPTED_SNAPSHOT`) | Non automatiquement silencieux : quarantaine / signalement explicite, suppression uniquement manuelle ou après politique dédiée documentée |
| `LEGACY_V1` | Trio racine v1 (`meta-*.json` + `packages-*.tsv` non vide + `manual-*.txt`) sans manifeste v2 | Oui (priorité inférieure à un `COMPLETE` plus récent) | Oui (badge `UNVERIFIED_LEGACY`) | Oui selon rétention v1 |
| `EXPIRED` | `COMPLETE`/`DEGRADED`/`LEGACY_V1` au-delà de la durée de rétention | Non par défaut | Refusé sauf `allow_expired=True` réservé à `root` | Eligible si non épinglé et quota/âge atteint |
| `PROTECTED` | Attribut cumulatif (`retention.pinned == true`, ou dernier snapshot sain existant) | Oui (sauf si expiré) | Oui | **Jamais** |

---

## 8. Gestion des collisions de noms

Le défaut TOCTOU actuel de `_unique_timestamp()` est éliminé par trois défenses combinées :

1. **Entropie native** : identifiant `<YYYY-MM-DD>T<HHMMSS>Z-<uuid4[:8]>` généré avec `secrets.token_hex(4)` (`2^32` combinaisons par seconde).
2. **Réservation atomique POSIX** : création du répertoire staging via `os.mkdir(staging_path, 0o700)` (`exist_ok=False`), qui échoue avec `FileExistsError` de manière atomique au niveau noyau. En cas de collision (statistiquement négligeable), nouvelle tentative jusqu'à `MAX_ID_ATTEMPTS = 5` en régénérant le suffixe aléatoire, en vérifiant aussi l'absence dans `snapshots/` et `.trash/`.
3. **Verrou exclusif partagé** : les créations et rotations déclenchées par `executor.py`, `analysis/execution.py` et `worker.py` opèrent sous le verrou `fcntl.flock` d'exécution (complété si besoin par un verrou court dédié `snapshots.lock` pour la rotation/épinglage).

---

## 9. Rotation fiable

### 9.1 Invariants de rotation

- **Jamais avant la création du nouveau snapshot** : contrairement au flux actuel (`executor.py:93` et `analysis/execution.py:869` qui appellent `rotate_snapshots()` *avant* `create_snapshot()`), la rotation ne s'exécute **qu'après** le commit réussi du nouveau snapshot (ou sur commande dédiée explicite `deb-slim snapshots prune`). Si le disque est vraiment saturé avant la capture, seule une purge manuelle explicite (ou d'anciens `.staging`/`.trash` orphelins) est autorisée.
- **Évaluation avant action (`dry_run=True` possible)** : `plan_rotation()` produit la liste déterministe des snapshots à conserver et à supprimer avec le motif exact de chaque décision (`kept_min_count`, `kept_pinned`, `kept_recent`, `kept_last_healthy`, `remove_expired`, `remove_quota`, `remove_orphan_staging`).
- **Suppression en deux phases** :
  1. Déplacement atomique (`os.replace`) du dossier vers `.trash/<snapshot_id>`.
  2. Suppression récursive sécurisée (sans suivre les liens symboliques, vérifiant que le chemin résout bien sous `.trash/`), puis `fsync` du répertoire.
  3. Journalisation de chaque suppression dans `deb-slim.log` et `audit.log` (identifiant, taille libérée, motif).
- **Échec partiel non silencieux** : si un dossier échoue à être supprimé (`OSError`), la rotation continue sur les autres candidats mais retourne un résultat structuré `{removed, failed, freed_bytes, kept}` sans masquer l'erreur.
- **Tolérance zéro sur les liens symboliques** : un `os.symlink` trouvé dans `snapshots/` ou `.staging/` n'est **jamais** suivi ni traversé récursivement ; seule l'entrée elle-même est signalée (et refusée).

---

## 10. Politique de rétention

Une politique par défaut simple, prévisible et configurable (sans jamais supprimer la dernière sauvegarde saine) :

| Paramètre | Valeur par défaut | Description |
| --- | --- | --- |
| `max_age_days` | `30` | Durée de vie nominale alignée sur `SNAPSHOT_RETENTION_DAYS` actuel. |
| `min_keep_healthy` | `3` | Nombre minimal absolu de snapshots sains (`COMPLETE` / `DEGRADED`) à conserver, **même s'ils dépassent 30 jours**. |
| `max_count` | `50` | Plafond de nombre total de snapshots non épinglés (évite la prolifération en usage intensif). |
| `max_total_bytes` | `512 Mio` | Quota disque maximal pour les snapshots **logiques** (hors Btrfs/LVM). |
| `keep_weekly` | `4` (optionnel) | Conserver 1 snapshot sain par semaine sur les 4 dernières semaines (schéma GFS léger). |
| `staging_orphan_grace_minutes` | `60` | Délai avant nettoyage d'un `.staging/*` orphelin sans verrou actif. |
| `incomplete_grace_hours` | `24` | Délai avant suppression d'un snapshot `INCOMPLETE` signalé. |

**Ordre de priorité lors de l'évaluation de rétention** (le plus protecteur l'emporte) :
1. **Jamais supprimés automatiquement** : `pinned == true`, et le **dernier snapshot sain** (`COMPLETE`/`DEGRADED`).
2. **Conservés tant que possible** : les `min_keep_healthy` snapshots sains les plus récents, et au moins 1 snapshot par semaine (si `keep_weekly > 0`).
3. **Candidats à la suppression** (du plus ancien au plus récent) :
   - d'abord les snapshots dépassant `max_age_days` (hors protégés/épinglés) ;
   - ensuite les snapshots les plus anciens si `count > max_count` ou `total_bytes > max_total_bytes`.
4. **Si le quota `max_total_bytes` ne peut pas être respecté sans enfreindre `min_keep_healthy` ou `pinned`** : la rotation s'arrête et émet un avertissement explicite (`QUOTA_EXCEEDED_PROTECTED`) ; aucune sauvegarde protégée n'est sacrifiée silencieusement.
5. **Différenciation par `trigger.type`** : les snapshots `manual` et `pre_upgrade` peuvent recevoir par défaut une durée étendue (`retention_class: "extended"`, ex. 90 jours) tandis que les snapshots `pre_apply` suivent `max_age_days = 30`.

---

## 11. Protection des sauvegardes

| Mécanisme | Détail technique |
| --- | --- |
| **Épinglage logique (`pinned`)** | Attribut `retention.pinned: bool` et `retention.protected_reason: str` (ex. « Avant migration noyau 6.12 → 6.13 »). Comme le manifeste commitée est immuable (son empreinte couvre tous ses champs), **l'état d'épinglage ne doit pas réécrire `manifest.json`** : il est stocké dans un fichier compagnon d'administration séparé `/var/backups/deb-slim/pins.json` (protégé en écriture `root`, atomique) afin de préserver intacts `manifest.json` et son SHA-256 ! |
| **Dernier snapshot sain protégé** | Impossible de supprimer via rotation automatique le snapshot `COMPLETE`/`DEGRADED` le plus récent, ni via `delete` sans drapeau explicite `--force`. |
| **Permissions POSIX** | Dossier racine `/var/backups/deb-slim` en `0750 root:deb-slim`. Snapshots sans `configs/` en `0750` (fichiers `0640`). Snapshots contenant `configs/` : sous-dossier `configs/` en `0700 root:root` (fichiers `0600`). |
| **Isolation web / worker** | `deb-slim-web` (non privilégié) n'accède **jamais** directement à `/var/backups/deb-slim/`. Toutes les opérations (`list`, `verify`, `diff`, `pin`, `prune`, `restore`) transitent par `deb-slim-worker` via IPC v1.x. |
| **Droits IPC** | `pin` / `unpin`, `prune --apply`, `delete`, et `restore` avec `allow_expired=True` sont réservés aux pairs autorisés (avec `allow_expired`, `delete` et `prune --apply` réservés à `root` `uid=0` ou explicitement confirmés avec journalisation d'identité). |
| **Résistance au path traversal et symlinks** | Validation stricte de `snapshot_id` par regex ; refus immédiat si un dossier ou artefact est un lien symbolique (`O_NOFOLLOW`, `is_symlink()`) ou sort du répertoire de snapshots. |
| **Intégrité des artefacts avant usage** | `restore_from_snapshot()` doit refuser un snapshot `CORRUPTED` ou `INCOMPLETE` avant même d'invoquer `apt-get install --simulate`. |
| **Journalisation d'audit** | Création, vérification en échec, épinglage/désépinglage, suppression et tentative de restauration refusée sont enregistrés avec `snapshot_id`, `peer_uid`/`actor`, résultat et horodatage UTC. |
| **Limitation assumée** | Un administrateur `root` local conserve toujours la possibilité de modifier le système de fichiers ; `pins.json` et les permissions protègent contre les erreurs humaines, la rotation automatique et la compromission de l'interface web. |

---

## 12. Comparaison entre snapshots (`diff_snapshots`)

### 12.1 Modèle de résultat structuré (`SnapshotDiff`)

`diff_snapshots(source_id, target_id, *, include_config_diff=False)` est **strictement en lecture seule** et refuse de masquer une absence d'intégrité (`source_integrity`, `target_integrity` inclus dans la réponse ; si l'un des snapshots est `CORRUPTED` ou `INCOMPLETE`, la comparaison échoue explicitement ou exige un drapeau de diagnostic).

```json
{
  "schema_version": "1.0",
  "compared_at": "2026-12-27T02:40:00+00:00",
  "source": {"snapshot_id": "...", "schema_version": "2.0", "integrity": "COMPLETE"},
  "target": {"snapshot_id": "...", "schema_version": "2.0", "integrity": "COMPLETE"},
  "packages": {
    "added": [{"name": "pkg-a", "arch": "amd64", "version": "1.2-1"}],
    "removed": [{"name": "pkg-b", "arch": "amd64", "version": "0.9-3"}],
    "upgraded": [{"name": "pkg-c", "arch": "amd64", "from": "1.0-1", "to": "1.1-2"}],
    "downgraded": [{"name": "pkg-d", "arch": "amd64", "from": "2.0-1", "to": "1.9-1"}],
    "reinstalled_or_status_changed": [],
    "unchanged_count": 1836
  },
  "selections": {
    "manual_to_auto": ["pkg-x"],
    "auto_to_manual": ["pkg-y"],
    "holds_added": ["linux-image-6.12.10-amd64"],
    "holds_removed": []
  },
  "kernels": {
    "running_changed": false,
    "from_running": "6.12.10-amd64",
    "to_running": "6.12.10-amd64",
    "added_packages": [],
    "removed_packages": ["linux-image-6.12.8-amd64", "linux-headers-6.12.8-amd64"]
  },
  "apt_repositories": {
    "status": "COMPARED",
    "added_sources": [],
    "removed_sources": [],
    "modified_sources": ["debian.sources"]
  },
  "deb_slim_config": {
    "rules_sha256_changed": false,
    "protections_changed": false
  },
  "selected_configs": {
    "status": "COMPARED",
    "added": [],
    "removed": [],
    "modified": [{"origin_path": "/etc/apt/apt.conf.d/99custom", "from_sha256": "...", "to_sha256": "..."}],
    "metadata_only_changed": []
  },
  "storage_delta": {
    "/": {"used_delta_bytes": -1420000000, "free_delta_bytes": 1420000000}
  },
  "warnings": []
}
```

### 12.2 Règles de comparaison

- **Tri et clés uniques** : les paquets sont indexés par `(package_name, architecture)` (et non par nom seul) pour rester exact en multi-arch Debian 13.
- **Comparaison de versions** : réutilisation de `rules_engine.compare_debian_versions()` (via `dpkg --compare-versions`) pour classer correctement `upgraded` vs `downgraded` (gère les epochs `1:...`, tilde `~`, suffixes `+deb13u1`).
- **Compatibilité v1 ↔ v2** : si un snapshot source est `LEGACY_V1`, les sections absentes (`auto`, `holds`, `apt_repositories`, `selected_configs`) retournent explicitement `status: "UNAVAILABLE_IN_LEGACY_V1"` plutôt que des listes vides trompeuses.
- **Confidentialité des diffs de configuration** : par défaut, seuls les chemins et hashes SHA-256 sont retournés (`include_config_diff=False`). Même lorsque `include_config_diff=True` (CLI/root uniquement), le contenu est expurgé des motifs sensibles et borné en taille.

---

## 13. Fournisseurs facultatifs de snapshots bas niveau

Les snapshots logiques `deb-slim` restent **toujours actifs et indépendants**. Btrfs et LVM ne sont étudiés ici que comme **extensions facultatives**, détectées en lecture seule et **jamais activées automatiquement** sans configuration explicite de l'administrateur.

### 13.1 Interface conceptuelle `SnapshotProvider`

Chaque fournisseur facultatif expose un contrat minimal isolé du modèle logique :
- `probe()` → disponibilité, montage/VG détecté, espace libre, prérequis manquants (`read-only`).
- `create(snapshot_id, scope)` → crée un instantané **hors chemin critique par défaut** (ou bloquant uniquement si l'administrateur a explicitement activé `require_provider: true`).
- `list()` → inventaire des snapshots externes portant le marqueur `deb-slim`.
- `verify(ref)` → présence, état (non corrompu / non plein / read-only).
- `delete(ref)` → suppression sécurisée bornée aux seuls snapshots créés par `deb-slim` (préfixe/tag dédié).
- `rollback_instructions(ref)` → **procédure guidée**, sans bascule destructive automatique de la racine depuis l'interface web.

> Le champ `external_provider` du manifeste v2 ne stocke que des métadonnées (`type`, `ref`, `created_at`, `covers_root`, `covers_home`, `read_only`). Si le fournisseur échoue alors qu'il est en mode facultatif (`best_effort`), l'incident est consigné dans `warnings` sans falsifier la portée du snapshot (`covers_root: false`).

---

### 13.2 Étude dédiée : Btrfs

#### Principe
Sur Debian 13 installé sur Btrfs, un snapshot est une référence *copy-on-write* (CoW) quasi instantanée d'un **subvolume** (`btrfs subvolume snapshot -r <src> <dst>`).

#### Prérequis système
- Racine `/` (et éventuellement `/var`, `/home`) montée en `btrfs`, avec `btrfs-progs` installé.
- Organisation propre en **subvolumes dédiés** (ex. `@` pour `/`, `@home` pour `/home`, `@snapshots` pour le stockage des instantanés). Un montage Btrfs « plat » (tout dans subvolume ID 5) rend le rollback nettement plus complexe.
- Sous-volume de snapshots **hors** du subvolume photographié (pour éviter la récursion et conserver la lisibilité).
- Espace disque disponible pour absorber la divergence CoW (suivi de `btrfs filesystem usage` et idéalement quotas `qgroup` si activés).

#### Ce qu'un snapshot Btrfs couvre — et ne couvre pas
- **Couvert** : l'intégralité du subvolume ciblé (`/` inclut `/usr`, `/etc`, `/opt`, `/var/lib/dpkg`, etc., sauf si `/var` est un subvolume séparé).
- **Non couvert par un snapshot de `@` seul** :
  - `/boot/efi` (partition **FAT32** obligatoire en UEFI — hors Btrfs),
  - `/boot` s'il est sur une partition `ext4` séparée,
  - `/home` s'il est dans `@home` séparé (souhaitable : un rollback système ne devrait pas écraser les documents utilisateur récents !),
  - `/var/log`, `/var/cache` ou autres subvolumes exclus.

#### Risques et contraintes opérationnelles
- **Saturation disque CoW** : supprimer des fichiers *après* un snapshot ne libère pas l'espace référencé par ce snapshot ; en cas de pool plein (`ENOSPC`), Btrfs peut passer en lecture seule.
- **Désynchronisation noyau / EFI** : si `/boot` ou `/boot/efi` n'est pas aligné avec le rollback de `/`, le système peut échouer à démarrer sans entrée GRUB dédiée ou secours live.
- **Droits requis** : `CAP_SYS_ADMIN` / `root` (impossible depuis `deb-slim-web`, strictement confiné à `deb-slim-worker` avec noms de sous-volumes validés par liste blanche).
- **Rollback délicat** : le retour arrière sur `/` exige soit un renommage de subvolume + redémarrage, soit un boot sur le snapshot via GRUB (`grub-btrfs`, non installé par défaut sur Debian 13).

#### Recommandation pour Debian 13
Btrfs est **le meilleur fournisseur facultatif** pour un poste Debian 13 **déjà installé avec une disposition à subvolumes (`@`, `@home`, `@snapshots`)**. `deb-slim` ne doit jamais reformater ni convertir un disque existant : il doit se limiter à détecter un layout compatible et, si explicitement activé, créer des snapshots en lecture seule `-r` sous `@snapshots/deb-slim/` (avec politique de rétention plus stricte, ex. max 5–10 snapshots et arrêt au-delà de 85 % d'occupation).

---

### 13.3 Étude dédiée : LVM

#### Principe
Sur Debian 13 installé sur LVM2, deux mécanismes distincts existent :
1. **LVM Thin Provisioning** (`lvcreate -s --name <snap> <vg>/<lv>`) : snapshots alloués dynamiquement dans un *thin pool* (`data` + `metadata`), peu coûteux initialement, adaptés aux snapshots multiples.
2. **LVM classique (thick)** (`lvcreate -s -L <size> -n <snap> <vg>/<lv>`) : espace COW réservé d'avance et fixe ; **un seul** snapshot par LV recommandé (chaque écriture est dupliquée dans chaque snapshot actif).

#### Prérequis système
- `lvm2` installé, volume racine monté sur un LV (`/dev/mapper/<vg>-<lv>`).
- **Thin** : existence d'un *thin pool* préalablement créé et disposant de marge sur `data_percent` et `metadata_percent`.
- **Thick** : extents libres suffisants dans le *Volume Group* (`vgs --noheadings -o vg_free`).

#### Ce qu'un snapshot LVM couvre — et ne couvre pas
- **Couvert** : l'état bloc exact du LV ciblé (système de fichiers + métadonnées + fichiers), y compris `/var/lib/dpkg`, `/etc`, `/usr`, `/opt` s'ils sont sur ce LV.
- **Non couvert** :
  - `/boot` et `/boot/efi` (presque toujours hors LVM sur Debian 13 standard),
  - `/home` s'il est sur un LV séparé (ce qui évite aussi de perdre les fichiers utilisateur au rollback).

#### Risques et contraintes opérationnelles
- **Débordement fatal du snapshot (thick)** : si les modifications dépassent la taille `-L` réservée, LVM marque le snapshot **`invalid`** de manière irréversible (inutilisable pour un rollback).
- **Saturation du *thin pool*** : si `data_percent` ou `metadata_percent` atteint 100 %, **tous** les volumes du thin pool (y compris `/` actif !) peuvent être suspendus ou basculer en erreur I/O. Surveillance obligatoire de `lvs` avant création et blocage strict au-delà d'un seuil sûr (ex. 80 %).
- **Dégradation des performances** : particulièrement sensible sur LVM thick lors de grosses écritures (`apt` / mise à niveau).
- **Rollback destructif au reboot** : `lvconvert --merge <vg>/<snap>` fusionne le snapshot au redémarrage suivant et consomme/supprime le snapshot. Un échec ou un désalignement avec `/boot` nécessite une intervention via initramfs/live USB.
- **Droits requis** : `root` / accès aux nœuds `/dev/mapper` et métadonnées LVM (très peu compatible avec un durcissement systemd trop strict côté worker si activé sans précaution).

#### Recommandation pour Debian 13
LVM **thick** est déconseillé comme mode automatique général (risque d'invalidation et surcoût I/O), mais acceptable en mode **manuel / ponctuel** avant une grosse opération système si le VG dispose d'espace libre suffisant. **LVM thin** est nettement préférable lorsque l'installation Debian 13 a été explicitement provisionnée en thin pool, avec un plafond strict de snapshots (ex. 3–5) et des seuils d'arrêt sur `data_percent` et `metadata_percent`.

---

### 13.4 Comparatif synthétique

| Critère | Snapshot logique `deb-slim` v2 (défaut) | Btrfs (facultatif) | LVM Thick (facultatif) | LVM Thin (facultatif) |
| --- | --- | --- | --- | --- |
| **Disponibilité Debian 13** | **100 % (toujours)** | Seulement si installé sur Btrfs + subvolumes | Si installé sur LVM + espace VG libre | Seulement si thin pool provisionné |
| **Restauration intégrale du système** | **Non** (paquets + métadonnées + configs opt-in) | Quasi complète sur `@` (hors `/boot/efi`, `/boot`, `@home` séparé) | Quasi complète sur le LV racine (hors `/boot`, `/boot/efi`, `/home` séparé) | Quasi complète sur le LV racine (hors `/boot`, `/boot/efi`, `/home` séparé) |
| **Coût de création** | ~1–3 s, quelques centaines de Kio | Quasi instantané, CoW | Rapide, espace réservé fixe (`-L`) | Quasi instantané, allocation dynamique |
| **Snapshots multiples** | Excellent | Très bon | Médiocre (amplification d'écriture) | Bon (sous réserve d'espace pool) |
| **Risque majeur** | Versions absentes des dépôts / configs non incluses | `ENOSPC` CoW, désalignement `/boot` | Snapshot `invalid` si plein, perte perf | Saturation *thin pool* figeant `/` |
| **Rollback automatique web** | Partiel (paquets via APT, simulé) | **Non** (procédure guidée / GRUB / reboot) | **Non** (`lvconvert --merge` + reboot) | **Non** (`lvconvert --merge` + reboot) |
| **Rôle dans `deb-slim`** | **Obligatoire et socle permanent** | Extension opt-in recommandée si compatible | Extension opt-in ponctuelle uniquement | Extension opt-in si thin pool sain |

---

## 14. Intégration dans l'écosystème existant (`L1` / `L2` / `L3`)

### 14.1 Séparation web / worker et IPC

Nouvelles opérations IPC à prévoir ultérieurement (version mineure compatible `1.x`, toutes avec validation stricte de `snapshot_id` et schémas fermés) :

| Opération IPC | Privilège / accès | Effet |
| --- | --- | --- |
| `snapshots.list` (existant, enrichi) | Web / CLI | Retourne résumés, états (`COMPLETE`, `DEGRADED`, `INCOMPLETE`, `CORRUPTED`, `LEGACY_V1`), `pinned`, `full_system_restore_capable` — **sans** exposer de chemins système sensibles ni contenus `configs/`. |
| `snapshots.verify` | Web / CLI | Exécute `verify_snapshot(snapshot_id)` en lecture seule et retourne le rapport d'intégrité détaillé. |
| `snapshots.diff` | Web / CLI | Retourne `SnapshotDiff` (sans diff texte de fichiers de config côté web par défaut). |
| `snapshots.pin` / `snapshots.unpin` | Admin autorisé (`root` ou confirmation locale explicite) | Met à jour `pins.json` de façon atomique + audit. |
| `snapshots.prune_plan` | Web / CLI | Lecture seule : prévisualisation de la rotation (`dry_run=True`). |
| `snapshots.prune_execute` | `root` (`uid=0`) ou jeton confirmé | Exécute la rotation hors snapshots épinglés et dernier snapshot sain. |
| `restore.dry_run` / `restore.execute` (existants) | Existant | Vérifient l'intégrité du snapshot v2 **avant** toute simulation APT ; refusent `CORRUPTED`/`INCOMPLETE`. |

### 14.2 Articulation avec L3 (`analysis/execution.py`) et `executor.py`

- **Source unique** : `analysis/execution.py` et `executor.py` continuent d'appeler `create_snapshot(...)` (enrichi de paramètres optionnels `trigger`, `selected_configs`, `profile`, `pre_execution_digest`, `parent_snapshot_id`).
- **Ordre corrigé** : `create_snapshot()` est exécuté et committé en premier ; `rotate_snapshots()` n'est exécuté **qu'après** un commit réussi, et jamais dans le chemin critique d'échec préalable.
- **Unification de `history.jsonl`** : le résultat consolidé écrit par `analysis/execution.py` inclut désormais `snapshot_id` (en plus de `snapshot_path` pour rétrocompatibilité temporaire) et son `integrity_status`.

### 14.3 Cohérence avec le durcissement systemd

- `deb-slim-web` : reste sans accès à `/var/backups/deb-slim` (`InaccessiblePaths` ou droits groupe refusés).
- `deb-slim-worker` : `ReadWritePaths=/var/backups/deb-slim` conservé. L'activation éventuelle d'un fournisseur **Btrfs** ou **LVM** exigera une configuration explicite d'unité systemd (override documenté, jamais activé par défaut) car les capacités nécessaires (`CAP_SYS_ADMIN` / accès `/dev/mapper`) élargissent sensiblement la surface de privilèges.

---

## 15. Stratégie de migration incrémentale (hors L4.1)

| Étape | Contenu | Garanties |
| --- | --- | --- |
| **L4.2 — Moteur snapshot v2** | Implémenter création staging + commit atomique, manifeste `schema_version: "2.0"`, SHA-256, `auto`/`holds`/APT/noyaux/règles/configs opt-in/historique, `verify_snapshot()`, `pins.json`, `plan_rotation()` + rotation post-commit, `diff_snapshots()`, lecture compatible `LEGACY_V1`, correction du wording `snapshot.py`/`restore.py` et de l'environnement `execute_restore()`. | Tests unitaires (corruption, troncature, collisions concurrentes, rotation avec pinned, symlink attacks, configs secrètes refusées, diff multi-arch & versions Debian). |
| **L4.3 — Intégration IPC / CLI / Web** | Exposer `verify`, `diff`, `pin`, `prune --dry-run/--apply`, enrichir `snapshots.list` et durcir `restore.py` (refus `CORRUPTED`/`INCOMPLETE`, avertissement clair de portée partielle, option d'affichage des changements `manual`/`auto`/`hold` et versions). | Tests IPC + FastAPI sans accès root direct + non-régression L0–L3. |
| **L4.4 — Fournisseurs facultatifs Btrfs / LVM** | Implémenter `probe()` en lecture seule d'abord, puis activation opt-in stricte (drapeau config explicite + override systemd documenté) et instructions de rollback guidées. | Tests simulés (mocks `btrfs`, `lvs`, `vgs`) + validation manuelle sur VM Debian 13 dédiée Btrfs et LVM. |

---

## 16. Plan de vérification et critères d'acceptation (pour L4.2–L4.4)

1. **Intégrité** : toute modification d'un octet dans `packages.tsv`, `manifest.json` ou un artefact entraîne le statut `CORRUPTED` et le refus immédiat de `restore_from_snapshot()`.
2. **Complétude et panne simulée** : une exception ou interruption simulée pendant la capture ne laisse aucun snapshot partiel dans `snapshots/` et n'est jamais retournée par `get_latest_snapshot()`.
3. **Collisions concurrentes** : deux créations simultanées dans la même seconde produisent deux `snapshot_id` distincts sans écrasement.
4. **Rotation sûre** : un snapshot épinglé (`pins.json`) et le dernier snapshot sain ne sont jamais supprimés, même si leur âge dépasse `max_age_days` ou si le quota est atteint ; la rotation n'a jamais lieu avant la réussite du nouveau snapshot.
5. **Sécurité configs** : toute tentative de sélection de `/etc/shadow`, `/etc/apt/auth.conf`, clé privée, chemin `..`, lien symbolique sortant ou fichier dépassant la limite est refusée et tracée (`REFUSED_*`).
6. **Expurgation APT** : les identifiants `user:pass@` dans une ligne `deb` ou `URIs:` sont retirés avant écriture dans `apt/sources/` et `apt/repositories.json`.
7. **Comparaison exacte** : `diff_snapshots()` gère les epochs Debian, les paquets multi-arch, les transitions `manual ↔ auto`, les `holds`, les noyaux et le cas mixte `LEGACY_V1 ↔ v2.0`.
8. **Honnêteté de portée** : `full_system_restore_capable` vaut toujours `false` pour un snapshot logique ; aucun message CLI/API/doc ne prétend qu'un snapshot `dpkg` restaure intégralement le système.
