# CONTEXT — deb-slim

Document de référence technique exhaustif pour reprendre, maintenir ou faire évoluer **deb-slim** sans casser les invariants de sécurité ni la cible système. Il recense **tout ce qui a été réalisé (L0.1 → L4.3)**, **l’état exact de validation** et **tout ce qu’il reste à faire** pour les étapes suivantes.

---

## 1. Mission, périmètre strict et applications protégées

- **Cible unique** : VM **Debian 13 (`trixie`)** multi-utilisateurs (`/home/*`) exécutant **GNOME**.
- **Hors périmètre** : Ubuntu, Debian 12 (`bookworm`) et autres distributions. `deb_slim/os_check.py` bloque le démarrage serveur et toute opération réelle CLI (`apply --execute`, `restore --apply`, `restore apply --confirm`, `recommend --execute`).
- **Usage headless** : aucune dépendance GUI (Tkinter/Qt). Tout passe par l’interface web (`http://127.0.0.1:8000`) ou la CLI (`deb-slim`).

| Élément | Emplacement / paquets | Garantie immuable |
|---|---|---|
| **GNOME Desktop** | `gnome-shell`, `gdm3`, `nautilus`, `nautilus-data`, `gnome-control-center-data`, `seahorse`, `network-manager`, `libmutter-*` | Dans `protected_packages` / `GNOME_CRITICAL_PACKAGES` (couverture dynamique ABI Debian 13 `libmutter-*`) + simulation APT obligatoire |
| **Système de base** | `xserver-xorg-core`, `libc6`, `systemd`, `bash`, `coreutils`, `libwebkit2gtk*`, `libmozjs*`, `libllvm*`, `libicu*`, `mesa-libgallium` | Wildcards vérifiés dans `is_package_protected()` |
| **Brave Browser** | `~/.config/BraveSoftware/**` | Seul `~/.cache/BraveSoftware` est nettoyable |
| **GitHub Copilot** | `/opt/github-copilot/GitHub-Copilot-linux-x64.AppImage`, `~/.config/gh/**` | Raccourci global idempotent dans `/usr/share/applications/github-copilot.desktop` |
| **Mistral Vibe** | `/opt/Vibe/` / `le-chat-desktop`, `~/.vibe/config.toml`, `~/.config/vibe/**` | `vibe-history` reclassé `ATTENTION` (profil `AVANCÉ` uniquement, jamais `PRUDENT`) ; doublons `.desktop.desktop` corrigés |
| **Secrets utilisateur** | `~/.local/share/keyrings/**`, `~/.local/share/pki/**`, `~/.git-credentials`, `~/.ssh/**` | Bloqués par `protected_paths` (non déblocables depuis l’UI ou un profil) |
| **Noyaux Linux** | `linux-image-*`, `linux-headers-*`, `linux-modules-*` | Conserve toujours `uname -r` + au moins le noyau de secours le plus récent (tri `dpkg --compare-versions`) |

---

## 2. Invariants de sécurité (ne JAMAIS affaiblir)

1. **Séparation stricte web / worker** : `deb-slim-web` tourne sous un utilisateur système non privilégié (`nologin`, sans port externe, `127.0.0.1:8000` uniquement) et n’importe **jamais** `executor`, `restore`, `snapshot`, `rules_engine`, `meta_detector`, `logger`, `desktop_fixer`, `os_check`, `scanner`, `subprocess`, `shutil` ni `yaml`.
2. **Socket Unix authentifié** : toute opération privilégiée passe par `/run/deb-slim/worker.sock` (`0660 root:deb-slim-ipc`), protocole IPC v1.0 à liste blanche fermée et vérification noyau `SO_PEERCRED` (`uid=0` ou `deb-slim-web`).
3. **Conservatisme & zéro exécution automatique** : 0 règle cochée par défaut ; profil initial **`PRUDENT`** ; `auto_executable=False` et `auto_execution_allowed=False` partout ; `dry_run=True` / simulation par défaut pour `apply`, `recommend` et `restore`.
4. **Inviolabilité des protections** : `_union_protections()` fusionne en dur `DEFAULT_PROTECTED_PATHS`, `DEFAULT_PROTECTED_PACKAGES` et `GNOME_CRITICAL_PACKAGES` (dont `libmutter-*`). Aucun YAML vide ni aucun profil (`PRUDENT`, `ÉQUILIBRÉ`, `AVANCÉ`) ne peut débloquer une règle `BLOQUÉ` ou rendre `gnome-minimal` auto-sélectionnable.
5. **Confirmations explicites & jetons à usage unique** :
   - Web/IPC : `dry_run` → `plan_token` HMAC à usage unique (lié à `peer_uid` et `rules_sha256`) → `execute` avec `confirm_irreversible=true`.
   - CLI `recommend --execute` : exige `--confirm` (+ `--confirm-sensitive` si action sensible) + revalidation fraîche + verrou exclusif `fcntl.flock`.
   - CLI `restore apply` : simulation par défaut sans `--confirm` ; re-vérification SHA-256 immédiatement avant écriture réelle.
6. **Simulation APT fail-closed** : `apt-get remove/install --simulate` obligatoire ; toute suppression/purge d’un paquet protégé, erreur APT, sortie tronquée/incohérente (L3) ou remplacement `replace_with` non satisfait bloque l’opération.
7. **Défenses web** : auth locale `scrypt` (`/etc/deb-slim/web-auth.hash`, `0640 root:deb-slim-web`), cookie `HttpOnly; SameSite=Strict` (TTL 1 h, 64 sessions max), `X-CSRF-Token` par session, contrôle `Origin`/`Host`, rate limiting glissant (`5/min` login, `10/min` mutations, quotas IPC dédiés côté worker), CSP stricte (`script-src 'self'`), `X-Frame-Options: DENY`, `nosniff`, `no-store`, `escapeHtml()`.
8. **Zéro shell arbitraire & anti-traversal** : `subprocess.run(..., shell=False)` avec listes d’arguments et timeouts ; validation stricte des chemins (`/api/scan`, `validate_ipc_scan_path`, `snapshot_id` par regex, `O_NOFOLLOW`, refus des symlinks).
9. **Confidentialité & honnêteté de portée** :
   - Masquage récursif des secrets (`diagnostics/redaction.py`).
   - Expurgation `user:pass@` dans les sources APT, exclusion stricte de `/etc/apt/auth.conf*` et refus des clés privées/secrets dans les configs sélectives de snapshots.
   - `full_system_restore_capable` vaut **toujours `False`** pour un snapshot logique `dpkg`. Ne jamais prétendre qu’un snapshot `dpkg` restaure intégralement le système.

---

## 3. Ce qui a été réalisé jusqu’à présent (L0.1 → L4.3)

### 🔹 L0 — Audit & fiabilisation
- **L0.1** (`docs/audit/L0_1_AUDIT.md`) : audit complet de sécurité, cohérence et robustesse de la base v1.1.0.
- **L0.2** (`docs/audit/L0_2_CORRECTIONS.md`) : synchronisation de version `1.1.0`, écritures atomiques snapshots, blocage `apply` si snapshot échoue, `DEBIAN_FRONTEND=noninteractive`, contrôle `Purg `, exactitude noyau courant, protections sur `desktop_fixer.py` (collisions/traversal), garde OS sur `restore --apply` et `/api/apply|restore`, classification Dashboard (`PROTÉGÉ` / `NETTOYABLE` / `NEUTRE`) sans double comptage. Suite portée de 72 à 104 tests.

### 🔹 L1 — Séparation de privilèges & durcissement
- **L1.1** (`docs/architecture/L1_1_SECURITY_DESIGN.md`) : architecture cible `deb-slim-web` / `deb-slim-worker`, protocole IPC JSON versionné, modèle de permissions et durcissement systemd.
- **L1.2** (`docs/architecture/L1_2_IPC_PROTOCOL.md`) : implémentation de `deb_slim/ipc_protocol.py`, `deb_slim/worker.py`, `deb_slim/ipc_client.py`, socket Unix `SO_PEERCRED`, liste blanche fermée, limites de taille/timeouts, codes d’erreur stables, `plan_token` HMAC à usage unique, journalisation d’identité et audit JSONL append-only.
- **L1.3** (`docs/architecture/L1_SECURITY_REPORT.md`, `docs/installation/L1_3_INSTALL_GUIDE.md`) :
  - `app/auth.py` (auth locale `scrypt`, sessions bornées, CSRF par session).
  - Migration complète de `app/main.py` vers le worker IPC (aucun import privilégié dans `app/`).
  - `POST /api/rules/raw` désactivé (`403`, `rules.yaml` en lecture seule côté web).
  - Unités systemd séparées (`deb-slim-worker.socket`, `deb-slim-worker.service`, `deb-slim-web.service`) + `tmpfiles.d/deb-slim.conf` + `DEBIAN/{postinst,prerm,postrm}` + `usr-bin-deb-slim`.
  - Écoute `127.0.0.1:8000` uniquement + `IPAddressDeny=any` / `IPAddressAllow=localhost`.
  - Tests : `test_ipc_protocol.py`, `test_worker_integration.py`, `test_web_security.py` (132 tests verts à la fin de L1.3).

### 🔹 L2 — Moteur de diagnostic système (lecture seule)
- **L2.1** (`docs/architecture/L2_1_DIAGNOSTICS_DESIGN.md`) : conception des 9 sous-modules en lecture seule et du modèle commun.
- **L2.2** (`docs/diagnostics/README.md`, `docs/diagnostics/VALIDATION_REPORT.md`, docs individuelles des 9 modules) :
  - `deb_slim/diagnostics/` : `storage`, `memory`, `cpu`, `boot`, `apt`, `kernel`, `services`, `logs`, `security`, plus `models.py`, `exec_utils.py`, `runner.py`.
  - Niveaux `INFO`, `WARNING`, `CRITICAL`, horodatages UTC, détection des collectes incomplètes, gestion des commandes absentes et timeouts, zéro effet de bord.
  - Interface commune (`run_diagnostic`, `run_all_diagnostics`, `get_diagnostic_report`) et CLI `deb-slim diagnose [--category ...] [--json] [--verbose]`.
  - Tests : `test_diagnostics.py`, `test_diagnostics_integration.py`.
- **L2.3** (`docs/diagnostics/L2_3_INTEGRATION_REPORT.md`, `docs/diagnostics/API.md`) :
  - Masquage récursif des secrets (`deb_slim/diagnostics/redaction.py`).
  - 4 opérations IPC lecture seule (`diagnostics.run`, `diagnostics.category`, `diagnostics.get_check`, `diagnostics.history`), quota `diagnose` (`12/min`), cache mémoire `TTL=30s`, historique compact `/var/lib/deb-slim/diagnostics-history.jsonl` (200 entrées max, `O_NOFOLLOW`, `0640`).
  - Routes FastAPI : `GET /api/diagnostics`, `GET /api/diagnostics/history`, `GET /api/diagnostics/{category}`, `GET /api/diagnostics/{id}` + code `ERR_NOT_FOUND` (`404`).
  - Résumé `dashboard` prêt (`build_dashboard_summary()` : score informatif 0–100, alertes top 5, indicateurs clés) sans nouvelle UI créée.
  - CLI `diagnose` routée via le worker IPC si actif (repli local en lecture seule sinon).
  - Tests : `test_diagnostics_api.py` (164 tests verts à la fin de L2.3).

### 🔹 L3 — Nettoyage intelligent, recommandations & exécution contrôlée
- **L3.1** (`docs/architecture/L3_1_CLEANING_DESIGN.md`) : conception des 3 profils (`PRUDENT`, `ÉQUILIBRÉ`, `AVANCÉ`), schéma de règles enrichi rétrocompatible v1 → v2, cartographie des 52 règles et des 7 détecteurs en lecture seule.
- **L3.2** (`docs/recommendations/L3_2_RECOMMENDATIONS_REPORT.md`, `docs/recommendations/README.md`) :
  - `meta_detector.py` : ajout du wildcard `"libmutter-*"` dans `GNOME_CRITICAL_PACKAGES`.
  - `rules_engine.py` : `CleaningProfile`, `DEFAULT_PROFILE = "PRUDENT"`, `normalize_profile()`, `RULE_METADATA_DEFAULTS` pour les **52 règles** (11 `PRUDENT`, 24 `ÉQUILIBRÉ` cumulés, 49 `AVANCÉ` cumulés, 3 exclues : `gnome-minimal`, `desktop-github-copilot`, `desktop-vibe-fix`), `_union_protections()`, `parse_apt_simulate_details()`, `analyze_apt_remove_simulation()`, `compare_debian_versions()` / `sort_kernel_packages_desc()`.
  - `deb_slim/analysis/` : `models.py`, `size_estimator.py` (`st_blocks * 512`, `InodeTracker`, fichiers creux, pas de suivi symlinks, fourchette prudente journaux `[0, 80%]`), `apt_analyzer.py` (gel sur `apt.broken_packages`, vérif `replace_with`, orphelins séparés des résidus `rc`), `detectors.py` (caches + alertes `/proc/*/comm`, anciens noyaux + `headers`/`modules`, doublons `/opt`/`dpkg` + SHA-256 + âge 24 h, gros répertoires `PROTÉGÉ`/`NETTOYABLE`/`NEUTRE`), `recommender.py` (`build_recommendations`, `explain_recommendation`, `summarize_profiles`).
  - Tests : `test_recommendations.py` (23 tests ; 187 tests verts à la fin de L3.2).
- **L3.3** (`docs/recommendations/L3_3_EXECUTION_REPORT.md`) :
  - `deb_slim/analysis/execution.py` : `PreExecutionReport` (avec `report_digest` SHA-256), `validate_final_execution_guard()`, verrou exclusif `fcntl.flock` (`ExecutionLock`), snapshot `dpkg` bloquant conditionnel, exécution règle par règle via `executor.run_rules(..., write_history=False)`, gestion `PARTIAL_ERROR` et `INTERRUPTED` (code CLI `130`), vérification post-exécution (`_verify_post_execution` : fichiers absents, paquets désinstallés, `apt-get check -s`, intégrité des chemins protégés, delta espace disque réel) et entrée d’historique consolidée.
  - CLI : `deb-slim recommend --profile prudent|balanced|advanced [--rule ...] [--no-apt-sim] [--execute --confirm] [--confirm-sensitive] [--expect-digest ...] [--json]`.
  - Tests : `test_smart_execution.py` (12 tests ; 199 tests verts à la fin de L3.3).

### 🔹 L4 — Snapshots v2.0 & restauration contrôlée
- **L4.1** (`docs/architecture/L4_1_SNAPSHOT_DESIGN.md`) : conception complète du modèle v2.0 (manifeste versionné, intégrité SHA-256, staging atomique, collisions, rotation/rétention, épinglage `pins.json`, comparaison multi-arch, étude séparée **Btrfs** et **LVM** en fournisseurs facultatifs, avertissement explicite de portée partielle).
- **L4.2** (`docs/snapshots/L4_2_SNAPSHOT_V2_REPORT.md`, `docs/snapshots/README.md`) :
  - Refonte de `deb_slim/snapshot.py` :
    - Disposition `snapshots/<YYYY-MM-DDTHHMMSSZ-hex8>/` avec `manifest.json` (`schema_version: "2.0"`) et `manifest.sha256` canonique.
    - Commit atomique `.staging/<id>/` (`fsync` fichiers & répertoires, `os.replace()` final), nettoyage sur erreur/`KeyboardInterrupt`, pas de création de dossier sur échec `dpkg-query`/`apt-mark`.
    - Contenu : `packages.tsv` (6 col. avec arch/version/statut/priorité/source, lecture compatible 3 col. v1), `selections/{manual,auto,holds}.txt`, `apt/{repositories.json,sources/*}` (expurgation `user:pass@`, exclusion `auth.conf*`), `system/{metadata,kernels}.json`, `deb_slim/{protections,operations}.json` + `rules_snapshot.yaml`, `configs/` opt-in (`0700`/`0600`, refus secrets/clés privées/symlinks/traversal/taille/quota).
    - `verify_snapshot()` (normal & `--strict`), `load_pins()` / `pin_snapshot()` / `unpin_snapshot()` (`pins.json` séparé pour ne pas casser le SHA-256 du manifeste), `migrate_legacy_snapshot()` (v1 → v2 non destructif), `plan_rotation()` & `rotate_snapshots_detailed()` (suppression 2 phases via `.trash/`, préservation absolue des `INCOMPLETE`, `CORRUPTED`, épinglés et `min_keep_healthy`).
    - Rotation déplacée **après** le commit réussi de `create_snapshot()` dans `executor.py` et `analysis/execution.py`.
    - `ipc_protocol.py` : `_SNAPSHOT_TS_RE` accepte désormais les IDs v2 en plus des timestamps v1.
    - CLI : `deb-slim snapshot create|list|verify`.
  - Tests : `test_snapshot.py` (mis à jour + compat v1) et `test_snapshot_v2.py` (206 tests verts à la fin de L4.2).
- **L4.3** (`docs/snapshots/L4_3_RESTORE_REPORT.md`) :
  - Refonte de `deb_slim/restore.py` en **4 phases** :
    1. `analyze_snapshot()` (existence, expiration, intégrité SHA-256).
    2. `compute_controlled_diff()` (paquets/versions via `compare_debian_versions()`, `manual`, `auto`, transitions `manual ↔ auto`, hashes expurgés APT, configs sauvegardées, `unrestorable_items`).
    3. `simulate_and_validate_restore()` (`apt-cache policy` pour disponibilité des versions exactes, `apt-get install --simulate` avec `parse_apt_simulate_details()`, blocage des erreurs APT réelles et suppressions/purges protégées, vérification SHA-256 des configs).
    4. `execute_controlled_restore()` (simulation par défaut, `CONFIRMATION_REQUIRED` sans `confirm=True`, re-vérification SHA-256 pré-exécution, sauvegarde préalable atomique `.bak` + `backup_manifest.json` en `0600` avant écrasement de toute config, annulation si échec backup, journalisation `deb-slim.log` + `history.jsonl`, rapport `restoration_scope` honnête).
  - Environnement assaini unifié (`_SANITIZED_ENV`) dans `simulate_restore` et `execute_restore`.
  - CLI : `deb-slim restore verify`, `restore plan`, `restore apply` (simulation par défaut sans `--confirm`) + rétrocompatibilité `restore [--snapshot|--list|--dry-run|--apply]`.
  - Tests : `test_controlled_restore.py` (5 tests ; **211 tests verts** à la fin de L4.3).

---

## 4. Architecture actuelle du dépôt

- **`/deb-slim/`** : application Python de production packagée en `.deb` (`amd64`, sans dépendance Node.js).
  - `app/main.py`, `app/auth.py` : serveur FastAPI non privilégié + authentification locale `scrypt`.
  - `deb_slim/` : `cli.py`, `worker.py`, `ipc_protocol.py`, `ipc_client.py`, `rules_engine.py`, `executor.py`, `meta_detector.py`, `desktop_fixer.py`, `snapshot.py`, `restore.py`, `logger.py`, `os_check.py`, `version.py`.
  - `deb_slim/diagnostics/` : 9 modules + `models.py`, `exec_utils.py`, `runner.py`, `redaction.py`.
  - `deb_slim/analysis/` : `models.py`, `size_estimator.py`, `apt_analyzer.py`, `detectors.py`, `recommender.py`, `execution.py`.
  - `scanner/` : `disk_scanner.py`, `ncdu_parser.py`.
  - `rules/rules.yaml` : 52 règles conservatrices.
  - `templates/index.html`, `static/{app.js,style.css}` : UI web 7 onglets.
  - `packaging/` : `build_deb.sh`, `DEBIAN/{control,conffiles,postinst,prerm,postrm}`, `deb-slim-worker.{socket,service}`, `deb-slim-web.service`, `tmpfiles.d/deb-slim.conf`, `usr-bin-deb-slim`, et ancien `deb-slim.service` (conservé à titre historique, exclu du `.deb`).
  - `tests/` : **19 fichiers**, **211 tests**.
- **`/docs/`** : `audit/`, `architecture/`, `installation/`, `diagnostics/`, `recommendations/`, `snapshots/`.
- **Console de démonstration (`server.ts`, `src/`)** : interface React/Vite + Express séparée (exclue du paquet `.deb`).

---

## 5. État de vérification actuel

- **Dernière exécution vérifiée (fin L4.3)** :
  - `PYTHONPATH=deb-slim python3 -m unittest discover -s deb-slim/tests -q` → **`Ran 211 tests in 23.478s — OK (skipped=2)`**.
  - Vérification AST Python sur tout `deb-slim/` → **`AST OK: 62 files`**.
- **Limites connues de l’environnement actuel** :
  - Debian 12.15, Python 3.11.2, `dpkg --compare-versions` disponible.
  - Absent ici : `PyYAML` (explique les 2 tests ignorés), `FastAPI`/`httpx` hors venv complet, GNU `make`, `ruff`, `mypy`, VM Debian 13 (`trixie`) réelle, et pas de dépôt `.git` local (la synchronisation GitHub passe par le panneau GitHub AI Studio).
  - Notes connues sur les tests négatifs : certains tests existants affichent sur `stderr` des messages attendus (`Debian 12 refusé`, `Échec snapshot`, `PyYAML n'est pas installé`, `Interrompu`, mock `SECRET_INTERNAL_DETAIL`).

---

## 6. Tout ce qu’il reste à faire (feuille de route exhaustive)

Ne rien omettre : voici la liste complète des travaux restants, classés par priorité et chantier.

### A. Intégration IPC / API / UI pour L3 (ex. L3.4)
1. Ajouter dans `ipc_protocol.py` et `worker.py` les opérations de recommandation et planification : `analysis.run`, `recommend.preview` / `plan.build`, et `plan.execute` (avec `plan_token` HMAC + `confirm_sensitive` + `report_digest`).
2. Exposer côté FastAPI (`app/main.py`) les routes authentifiées correspondantes : `GET /api/profiles`, `POST /api/plan` (simulation seule), `GET /api/analysis/*`, en conservant `deb-slim-web` sans aucun droit `root`.
3. Faire évoluer l’UI web (`templates/index.html`, `static/app.js`, `static/style.css`) :
   - Sélecteur de profil (`PRUDENT` initial, `ÉQUILIBRÉ`, `AVANCÉ`).
   - Affichage du `PreExecutionReport` (gains dédupliqués vs taille brute dossier, facteurs de risque, simulations APT, éléments bloqués et raisons, badge `sensible` / `redémarrage requis`).
   - Case dédiée de confirmation sensible distincte, jamais de pré-cochage automatique des règles `BLOQUÉ`, `NEUTRE` ou `gnome-minimal`.

### B. Intégration IPC / API / UI pour L4 (ex. L4.4 / suite Snapshots & Restauration)
1. **Opérations IPC `1.x` manquantes** (`ipc_protocol.py`, `worker.py`, `ipc_client.py`) :
   - `snapshots.verify`, `snapshots.diff`, `snapshots.pin`, `snapshots.unpin`, `snapshots.prune_plan`, `snapshots.prune_execute` (avec `prune_execute`, `allow_expired`, `pin`/`unpin` soumis à autorisation explicite / `root` selon `L4_1_SNAPSHOT_DESIGN.md`).
   - Enrichir `snapshots.list` (schéma, état `COMPLETE`/`DEGRADED`/`INCOMPLETE`/`CORRUPTED`/`LEGACY_V1`, `pinned`, `full_system_restore_capable: false`) **sans** exposer de chemins système sensibles ni de contenus `configs/`.
   - Brancher `restore.dry_run` / `restore.execute` sur le rapport complet 4 phases (`run_controlled_restore`), incluant `check_versions=True` et l’option contrôlée `restore_configs`.
2. **Comparaison entre snapshots (`diff_snapshots`)** :
   - Implémenter `diff_snapshots(source_id, target_id, *, include_config_diff=False)` dans `deb_slim/snapshot.py` (paquets indexés par `(nom, arch)` avec `compare_debian_versions()`, transitions `manual ↔ auto`, `holds`, noyaux, sources APT, `rules_sha256`, configs sélectionnées par SHA-256, deltas disque, gestion mixte `LEGACY_V1 ↔ v2.0`).
   - Ajouter la commande CLI `deb-slim snapshot diff <id_a> <id_b> [--json]`, `snapshot pin/unpin` et `snapshot prune [--dry-run|--apply]`.
3. **UI onglet Snapshots & Restauration** :
   - Afficher les badges d’intégrité (`COMPLETE`, `DEGRADED`, `INCOMPLETE`, `CORRUPTED`, `LEGACY_V1`), l’état épinglé, le bouton « Vérifier SHA-256 », la comparaison entre deux snapshots, le plan de rotation et les 4 phases de restauration contrôlée avec avertissement permanent de portée partielle.
4. **Améliorations fonctionnelles de `restore.py`** (à décider/concevoir explicitement avant implémentation) :
   - Réapplication optionnelle et simulée des marques `apt-mark manual/auto/hold` (avec confirmation dédiée).
   - Épinglage/installation de version exacte (`pkg=version`) en opt-in lorsque `apt-cache policy` confirme que la version exacte existe (ou support futur `snapshot.debian.org`).
   - Verrou exclusif `ExecutionLock` partagé entre `executor.py`, `analysis/execution.py` et `restore.py` (et verrou court `snapshots.lock` pour `pin`/`prune`).
   - Nettoyage/migration assistée des snapshots v1 en CLI (`deb-slim snapshot migrate`).

### C. Fournisseurs facultatifs bas niveau Btrfs & LVM (L4.4 selon `L4_1_SNAPSHOT_DESIGN.md`)
1. Définir l’interface `SnapshotProvider` (`probe`, `create`, `list`, `verify`, `delete`, `rollback_instructions`).
2. Implémenter d’abord **`probe()` en lecture seule uniquement** :
   - **Btrfs** : détection montage Btrfs + disposition `@` / `@home` / `@snapshots`, espace CoW libre, `btrfs-progs`, avertissement `/boot` / `/boot/efi` hors subvolume.
   - **LVM** : détection VG/LV, distinction *thin pool* vs *thick*, seuils d’arrêt `data_percent`/`metadata_percent` (ex. 80 %) et `vg_free`.
3. N’activer la création qu’en **opt-in administrateur explicite** avec override systemd documenté (ne jamais ajouter `CAP_SYS_ADMIN` ni l’accès `/dev/mapper` au profil par défaut de `deb-slim-worker.service`).
4. Fournir des **instructions de rollback guidées uniquement** (jamais de bascule destructive de `/` ni `lvconvert --merge` automatique depuis le web).
5. Créer des tests simulés (mocks `btrfs`, `lvs`, `vgs`) puis valider sur VM Debian 13 dédiées (une Btrfs, une LVM).

### D. Intégration visuelle du Dashboard Diagnostic (suite L2.3)
1. Exploiter les données `dashboard` déjà exposées par `GET /api/diagnostics` (`health_score`, `counts`, `highlights`, `modules`, `alerts`) dans `templates/index.html`, `static/app.js` et `static/style.css`.
2. Ajouter un onglet ou panneau Diagnostic (filtrage par catégorie, badges `INFO`/`WARNING`/`CRITICAL`, état incomplet, historique, aucune exposition de secrets).
3. Vérifier la responsivité mobile/tablette/desktop (notamment 390 px, 560 px et 820 px).

### E. Durcissement et validation réelle sur VM Debian 13 (`trixie`)
1. Installer les dépendances complètes de `deb-slim/requirements.txt` (notamment `PyYAML`, `fastapi`, `httpx`, `pytest`, `ruff`, `mypy`, GNU `make`).
2. Exécuter `make test` (vérifier que les **2 tests actuellement ignorés** s’exécutent et passent), `make lint` (corriger tout avertissement Ruff/mypy) et `make build-deb`.
3. Sur une VM Debian 13 (`trixie`) neuve, exécuter `./test_integration.sh` et vérifier :
   - `systemd-analyze verify` et `systemd-analyze security deb-slim-web.service deb-slim-worker.service deb-slim-worker.socket`.
   - Compatibilité de `PrivateUsers=yes` et `MemoryDenyWriteExecute=yes` sur `deb-slim-web.service` avec `SO_PEERCRED`, Python 3.13 et `pydantic-core`.
   - Permissions réelles de `/var/backups/deb-slim` (`0750`), `/var/lib/deb-slim/diagnostics-history.jsonl` (`0640`), `/etc/deb-slim/rules.yaml` (`0640 root:deb-slim-web`), `/etc/deb-slim/auth.token` (`0640 root:adm`), `/etc/deb-slim/web-auth.hash` (`0640 root:deb-slim-web`).
   - Collectes réelles de `deb-slim diagnose` (via worker IPC et sans worker), `deb-slim recommend --profile prudent|balanced|advanced` (sorties réelles `apt-get --simulate`, `dpkg-query`, `journalctl --disk-usage`, `libmutter-*` réel).
   - Cycle réel `deb-slim snapshot create` → `snapshot verify --strict` → `restore verify` → `restore plan` → `restore apply --confirm` (incluant une config sélective + backup `.bak`), ainsi que les actions `locales-all → locales`, purge noyau (`update-initramfs` / `update-grub`), `journalctl --vacuum-time`.
   - Vérification de `degraded`/erreurs quand le worker est arrêté (`HTTP 503` + bannière UI).

### F. Hygiène dépôt, console de démo & préparation de release
1. **Console de démo (`server.ts` / `src/`)** : sécurisation séparée si conservée (exclue du paquet `.deb`), mise à jour éventuelle des vues pour refléter L1–L4 (diagnostics, profils, snapshots v2) et des références aux nouveaux tests/artefacts.
2. **Cohérence mineure `deb-slim/README.md` & `CONTRIBUTING.md`** : aligner sur le `README.md` racine (211 tests, nouvelles commandes CLI, architecture web/worker).
3. **Politique de surcharge monotone `rules.yaml`** (optionnel, différé de L1.3) : si une édition web contrôlée est souhaitée ultérieurement, concevoir une surcouche monotone qui ne peut **jamais** affaiblir les protections intégrées.
4. **Suppression du fichier obsolète** : vérifier si `deb-slim/packaging/deb-slim.service` (ancien service monolithique déjà exclu du `.deb`) peut être archivé ou supprimé proprement.
5. **Check-list avant chaque nouvelle release GitHub** (ex. `1.2.0` ou `2.0.0`) :
   1. Choisir la version cible (compte tenu des évolutions majeures L1–L4) et incrémenter `VERSION` dans `deb-slim/deb_slim/version.py`, `Version:` dans `deb-slim/packaging/DEBIAN/control`, `DEB_SLIM_VERSION` dans `install.sh` et toute référence associée (`server.ts`, `test_integration.sh`, `src/`).
   2. Mettre à jour `CHANGELOG.md` (promouvoir `[Unreleased]` en `[X.Y.Z] — YYYY-MM-DD`).
   3. Exécuter `make test` + `make lint` + `make build-deb`.
   4. Reporter le nouveau SHA256 de `deb-slim/dist/deb-slim_X.Y.Z_amd64.deb.sha256` dans `install.sh` (`DEB_SHA256=...`).
   5. Créer le tag Git et publier le `.deb` + `.sha256` via `./release.sh` (GitHub Releases).
