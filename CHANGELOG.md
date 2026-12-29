# Changelog

Toutes les modifications notables de **deb-slim** sont consignées dans ce fichier.
Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et [Semantic Versioning](https://semver.org/lang/fr/).

## [Unreleased]

### Ajouté

#### L4.3 — Restauration contrôlée en 4 phases
- **Moteur `deb_slim/restore.py`** structuré en 4 phases :
  1. `analyze_snapshot()` : localisation (v2.0 ou legacy v1), contrôle d’expiration et vérification d’intégrité SHA-256 (`verify_snapshot()`).
  2. `compute_controlled_diff()` : comparaison paquets et versions exactes (`compare_debian_versions()`), sélections `manual`/`auto` et transitions `manual ↔ auto`, sources APT (empreintes expurgées), configurations sauvegardées et inventaire explicite `unrestorable_items`.
  3. `simulate_and_validate_restore()` : vérification de disponibilité des versions via `apt-cache policy`, simulation `apt-get install --simulate` (`parse_apt_simulate_details()`), blocage des paquets indisponibles, erreurs APT réelles et suppressions/purges de paquets protégés, contrôle SHA-256 des configs sources.
  4. `execute_controlled_restore()` : mode simulation par défaut, confirmation explicite obligatoire (`confirm=True`), re-vérification SHA-256 pré-exécution, sauvegarde atomique préalable des configs actuelles (`restore-backups/<timestamp>-<id>/backup_manifest.json` + `.bak` en `0600`, annulation si échec backup), journalisation dans `deb-slim.log` et `history.jsonl`, rapport `restoration_scope` honnête (`full_system_restore_capable: false`).
- **CLI** : ajout de `deb-slim restore verify`, `deb-slim restore plan` et `deb-slim restore apply` (simulation par défaut sans `--confirm`, `--restore-configs`, `--backup-dir`, `--allow-expired`, `--json`), tout en conservant `restore [--snapshot|--list|--dry-run|--apply]`.
- **Tests & docs** : `deb-slim/tests/test_controlled_restore.py` (5 tests) et `docs/snapshots/L4_3_RESTORE_REPORT.md` (limites complètes de récupération).

#### L4.2 — Moteur de snapshot v2.0
- **Moteur `deb_slim/snapshot.py`** :
  - Manifeste JSON versionné (`schema_version: "2.0"`) + `manifest.sha256` canonique, répertoire dédié `snapshots/<YYYY-MM-DDTHHMMSSZ-hex8>/` et indicateur `full_system_restore_capable: false`.
  - Écriture atomique via `.staging/<id>/` (`fsync` fichiers & répertoires, `os.replace()` final), nettoyage sur erreur/`KeyboardInterrupt`, réservation anti-collision `os.mkdir(..., 0o700)`.
  - Capture des paquets et versions/architectures exactes (`packages.tsv` 6 colonnes, lecture compatible 3 colonnes v1), sélections `manual`, `auto` et `hold`, noyau actif/installés, métadonnées système (`/etc/os-release`, architectures dpkg, disques), règles/protections deb-slim et résumé des opérations précédentes.
  - Sources et préférences APT (`apt/`) avec expurgation des identifiants `user:pass@` et exclusion stricte de `/etc/apt/auth.conf*`.
  - Sauvegarde sélective opt-in des configurations (`configs/`, permissions `0700`/`0600`) refusant strictement secrets, clés privées, liens symboliques, chemins relatifs/`..` et dépassements de taille/quota.
  - Vérification d’intégrité SHA-256 (`verify_snapshot()` normal et `--strict`), détection des snapshots `INCOMPLETE` et `CORRUPTED`.
  - Compatibilité de lecture et migration non destructive v1 → v2 (`migrate_legacy_snapshot()`).
  - Épinglage immuable via `pins.json` (sans altérer `manifest.json`).
  - Rotation fiable en deux phases via `.trash/` préservant toujours les snapshots `INCOMPLETE`, `CORRUPTED`, épinglés et le dernier snapshot sain ; déplacée **après** le commit réussi dans `executor.py` et `analysis/execution.py`.
- **IPC** : `_SNAPSHOT_TS_RE` (`deb_slim/ipc_protocol.py`) étendu aux identifiants v2 tout en refusant tout traversal.
- **CLI** : ajout de `deb-slim snapshot create`, `deb-slim snapshot list` et `deb-slim snapshot verify`.
- **Tests & docs** : `deb-slim/tests/test_snapshot_v2.py`, mise à jour de `test_snapshot.py`, `docs/snapshots/README.md` et `docs/snapshots/L4_2_SNAPSHOT_V2_REPORT.md`.

#### L4.1 — Conception du modèle de snapshot
- `docs/architecture/L4_1_SNAPSHOT_DESIGN.md` : spécification du manifeste v2.0, intégrité, détection incomplets, collisions, rotation/rétention, protection, comparaison multi-arch, étude séparée **Btrfs** et **LVM** en fournisseurs facultatifs, et avertissement explicite de portée partielle.

#### L3.3 — Exécution intelligente
- **`deb_slim/analysis/execution.py`** : `PreExecutionReport` (empreinte `report_digest` SHA-256), contrôle final fail-closed (`validate_final_execution_guard()`), verrou exclusif non bloquant `fcntl.flock` (`ExecutionLock`), snapshot `dpkg` bloquant conditionnel, exécution règle par règle via `executor.run_rules(..., write_history=False)`, gestion des échecs partiels (`PARTIAL_ERROR`) et interruptions (`INTERRUPTED`, code CLI `130`), vérification post-exécution et historique consolidé.
- **CLI** : `deb-slim recommend --profile prudent|balanced|advanced [--execute --confirm] [--confirm-sensitive] [--expect-digest ...] [--rule ...] [--no-apt-sim] [--json]`.
- **Tests & docs** : `deb-slim/tests/test_smart_execution.py` (12 tests) et `docs/recommendations/L3_3_EXECUTION_REPORT.md`.

#### L3.2 — Moteur de recommandations & profils
- **`deb_slim/meta_detector.py`** : ajout du motif dynamique `"libmutter-*"` dans `GNOME_CRITICAL_PACKAGES`.
- **`deb_slim/rules_engine.py`** : profils cumulatifs `PRUDENT` (défaut initial), `ÉQUILIBRÉ`, `AVANCÉ`, métadonnées enrichies rétrocompatibles pour les **52 règles** (11 / 24 / 49 / 3 exclues), fusion immuable `_union_protections()`, `parse_apt_simulate_details()`, `analyze_apt_remove_simulation()`, `compare_debian_versions()` et `sort_kernel_packages_desc()`.
- **`deb_slim/analysis/`** : `models.py`, `size_estimator.py` (`st_blocks * 512`, déduplication inode `InodeTracker`, fichiers creux, fourchette journaux `[0, 80%]`), `apt_analyzer.py` (gel sur paquets cassés, vérif `replace_with`, orphelins séparés des résidus `rc`), `detectors.py` (caches + processus actifs, anciens noyaux + `headers`/`modules`, doublons `/opt`/`dpkg` + SHA-256 + âge 24 h, gros répertoires), `recommender.py` (`auto_executable=False`).
- **Tests & docs** : `deb-slim/tests/test_recommendations.py` (23 tests), `docs/recommendations/README.md` et `docs/recommendations/L3_2_RECOMMENDATIONS_REPORT.md`.

#### L3.1 — Conception du nettoyage intelligent
- `docs/architecture/L3_1_CLEANING_DESIGN.md` : définition des 3 profils, schéma enrichi v1 → v2, cartographie des 52 règles et des 7 détecteurs en lecture seule.

#### L2.1 → L2.3 — Moteur & intégration du diagnostic système (lecture seule)
- **Conception** : `docs/architecture/L2_1_DIAGNOSTICS_DESIGN.md`.
- **Moteur `deb_slim/diagnostics/`** : 9 sous-modules (`storage`, `memory`, `cpu`, `boot`, `apt`, `kernel`, `services`, `logs`, `security`), interface commune (`run_diagnostic`, `run_all_diagnostics`, `get_diagnostic_report`), gravités `INFO`/`WARNING`/`CRITICAL`, gestion timeouts/commandes absentes, masquage récursif des secrets (`redaction.py`).
- **IPC & API** : 4 opérations lecture seule (`diagnostics.run`, `diagnostics.category`, `diagnostics.get_check`, `diagnostics.history`), cache `TTL=30s`, quota `12/min`, historique compact `/var/lib/deb-slim/diagnostics-history.jsonl` (200 entrées max), routes `GET /api/diagnostics`, `/api/diagnostics/history`, `/api/diagnostics/{category}`, `/api/diagnostics/{id}`, résumé `dashboard` préparé (`build_dashboard_summary()`), `ERR_NOT_FOUND` (`404`).
- **CLI** : `deb-slim diagnose [--category ...] [--json] [--verbose]` (worker IPC si disponible, repli local en lecture seule).
- **Tests & docs** : `test_diagnostics.py`, `test_diagnostics_integration.py`, `test_diagnostics_api.py`, `docs/diagnostics/` (README, API, 9 fiches, rapports L2.2 et L2.3).

#### L1.1 → L1.3 — Architecture de sécurité, worker privilégié & migration web
- **Conception** : `docs/architecture/L1_1_SECURITY_DESIGN.md` et `docs/architecture/L1_2_IPC_PROTOCOL.md`.
- **Worker & IPC** : `deb_slim/ipc_protocol.py`, `deb_slim/worker.py`, `deb_slim/ipc_client.py` (socket Unix `/run/deb-slim/worker.sock`, `SO_PEERCRED`, liste blanche fermée, `plan_token` HMAC à usage unique, audit JSONL append-only).
- **Migration web & auth** : `app/auth.py` (`scrypt`, cookie `HttpOnly; SameSite=Strict`, CSRF par session, sessions bornées TTL 1 h), migration complète de `app/main.py` vers le worker IPC (aucun import privilégié), `POST /api/rules/raw` désactivé (`403`, lecture seule), CSP stricte, écoute `127.0.0.1:8000` uniquement.
- **Packaging / systemd** : `deb-slim-worker.socket`, `deb-slim-worker.service`, `deb-slim-web.service`, `tmpfiles.d/deb-slim.conf`, `DEBIAN/{postinst,prerm,postrm}`, `usr-bin-deb-slim`.
- **Tests & docs** : `test_ipc_protocol.py`, `test_worker_integration.py`, `test_web_security.py`, `docs/architecture/L1_SECURITY_REPORT.md` et `docs/installation/L1_3_INSTALL_GUIDE.md`.

### Modifié
- **Dashboard** : statuts **PROTÉGÉ / NETTOYABLE / NEUTRE** avec raisons et consignes d’action, légende responsive et résumé des volumes ; les cibles réellement présentes déterminent le récupérable et les chemins imbriqués ne gonflent pas le total.
- **Environnement APT de restauration** : `execute_restore()` utilise désormais le même environnement assaini (`_SANITIZED_ENV`) que `simulate_restore()`.
- **Documentation** : mise à jour complète de `README.md`, `CONTEXT.md` et `CHANGELOG.md` (état L0.1 → L4.3, commandes CLI, API, limites de récupération et feuille de route exhaustive).

### Corrigé (L0.2 — Fiabilisation)
- **Cohérence de version et packaging (`1.1.0`)** : synchronisation de `deb-slim/packaging/DEBIAN/control`, `build_deb.sh`, `deb-slim/install.sh`, `test_integration.sh`, `server.ts`, `Sidebar.tsx` et `DeliverablesView.tsx` avec `deb_slim/version.py`.
- **Snapshots dpkg (`deb_slim/snapshot.py`)** : échec explicite (`RuntimeError`) si `dpkg-query` échoue/est vide ou si `apt-mark showmanual` échoue ; écritures atomiques (`fsync` + `chmod 0640` + `os.replace`) avec nettoyage des fichiers partiels ; gestion des collisions ; validation stricte des timestamps ; détection des fichiers `packages-*.tsv` vides.
- **Exécuteur & simulations (`deb_slim/executor.py`, `deb_slim/rules_engine.py`)** : abandon bloquant de l’application réelle si le snapshot préalable échoue ; `DEBIAN_FRONTEND=noninteractive` et options dpkg non interactives ; contrôle des codes retour APT/noyaux/commandes système avec comptage `error_count` et statut global (`OK` / `PARTIAL_ERROR` / `ERROR`) ; analyse des lignes `Purg ` en plus de `Remv ` ; correspondance exacte du noyau courant (`uname -r`) ; blocage des règles fichiers/dossiers dont toutes les correspondances sont protégées ; refus des règles desktop ou commandes système inconnues.
- **Restauration (`deb_slim/restore.py`)** : `RuntimeError` si `dpkg-query` échoue/est vide pendant le diff ; rejet des snapshots expirés (`EXPIRED`, sauf `allow_expired=True`), invalides (`INVALID_SNAPSHOT`) et corrompus (`CORRUPTED_SNAPSHOT`) ; contrôle du code retour de `apt-get install --simulate` et de `Purg ` ; avertissement journalisé en cas de repli sur `DEFAULT_PROTECTED_PACKAGES`.
- **Raccourcis `.desktop` (`deb_slim/desktop_fixer.py`)** : validation de `target_name` contre les traversées de répertoires et détection en deux passes des collisions de renommage (`CONFLIT`) sans écrasement partiel.
- **Cohérence CLI / API / Scanner / UI** : garde OS Debian 13 appliquée à `restore --apply`, `restore apply --confirm`, `recommend --execute` et `POST /api/apply|restore` (`dry_run=False`) ; code de sortie CLI `1` sur erreurs d’exécution ; appels bloquants exécutés via `asyncio.to_thread` ; préservation des permissions de `rules.yaml` dans `atomic_write_rules()` ; tolérance aux `PermissionError` dans `top_home_directories()` ; gestion d’erreurs et échappement HTML renforcés dans `static/app.js`.
- **Tests de non-régression** : suite portée de 72 à **211 tests** sur **19 fichiers** (2 ignorés hors venv `PyYAML`).

## [1.1.0] — 2026-12-24

### Ajouté
- **Feature 1 — Détection des méta-paquets** (`deb_slim/meta_detector.py`) :
  - Détection des méta-paquets GNOME/KDE (`gnome`, `gnome-core`, `task-gnome-desktop`, `task-desktop`, etc.) via `dpkg-query`.
  - Blocage automatique des règles `apt_packages` qui ciblent les dépendances des méta-paquets détectés (evolution, libreoffice, sane, etc.) tant que `gnome_minimal.enabled = false`.
  - API `GET /api/meta-packages` et infos dans `/api/dashboard`, `/api/rules`.
- **Feature 2 — Mode GNOME minimal** :
  - Nouvelle section `gnome_minimal` dans `rules.yaml` (désactivée par défaut, politique conservatrice).
  - Suppression des méta-paquets en premier, avec simulation `apt-get remove --simulate` obligatoire.
  - Vérification critique : `gnome-shell`, `gdm3`, `nautilus`, etc. ne doivent JAMAIS apparaître dans la cascade de suppression.
  - Règle `gnome-minimal` dans le moteur de règles avec action dédiée dans l'exécuteur.
- **Feature 3 — Snapshots dpkg** (`deb_slim/snapshot.py`) :
  - Création automatique d'un snapshot avant chaque application réelle (3 fichiers : `packages-*.tsv`, `manual-*.txt`, `meta-*.json`).
  - Stockage dans `/var/backups/deb-slim/` (permissions `root:adm` / `0750` via `postinst`).
  - Rotation automatique des snapshots de plus de 30 jours.
  - Badges de fraîcheur : 🟢 récent (<7j), 🟡 ancien (7-30j), 🔴 expiré (>30j).
  - API `GET /api/snapshots` et onglet UI « Snapshots ».
- **Feature 4 — Restauration** (`deb_slim/restore.py`) :
  - CLI `deb-slim restore` avec `--list`, `--snapshot <timestamp>`, `--dry-run`, `--apply`.
  - Calcul de la diff entre snapshot et état actuel, exclusion systématique des `protected_packages`.
  - Simulation `apt-get install --simulate` avant toute réinstallation réelle.
  - API `POST /api/restore`.
- **CLI étendu** : nouvelles commandes `status`, `snapshots`, `restore`. `--version` affiche désormais les méta-paquets détectés et le statut du mode GNOME minimal.
- **Tests** : 4 nouveaux fichiers de tests (`test_meta_detector.py`, `test_snapshot.py`, `test_restore.py`, `test_gnome_minimal.py`) — 39 tests supplémentaires.

### Modifié
- `deb_slim/rules_engine.py` : ajout de `compute_blocked_rules()`, `get_gnome_minimal_config()`, `simulate_gnome_minimal()`, intégration du blocage par méta-paquets dans `build_rules_list()`.
- `deb_slim/executor.py` : création automatique de snapshot avant apply, rotation des snapshots, handler pour l'action `gnome_minimal`.
- `app/main.py` : nouvelles routes `/api/meta-packages`, `/api/snapshots`, `/api/restore`.
- `templates/index.html` : bandeau warning rouge pour méta-paquets détectés, nouvel onglet « Snapshots ».
- `packaging/DEBIAN/postinst` : création de `/var/backups/deb-slim/` avec permissions `root:adm` / `0750`.

## [1.0.0] — 2026-12-22

### Ajouté
- **Cœur Python & sécurité OS** :
  - Détection stricte de Debian 13 (`trixie`) au démarrage (`deb_slim/os_check.py`) et sur `deb-slim apply --execute`.
  - Moteur de règles YAML (`deb_slim/rules_engine.py`) avec garde-fous `protected_paths` / `protected_packages`, simulation `apt-get remove --simulate` (`SKIPPED (protège GNOME)`) et rétention de noyaux (courant + 1 secours).
  - Fichier `deb-slim/rules/rules.yaml` complet et commenté ligne par ligne (caches utilisateurs, doublons AppImage/`.deb`, 22 paquets APT optionnels, anciens noyaux, post-traitement global, raccourcis `.desktop`).
  - Exécuteur dry-run/réel (`deb_slim/executor.py`) avec commandes système en liste blanche (`shell=False`) et journalisation persistante.
  - Correcteur idempotent des raccourcis GNOME (`deb_slim/desktop_fixer.py`) pour GitHub Copilot et Mistral Vibe (`.desktop.desktop` / espaces).
  - Rotation des logs via `RotatingFileHandler` (5 Mo max, 3 backups) dans `deb_slim/logger.py`.
  - CLI headless (`deb_slim/cli.py`) : `--version`, `scan`, `rules`, `apply`.
- **Scanner disque** :
  - Scanner Python pur multi-threadé (`os.walk` + `ThreadPoolExecutor` + `shutil.disk_usage`) dans `scanner/disk_scanner.py`.
  - Fallback et parseur JSON `ncdu -o` dans `scanner/ncdu_parser.py`.
- **Interface web FastAPI + Jinja2 (`http://localhost:8000`)** :
  - 6 onglets : **Dashboard**, **Scan disque**, **Règles**, **Rapport dry-run**, **Historique**, **Configuration** (éditeur `rules.yaml` en direct).
  - Sélection conservatrice (aucune case cochée au premier lancement), recherche dans les règles, tooltips, bouton « Tout cocher (SÛR) ».
  - Système de notifications toast, indicateurs de chargement (spinners) et modale de confirmation en 2 étapes (récapitulatif + case d’irréversibilité) avant `APPLIQUER`.
  - API REST complète : `/api/dashboard`, `/api/scan`, `/api/rules`, `/api/rules/raw` (`GET`/`POST`), `/api/apply`, `/api/history`.
- **Sécurité API** :
  - Validation anti-path-traversal sur `/api/scan` (`validate_scan_path()`, bloque `..`, octets nuls, chemins relatifs et répertoires sensibles hors `/`, `/home`, `/usr`, `/var`, `/opt`).
  - Protection CSRF via en-tête obligatoire `X-Requested-With: deb-slim` sur toutes les requêtes mutantes vers `/api/*`.
  - Limitation de débit en mémoire (10 requêtes mutantes/min/IP, `HTTP 429` + `Retry-After`).
  - Validation YAML stricte (`yaml.safe_load`) vérifiant la présence non vide de `protected_paths` et `protected_packages` + écriture atomique.
  - Échappement HTML systématique (`escapeHtml()`) dans `static/app.js`.
- **Packaging, distribution & racine du dépôt** :
  - `install.sh` à la racine pointant vers `gecarlamarie-cmyk/deb-slim` avec vérification Debian 13, contrôle SHA256 avant installation et activation `systemd`.
  - `Makefile` racine (`run`, `test`, `lint`, `build-deb`, `clean`), `README.md`, `CONTEXT.md`, `CHANGELOG.md` et `deb-slim/requirements.txt`.
  - Paquet Debian `deb-slim_1.0.0_amd64.deb` + `.sha256` (`9ccb272208d58e51f668bc63ceb8643fb005b0058cfd740e88b1e8a5cda88acd`).
  - `DEBIAN/postinst` complété (création `/etc/deb-slim`, copie de secours `/usr/share/deb-slim/rules.yaml`, permissions logs, reload/enable/start `deb-slim.service`).
- **Tests (7 fichiers, 33 tests)** :
  - `test_ncdu_parser.py`, `test_rules_engine.py`, `test_protected_deps.py`, `test_executor.py`, `test_desktop_fixer.py`, `test_cli.py`, `test_api.py`.
- **Console interactive & Livrables (`server.ts`, `src/`)** :
  - Aperçu interactif sombre sur profil de référence Debian 13 avec modale 2 étapes, notifications toast, protection CSRF sur `/api/repo/rules`, explorateur de fichiers, exécution des tests Python et téléchargements `.deb`, `.sha256`, `.tar.gz`.
