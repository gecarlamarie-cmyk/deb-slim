# Audit technique `deb-slim` — L0.1

- **Date de l'audit** : 2026-12-24
- **Dépôt** : `gecarlamarie-cmyk/deb-slim`
- **Version applicative observée** : `1.1.0` (`deb-slim/deb_slim/version.py:8`), **incohérente** avec le packaging (`1.0.0`) et la console de démonstration (`1.0.0`).
- **Environnement de vérification (lecture seule)** : Debian `12.15`, Python `3.11.2` (stdlib uniquement : `fastapi`, `yaml`, `pytest`, `httpx`, `ruff`, `mypy` absents ; `make` non vérifié dans ce shell).
- **Méthodologie** : lecture complète des modules backend, frontend Jinja2, packaging, installateurs, scripts racine, console de démonstration (`server.ts`, `src/`), documentation et 11 fichiers de tests, complétée par l'exécution non destructive de la suite `unittest` (`PYTHONDONTWRITEBYTECODE=1`) et des vérifications syntaxiques (`bash -n`, `node --check`). **Aucune modification** n'a été apportée aux fichiers existants et **aucune opération destructive** n'a été lancée.

---

## Résumé exécutif

La base de `deb-slim` présente des fondations fonctionnelles claires (politique conservatrice par défaut, moteur de règles YAML, garde-fous `protected_paths`/`protected_packages`, simulation APT, snapshots `dpkg`, rotation, journalisation et échappement HTML globalement présent). Toutefois, **l'état actuel n'est pas prêt pour une mise en production fiable sur une VM Debian 13 (Trixie) multi-utilisateurs** ni comme socle direct de `deb-slim 2.0`.

Les **risques majeurs confirmés** portent sur :
1. **Absence totale d'authentification/autorisation** sur un démon web exécuté en `root` sur une VM explicitement multi-utilisateurs.
2. **Incohérence bloquante de version et d'artefacts** (`1.1.0` dans `version.py` et `/install.sh`, `1.0.0` dans `DEBIAN/control`, `build_deb.sh`, `test_integration.sh`, `server.ts`, `README.md`, `CONTEXT.md`, `deb-slim/install.sh` avec `<user>`).
3. **Échecs silencieux** dans l'exécuteur réel (`executor.py`), dans les simulations APT (`rules_engine.py`, `restore.py`) et dans la création des snapshots (`snapshot.py`).
4. **Contourne­ment des protections via l'édition YAML** (`validate_rules_yaml_content()` et `POST /api/repo/rules` côté démo).
5. **Restauration et mode GNOME minimal fragiles** (`DEBIAN_FRONTEND=noninteractive` absent, `restore --apply` sans `os_check`, `manual-*.txt` ignoré, `libmutter-14-0` figé à vérifier sur Trixie).
6. **Exposition de `/etc` et `/root`** via le scan de `/` explicitement autorisé par `validate_scan_path()`.

---

## 1. Architecture actuelle

Le dépôt héberge **deux applications distinctes** dans la même arborescence :

```text
/
├── deb-slim/                          # Application Python de production (packagée en .deb)
│   ├── app/main.py                    # Serveur FastAPI + Jinja2, middlewares CSRF/rate-limit
│   ├── deb_slim/
│   │   ├── version.py                 # VERSION="1.1.0", résolution et SHA256 de rules.yaml
│   │   ├── os_check.py                # Détection stricte Debian 13 (trixie)
│   │   ├── meta_detector.py           # Détection méta-paquets + liste statique de dépendances
│   │   ├── rules_engine.py            # Chargement YAML, protections, simulations APT/GNOME minimal, noyaux
│   │   ├── snapshot.py                # Création, listing, recherche et rotation des snapshots dpkg
│   │   ├── restore.py                 # Diff, simulation et réinstallation depuis un snapshot
│   │   ├── executor.py                # Exécution dry-run/réelle + liste blanche commandes système
│   │   ├── desktop_fixer.py           # Raccourcis .desktop Copilot & correction doublons Vibe
│   │   ├── logger.py                  # RotatingFileHandler (5 Mo x 3) + historique JSONL
│   │   └── cli.py                     # CLI headless (--version, scan, rules, apply, status, snapshots, restore)
│   ├── scanner/
│   │   ├── disk_scanner.py            # Scanner Python pur ThreadPoolExecutor + fallback ncdu -o
│   │   └── ncdu_parser.py             # Parseur JSON d'export ncdu v1.x
│   ├── rules/rules.yaml               # Règles conservatrices (copié vers /etc/deb-slim/rules.yaml)
│   ├── templates/index.html           # UI Jinja2 (7 onglets)
│   ├── static/{app.js,style.css}      # JS vanilla + CSS thème sombre
│   ├── packaging/                     # DEBIAN/{control,conffiles,postinst}, deb-slim.service, usr-bin-deb-slim, build_deb.sh
│   ├── tests/                         # 11 fichiers de tests (72 tests, 1 529 lignes)
│   ├── Makefile                       # Doublon partiel du Makefile racine
│   ├── install.sh                     # Doublon cassé de /install.sh
│   ├── README.md                      # Documentation interne désynchronisée (v1.0.0)
│   └── requirements.txt               # Dépendances runtime + dev mélangées
├── install.sh                         # Installateur racine (v1.1.0, SHA256 figé)
├── Makefile                           # Orchestration racine (lint avale les erreurs via `|| true`)
├── release.sh                         # Publication tag + GitHub Release via `gh`
├── test_integration.sh                # Script d'intégration Debian 13 (hardcode v1.0.0)
├── README.md / CONTEXT.md / CHANGELOG.md / CONTRIBUTING.md
└── server.ts + src/ + package.json    # Console de démonstration React/Vite + Express
```

### Séparation application de production vs console de démonstration

| Critère | Production (`deb-slim/`) | Console de démo (`server.ts`, `src/`) | État |
|---|---|---|---|
| Stack | FastAPI + Jinja2 + Python | Express + React/Vite + TypeScript | Séparée |
| Dépendance Node en prod | Aucune (`build_deb.sh` ne copie que `deb-slim/`) | Oui | Correct |
| Cohérence version | `1.1.0` (`version.py`) | `1.0.0` figé (`server.ts:12-13,104,108,204,212,217`, `src/components/Sidebar.tsx:96`, `src/components/DeliverablesView.tsx:120`) | **Désynchronisée** |
| Couverture des fonctionnalités v1.1.0 | `meta_detector`, `gnome_minimal`, `snapshots`, `restore` | **Absentes** (0 occurrence trouvée dans `src/`) | **Obsolète** |
| Cloisonnement écriture | Édite `/etc/deb-slim/rules.yaml` (ou `rules/rules.yaml`) | `POST /api/repo/rules` (`server.ts:173-197`) écrit directement dans `deb-slim/rules/rules.yaml` sans parsing YAML | **Couplage risqué** |
| Exécution des tests | `PYTHONPATH=deb-slim` | `POST /api/repo/run-tests` (`server.ts:241-253`) omet `PYTHONPATH=deb-slim` (échec confirmé : `ModuleNotFoundError`) | **Cassé** |
| Artefacts téléchargeables | Absents (`deb-slim/dist/` inexistant) | Pointe vers `deb-slim_1.0.0_amd64.deb` inexistant | **Cassé** |

---

## 2. Inventaire des fonctionnalités

| Domaine | État réel vérifié | Fichiers / Fonctions clés |
|---|---|---|
| Contrôle OS Debian 13 | Confirmé (avec petite faiblesse regex/chaîne) | `deb_slim/os_check.py` (`is_debian_trixie`, `assert_debian_trixie`) |
| Scanner disque & Top 10 `/home/*` | Confirmé (`ThreadPoolExecutor` + fallback `ncdu -o`) | `scanner/disk_scanner.py` (`get_disk_usage`, `scan_directory`, `top_home_directories`), `scanner/ncdu_parser.py` |
| Classification Dashboard | Confirmé (`PROTÉGÉ` / `NETTOYABLE` / `NEUTRE` + totaux) | `deb_slim/rules_engine.py` (`get_cleanable_patterns`, `classify_path_status`) |
| Moteur de règles YAML | Confirmé (politique conservatrice, 0 règle cochée par défaut) | `deb_slim/rules_engine.py` (`load_rules_config`, `build_rules_list`, `is_path_protected`, `is_package_protected`) |
| Détection méta-paquets | Implémenté mais **statique** (liste figée, pas de requête APT) | `deb_slim/meta_detector.py` (`detect_meta_packages`, `get_blocked_apt_rules`) |
| Mode GNOME minimal | Implémenté mais **simulation et exécution fragiles** | `deb_slim/rules_engine.py` (`simulate_gnome_minimal`), `deb_slim/executor.py` |
| Gestion des noyaux | Implémenté mais **incomplet** (pas de `linux-headers-*`, bug sous-chaîne) | `deb_slim/rules_engine.py` (`list_installed_kernel_packages`, `select_kernels_to_remove`) |
| Exécuteur dry-run / réel | Implémenté mais **codes retour ignorés** et snapshot non bloquant | `deb_slim/executor.py` (`run_rules`, `_remove_path`, `_safe_system_command`) |
| Snapshots `dpkg` | Implémenté mais **non atomique**, tolère fichiers vides | `deb_slim/snapshot.py` (`create_snapshot`, `list_snapshots`, `rotate_snapshots`) |
| Restauration depuis snapshot | Partielle (`manual-*.txt` ignoré, `returncode` non vérifié, pas d'`os_check`) | `deb_slim/restore.py` (`compute_restore_diff`, `simulate_restore`, `execute_restore`, `restore_from_snapshot`) |
| Raccourcis `.desktop` | Implémenté mais **écrasement silencieux** possible côté Vibe | `deb_slim/desktop_fixer.py` (`ensure_github_copilot_desktop`, `fix_vibe_desktop_files`) |
| Journalisation & historique | Implémenté (rotation logs, pas de rotation JSONL) | `deb_slim/logger.py` (`get_logger`, `record_run`, `load_history`) |
| CLI headless | 7 sous-commandes/options (`--version`, `scan`, `rules`, `apply`, `status`, `snapshots`, `restore`) | `deb_slim/cli.py` (`main`, `_cmd_*`) |
| Interface web FastAPI + Jinja2 | 7 onglets (Dashboard, Scan, Règles, Dry-run, Snapshots, Historique, Configuration) | `app/main.py`, `templates/index.html`, `static/app.js`, `static/style.css` |
| Packaging `.deb` & systemd | **Incomplet** (pas de `prerm`/`postrm`, version non injectée, aucun hardening systemd) | `packaging/DEBIAN/*`, `packaging/deb-slim.service`, `packaging/build_deb.sh` |

### Inventaire des routes API FastAPI (`deb-slim/app/main.py`)

| Route | Méthode | Protections actives | Lacunes confirmées |
|---|---|---|---|
| `/` | `GET` | Aucune (page HTML) | Aucun en-tête CSP / `X-Content-Type-Options` / `Referrer-Policy` |
| `/api/dashboard` | `GET` | Aucune | Exécute scan disque + 9 `dpkg-query` de façon synchrone dans `async def` |
| `/api/scan` | `POST` | CSRF `X-Requested-With`, rate-limit, `validate_scan_path()` | Autorise `/` exact (expose `/etc` et `/root`) ; bloquant dans `async def` ; pas de contrôle d'auth |
| `/api/rules` | `GET` | Aucune | 9 `dpkg-query` synchrones |
| `/api/rules/raw` | `GET` | Aucune | Expose le contenu de `rules.yaml` à tout utilisateur local |
| `/api/rules/raw` | `POST` | CSRF, rate-limit, `yaml.safe_load`, clés non vides, écriture atomique | N'impose pas la conservation des protections critiques ni la validation de schéma ; pas d'auth |
| `/api/apply` | `POST` | CSRF, rate-limit | **Pas d'auth**, **pas d'`assert_debian_trixie()`**, pas de limite sur `selected_ids`, bloquant dans `async def` (jusqu'à 300s+/règle) |
| `/api/history` | `GET` | Aucune | Charge tout le JSONL en mémoire (`logger.py:80`) |
| `/api/meta-packages` | `GET` | Aucune | Appelle `detect_meta_packages()` ET `detect_meta_packages_with_versions()` (**27 appels `dpkg-query`** possibles par requête, `main.py:412-413`) |
| `/api/snapshots` | `GET` | Aucune | Hardcode `"snapshot_dir": "/var/backups/deb-slim"` (`main.py:450`) même en cas de fallback vers `~/.local/share/deb-slim/snapshots` |
| `/api/restore` | `POST` | CSRF, rate-limit | **Pas d'auth**, **pas d'`assert_debian_trixie()`**, **pas de blocage des snapshots expirés côté serveur**, bloquant dans `async def` |

### Cohérence des versions, métadonnées et SHA256

| Emplacement | Valeur observée | Statut |
|---|---|---|
| `deb-slim/deb_slim/version.py:8` | `VERSION = "1.1.0"` | Référence code |
| `install.sh:12,15` | `1.1.0` / SHA256 `3312bdd3...` | Version alignée, **artefact absent** |
| `deb-slim/packaging/DEBIAN/control:2` | `Version: 1.0.0` | **Incohérent** |
| `deb-slim/packaging/DEBIAN/control:6` | `Maintainer: deb-slim maintainers <maintainers@example.invalid>` | Placeholder |
| `deb-slim/packaging/build_deb.sh:22` | Copie `DEBIAN/control` tel quel sans injecter `VERSION` | **Bug de packaging** (produit `deb-slim_1.1.0_amd64.deb` contenant `Version: 1.0.0`) |
| `deb-slim/install.sh:12-13` | `REPO="<user>/deb-slim"`, `VERSION="1.0.0"` | **Doublon cassé** |
| `test_integration.sh:41` | `deb-slim/dist/deb-slim_1.0.0_amd64.deb` | **Obsolète / cassé** |
| `README.md:3,20,26,98,110` | `1.0.0` / SHA256 `9ccb2722...` / `33 tests` / `6 onglets` | **Désynchronisé** |
| `CONTEXT.md:44-45,50-51,67,73` | `1.0.0` / SHA256 `9ccb2722...` / `33 tests` / `rules.yaml inchangé` | **Désynchronisé** |
| `deb-slim/README.md:19,21,26,41` | `1.0.0` / `33 tests` / `6 onglets` / référence `make lint` absent | **Désynchronisé** |
| `CONTRIBUTING.md:9-10,17` | `cd deb-slim` puis `pip install -r deb-slim/requirements.txt`, `33 tests` | **Chemin cassé + désynchronisé** |
| `CHANGELOG.md:6-39` | `[1.1.0]` placé au-dessus de `[Unreleased]` | Ordre Keep a Changelog inversé |
| `server.ts:12-13,104,108,204,212,217` | `1.0.0` figé | **Désynchronisé** |
| `deb-slim/dist/` | Inexistant | Aucun build vérifiable |

---

## 3. Anomalies critiques

Toutes les anomalies ci-dessous sont **confirmées** par lecture directe du code (sauf mention explicite d'hypothèse).

1. **Absence totale d'authentification et d'autorisation sur un service web `root` en environnement multi-utilisateurs**
   - *Fichiers / fonctions* : `deb-slim/app/main.py` (toutes les routes `/api/*`), `deb-slim/packaging/deb-slim.service` (aucune directive `User=`, donc exécution en `root`).
   - *Constat* : le service écoute sur `127.0.0.1:8000` et ne vérifie que l'en-tête statique `X-Requested-With: deb-slim` (`main.py:70-71, 219-228`). N'importe quel utilisateur local de la VM (ou processus local) peut envoyer une requête HTTP vers `/api/apply`, `/api/restore`, `/api/rules/raw` ou `/api/scan`, modifier `rules.yaml`, lancer des suppressions en `root` ou déclencher une restauration `apt-get`.
   - *Impact* : élévation de privilèges locale (`user -> root`), altération de configuration et perte de données pour tous les utilisateurs.

2. **Contournement trivial des garde-fous `protected_paths` et `protected_packages` via l'API YAML**
   - *Fichiers / fonctions* : `deb-slim/app/main.py:152-174` (`validate_rules_yaml_content`), `deb-slim/app/main.py:367-385` (`api_rules_raw_save`).
   - *Constat* : la validation vérifie uniquement que `protected_paths` et `protected_packages` sont des listes **non vides**. Un utilisateur peut remplacer `protected_packages` par `["paquet-fictif"]` et `protected_paths` par `["/inexistant"]`, sauvegarder, puis cibler `gnome-shell`, `libc6` ou `/home/*/.ssh/**`. En complément, `POST /api/repo/rules` dans la console de démo (`server.ts:186-192`) ne fait qu'un `content.includes(...)` sans parser le YAML.
   - *Impact* : neutralisation complète de la promesse de sécurité de `deb-slim`.

3. **Échecs silencieux dans les simulations APT (faux positifs `safe=True`)**
   - *Fichiers / fonctions* : `deb-slim/deb_slim/rules_engine.py:313-368` (`simulate_gnome_minimal`), `rules_engine.py:428-491` (`simulate_apt_remove`), `deb-slim/deb_slim/restore.py:118-158` (`simulate_restore`).
   - *Constat* :
     - Aucune de ces trois fonctions ne contrôle `proc.returncode != 0`.
     - `parse_apt_simulate_removals()` (`rules_engine.py:384-395`) ne parse que les lignes `Remv `, ignorant `Purg ` et `Inst `.
     - En cas de verrou `dpkg` actif, de dépendances cassées, de dépôt inaccessible ou de paquet introuvable, `removed` est vide et la fonction retourne `safe: True` (ou `status: "ABSENT"`).
   - *Impact* : exécution d'opérations réelles sur une simulation invalide ou masquage d'erreurs APT critiques.

4. **Échecs silencieux dans l'exécuteur réel (`executor.py`)**
   - *Fichiers / fonctions* : `deb-slim/deb_slim/executor.py:225-251` (`gnome_minimal`), `289-321` (`apt`), `346-367` (`kernel`), `388-411` (`system`/`journal`).
   - *Constat* :
     - En mode `gnome_minimal`, `apt-get remove -y *meta_packages` est lancé sur tous les paquets configurés (même ceux non installés) ; si `proc.returncode != 0`, l'erreur est seulement loggée mais `removed_count` est incrémenté et le statut retourné est `"SUPPRIMÉ"`.
     - Pour `apt` (`remove` et `replace_with` `install`), `kernel` (`purge`) et `system`/`journal`, `proc.returncode` n'est ni vérifié ni loggé ; la décision affichée reste `"SUPPRIMÉ"` / `"EXÉCUTÉ"`.
     - Pour `file`/`dir` (`executor.py:156-183`), même si 100 % des correspondances sont dans `blocked_inside`, la règle est comptée en `removed_count += 1` et marquée `"SUPPRIMÉ"`.
   - *Impact* : faux rapports de succès, impossibilité de détecter un système laissé dans un état incohérent (ex. `locales-all` supprimé mais `locales` non installé).

5. **Échec de snapshot non bloquant et snapshots potentiellement vides/corrompus**
   - *Fichiers / fonctions* : `deb-slim/deb_slim/executor.py:88-96` (`run_rules`), `deb-slim/deb_slim/snapshot.py:61-80` (`create_snapshot`).
   - *Constat* :
     - Si `create_snapshot()` lève une exception, `run_rules()` la capture, la journalise et **poursuit quand même l'application destructive**.
     - `create_snapshot()` avale `(subprocess.SubprocessError, FileNotFoundError)` sur `dpkg-query` et `apt-mark` et écrit des fichiers `packages-*.tsv` / `manual-*.txt` **vides** tout en créant un `meta-*.json` valide en apparence.
   - *Impact* : suppression irréversible sans point de restauration exploitable, ou snapshot trompeur affichant un badge vert `recent`.

6. **Absence de `DEBIAN_FRONTEND=noninteractive` sur les appels `apt-get` réels**
   - *Fichiers / fonctions* : `deb-slim/deb_slim/executor.py:227,290,299,347`, `deb-slim/deb_slim/restore.py:204`.
   - *Constat* : contrairement à `simulate_restore()`, les exécutions réelles `apt-get remove/purge/install` héritent de l'environnement sans `DEBIAN_FRONTEND=noninteractive` ni option dpkg `--force-confold`/`--force-confdef`.
   - *Impact* : blocage (hang jusqu'au timeout de 180s/300s) sur un prompt debconf en contexte headless/systemd, avec risque de laisser `dpkg` interrompu.

7. **Incohérence de version et bug de build `.deb` (`1.1.0` vs `1.0.0`)**
   - *Fichiers / fonctions* : `deb-slim/deb_slim/version.py:8`, `deb-slim/packaging/DEBIAN/control:2`, `deb-slim/packaging/build_deb.sh:22`.
   - *Constat* : `build_deb.sh` nomme le fichier à partir de `version.py` (`1.1.0`), mais copie `packaging/DEBIAN/control` (`Version: 1.0.0`) sans substitution. `test_integration.sh:41` et `server.ts:12-13` référencent toujours `deb-slim_1.0.0_amd64.deb`.
   - *Impact* : paquet produit avec métadonnées incohérentes, rupture des scripts d'intégration et de la chaîne de release.

---

## 4. Anomalies importantes

1. **Exposition de `/etc` et `/root` lors d'un scan de `/`** : `validate_scan_path()` (`deb-slim/app/main.py:141-142`) autorise explicitement `/` exact alors que `/etc`, `/root`, `/proc` sont interdits individuellement. `disk_scanner.py:53-54,116` n'exclut que `proc`, `sys`, `dev`, `run`, exposant ainsi l'arborescence et les tailles de `/etc` et `/root`.
2. **Contrôle OS absent sur la restauration** : ni `POST /api/restore` (`main.py:454-461`), ni `POST /api/apply` (`main.py:388-400`), ni `deb-slim restore --apply` (`cli.py:273`) n'appellent `assert_debian_trixie()`.
3. **Routes FastAPI `async def` bloquantes** : `api_dashboard`, `api_scan`, `api_rules`, `api_apply`, `api_meta_packages` et `api_restore` exécutent des opérations I/O et `subprocess.run` synchrones (jusqu'à 300s) directement sur la boucle d'événements asyncio (`main.py:269-461`).
4. **Restauration incomplète et sans verrouillage d'expiration côté serveur** :
   - `compute_restore_diff()` (`restore.py:59-84`) ignore `manual-*.txt` (perte du statut `manual`/`auto` lors de la réinstallation, pouvant exposer les paquets restaurés au prochain `apt-get autoremove`).
   - Les versions exactes du TSV ne sont pas comparées ni épinglées.
   - Le blocage des snapshots `expired` (`>30j`) n'existe que côté UI (`static/app.js:506`), pas dans `restore.py` ni `/api/restore`.
   - `simulate_restore()` (`restore.py:139-143`) ne vérifie pas `GNOME_CRITICAL_PACKAGES` si `rules.yaml` est incomplet.
   - `restore.py:55` capture `Exception` sans journalisation pour retomber sur `DEFAULT_PROTECTED_PACKAGES`.
5. **Bug de correspondance sous-chaîne et headers manquants dans la gestion des noyaux** :
   - `select_kernels_to_remove()` (`rules_engine.py:520`) utilise `if current in img`, ce qui peut faire une fausse correspondance (ex. `6.12.1-amd64` dans `6.12.10-amd64`).
   - La règle `rules.yaml:317` promet de supprimer les `linux-headers-*` correspondants, mais `list_installed_kernel_packages()` (`rules_engine.py:539-558`) ne liste que `linux-image-[0-9]*`.
6. **`meta_detector.py` figé et hors périmètre** :
   - `gnome_dependent_packages` (`meta_detector.py:120-146`) est une liste statique incluant des paquets discutables comme `locales-all`, `7zip`, `ifrench-gut`, `perl-tk`, sans interrogation de `apt-cache depends`/`rdepends`.
   - `primary_meta = meta_packages[0]` (`meta_detector.py:149`) attribue toujours le blocage au premier méta-paquet détecté.
   - `META_PACKAGES` (`meta_detector.py:22-23`) inclut `ubuntu-desktop` et `kubuntu-desktop` malgré le périmètre Debian 13 uniquement.
   - `libmutter-14-0` est figé dans `GNOME_CRITICAL_PACKAGES` (`meta_detector.py:44`) : **Hypothèse à vérifier sur Debian 13** (Debian 13 Trixie embarque une version plus récente de Mutter/libmutter, potentiellement `libmutter-16-0` — non vérifiable dans ce conteneur Debian 12).
   - `api_meta_packages()` (`main.py:412-413`) déclenche jusqu'à **27 exécutions `dpkg-query`** par appel.
7. **Dépendances `requirements.txt` et `DEBIAN/control` non alignées** :
   - `psutil` (`requirements.txt:4`, `DEBIAN/control:7`) et `python-multipart` (`requirements.txt:6`) ne sont **importés nulle part** dans le code (vérifié par `grep`).
   - `requirements.txt` mélange runtime et dev (`pytest`, `ruff`, `mypy`).
8. **Packaging `.deb` sans scripts `prerm`/`postrm`** : la désinstallation/purge du paquet n'arrête ni ne désactive `deb-slim.service`, et ne traite ni `/var/log/deb-slim*` ni `/var/backups/deb-slim`.
9. **Console de démonstration `server.ts` cassée et non protégée** :
   - `POST /api/repo/run-tests` (`server.ts:241-253`) n'a **pas** de vérification CSRF et échoue avec `ModuleNotFoundError: No module named 'deb_slim'` faute de `PYTHONPATH=deb-slim`.
   - `POST /api/repo/rules` (`server.ts:173-197`) écrit de façon non atomique directement dans `deb-slim/rules/rules.yaml` sans validation YAML.
10. **Règle `vibe-history` classée `safe: true`** (`rules.yaml:110-114`) : la suppression de `/home/*/.vibe/vibehistory` détruit un historique de conversations utilisateur plutôt qu'un cache régénérable.
11. **Écrasement silencieux dans `fix_vibe_desktop_files()`** (`desktop_fixer.py:103-113`) : si plusieurs fichiers correspondent aux motifs, ils sont tous renommés vers la même cible `target_name`, provoquant une perte silencieuse. De plus, `target_name` issu du YAML n'est pas validé contre le path traversal (`../`).
12. **Édition de `rules.yaml` pouvant corrompre les permissions/propriétaire** : `atomic_write_rules()` (`main.py:177-191`) écrit via `NamedTemporaryFile` (mode `0600` par défaut), ce qui remplace les permissions `0644` de `/etc/deb-slim/rules.yaml` par `0600`.
13. **XSS potentiel dans la vue Snapshots** : `static/app.js:491` injecte `${data.latest || "—"}` dans `innerHTML` sans `escapeHtml()`.

---

## 5. Anomalies mineures

- **Code mort / imports et variables inutilisés** : `executor.py:13` (`detect_meta_packages`), `rules_engine.py:26,29` (`META_PACKAGES`, `is_gnome_meta_present`), `cli.py:14,26,101` (`is_gnome_meta_present`, `VERSION`, `resolve_rules_path`, `rules_checksum`, `meta_installed`).
- **`desktop` action** (`executor.py:369-386`) : n'incrémente ni `removed_count` ni `skipped_count`, et sa branche `else:` appelle aveuglément `fix_vibe_desktop_files()` pour tout ID autre que `desktop-github-copilot`.
- **`record_run()`** (`executor.py:425-435`) n'enregistre pas `snapshot_path` dans le fichier JSONL.
- **`api_snapshots()`** (`main.py:450`) code en dur `"/var/backups/deb-slim"` même si `_select_snapshot_dir()` bascule sur le dossier de fallback.
- **`snapshot.py:58`** : granularité de 1 seconde (`%Y-%m-%d_%H%M%S`), deux snapshots créés dans la même seconde s'écrasent ; écritures non atomiques (`write_text`).
- **`snapshot.py:130-147`** : si `meta-*.json` contient un `timestamp` invalide, `list_snapshots()` attrape `ValueError` (`age_days = 999`) mais construit tout de même `packages-{timestamp}.tsv` et `manual-{timestamp}.txt` avec cette chaîne non filtrée (en revanche `rotate_snapshots():199` est bien protégé par `strptime` avant `unlink`).
- **`logger.py:75-90`** : `load_history()` lit tout le JSONL en mémoire sans rotation de taille ; `FALLBACK_LOG_FILE` s'appelle `log` sans extension `.log` ; ignore le fallback si `/var/log/deb-slim-history.jsonl` existe vide.
- **`disk_scanner.py`**:
  - `results = results[:limit]` (`line 245`) tronque avant le calcul des totaux `home_totals`.
  - `os.path.expanduser(pattern)` (`line 280`) résout `~` vers le home du service (`/root`), pas `/home/*`.
  - `ThreadPoolExecutor` imbriqué (`line 131-138`) et `future.result()` non protégé (`lines 138, 232`) ; `user_dir.iterdir()` sans gestion de `PermissionError` (`lines 216, 219, 223`).
  - Import circulaire tardif de `deb_slim.rules_engine` (`line 209`).
- **`ncdu_parser.py:55-61, 93-95`** : aucune limite de profondeur récursive (risque de `RecursionError` sur JSON malformé) ; un nom de fichier absolu dans le JSON écrase `parent_path` via `Path(parent_path) / name`.
- **`rules_engine.py:561-563`** : `glob.glob(pattern)` sans `recursive=True` pour les motifs `**` personnalisés.
- **`rules_engine.py:205-218`** : `matches_pattern_prefix()` récursif sans mémoïsation (risque de backtracking exponentiel si plusieurs `**`).
- **`os_check.py:24-28`** : condition `"trixie" in lower` dupliquée ; `"13." in lower` / `startswith("13")` trop permissifs sur des chaînes atypiques (ex. `"130"` ou `"1.13.0"` — faible risque sur un vrai `/etc/debian_version`).
- **`static/app.js` & `templates/index.html`** :
  - `confirm()` (`app.js:538`) et `alert()` (`app.js:553`) natifs pour la restauration au lieu de la modale 2 étapes (incompatibles avec certains navigateurs/iframes).
  - `labels` (`app.js:212-219`) n'a pas d'entrée pour la catégorie `gnome_minimal`.
  - Styles inline clairs (`index.html:38`, `app.js:467-469,496,516`) jurant avec le thème sombre, et non réinitialisés si `gnomeMinimalEnabled` repasse à `false`.
  - Pas d'indicateur de chargement ni de blocage du double-clic sur `.btn-restore`.
- **`app/main.py:77,107-119`** : `_rate_buckets` croît indéfiniment sans purge des IP expirées.
- **`Makefile` (racine)** : `make lint` masque tous les échecs via `|| true` (`lines 18-19`). `deb-slim/Makefile` n'a pas de cible `lint`.
- **`deb-slim/install.sh`** : doublon obsolète avec placeholder `<user>`.
- **Documentation** : `README.md`, `CONTEXT.md`, `deb-slim/README.md`, `CONTRIBUTING.md`, `CHANGELOG.md` tous partiellement désynchronisés par rapport à la v1.1.0.

---

## 6. Risques de sécurité et de perte de données

| Risque | Gravité | Vecteur / Fichiers | Confirmé / Hypothèse |
|---|---|---|---|
| Contrôle root local sans authentification sur VM multi-utilisateurs | **Critique** | `app/main.py`, `packaging/deb-slim.service` | **Confirmé** |
| Neutralisation de `protected_paths`/`protected_packages` via `/api/rules/raw` | **Critique** | `app/main.py:152-174` | **Confirmé** |
| Suppression/restauration sans simulation APT valide (`returncode` ignoré, `Purg ` non parsé) | **Critique** | `rules_engine.py:313-368,428-491`, `restore.py:118-158` | **Confirmé** |
| Exécution réelle poursuivie malgré l'échec du snapshot | **Critique** | `executor.py:88-96`, `snapshot.py:61-80` | **Confirmé** |
| Course TOCTOU / liens symboliques lors de suppressions en `root` sous `/home/*` | **Élevée** | `executor.py:48-57,158-167` (`shutil.rmtree` sur répertoires appartenant aux utilisateurs, vérification lexicale et non résolue) | **Confirmé (risque architectural)** |
| Scan `/` exposant la structure et les tailles de `/etc` et `/root` | **Élevée** | `app/main.py:141-142`, `scanner/disk_scanner.py:53-54,116` | **Confirmé** |
| Absence de durcissement `systemd` (`NoNewPrivileges`, `ProtectSystem`, `PrivateTmp`, `RestrictAddressFamilies`, etc.) | **Moyenne** | `packaging/deb-slim.service` | **Confirmé** |
| Absence d'en-têtes de sécurité HTTP (CSP, `X-Content-Type-Options`, `Referrer-Policy`) et de contrôle `Origin`/`Referer` | **Moyenne** | `app/main.py:213-245` | **Confirmé** |
| XSS stocké/réfléchi mineur via `data.latest` non échappé | **Moyenne** | `static/app.js:491` | **Confirmé** |
| Path traversal potentiel via `desktop_files.vibe_fix.target_name` issu du YAML | **Moyenne** | `desktop_fixer.py:87,104` | **Confirmé** |
| Perte de `rules.yaml` en mode `0600` après édition web | **Moyenne** | `app/main.py:177-191` | **Confirmé** |
| CSRF absent sur `POST /api/repo/run-tests` et validation faible sur `POST /api/repo/rules` (démo) | **Moyenne** | `server.ts:173-197,241-253` | **Confirmé** |
| `vibe-history` supprimé comme cache `safe: true` | **Faible/Moyenne** | `rules/rules.yaml:110-114` | **Confirmé** |
| Exposition de `deb-slim.service` : écoute bien sur `127.0.0.1` uniquement | Positif | `packaging/deb-slim.service:10` | **Confirmé** |
| Exécution sans `shell=True` sur tous les `subprocess.run` / `check_output` | Positif | `executor.py`, `rules_engine.py`, `restore.py`, `snapshot.py`, `meta_detector.py`, `desktop_fixer.py`, `disk_scanner.py` | **Confirmé** |

---

## 7. Compatibilité Debian 13 (Trixie) / Python 3.13

| Point vérifié | Statut | Détail |
|---|---|---|
| Syntaxe Python 3.13 | Compatible à première vue (non exécuté sur 3.13) | **Hypothèse à vérifier sur Debian 13** : le conteneur d'audit tourne sous Python `3.11.2`. Aucun module supprimé en 3.13 (`cgi`, `distutils`, `imghdr`, etc.) n'a été repéré à la lecture des fichiers. |
| Paquets `python3-*` APT dans `DEBIAN/control` | À vérifier sur Trixie | **Hypothèse à vérifier sur Debian 13** : confirmer la disponibilité et les versions de `python3-fastapi`, `python3-uvicorn`, `python3-jinja2`, `python3-yaml` dans les dépôts Debian 13 (Trixie). `python3-psutil` est inutilement requis. |
| `libmutter-14-0` dans `GNOME_CRITICAL_PACKAGES` | Probablement obsolète | **Hypothèse à vérifier sur Debian 13** : `meta_detector.py:44` cible `libmutter-14-0` (Debian 13 / GNOME 48 embarque vraisemblablement `libmutter-16-0`). Utiliser un motif générique `libmutter-*` ou une vérification par dépendance APT serait plus pérenne. |
| `dpkg-query`, `apt-get`, `apt-mark`, `journalctl` | Compatibles | Appels standards en `LC_ALL=C` pour la plupart des simulations, mais `DEBIAN_FRONTEND=noninteractive` manque sur les opérations réelles. |
| `os_check.py` sur Debian 13 | À durcir | Accepte `13.*` et `trixie` (`os_check.py:24`), mais pourrait être plus strict sur le format exact de `/etc/debian_version` et `/etc/os-release`. |
| `desktop-file-validate` et `AppImage` | À vérifier sur Trixie | **Hypothèse à vérifier sur Debian 13** : présence de `libfuse2t64` pour exécuter l'AppImage GitHub Copilot sans `--appimage-extract-and-run` ni `--no-sandbox`. |
| `test_integration.sh` et validation réelle | Non exécuté sur Debian 13 | L'audit a tourné sur Debian `12.15`. Aucun test d'intégration sur VM Trixie n'a encore été réalisé. |

---

## 8. Dette technique

- **Duplication de fichiers** : `install.sh` (racine vs `deb-slim/install.sh`), `Makefile` (racine vs `deb-slim/Makefile`), `README.md` (racine vs `deb-slim/README.md`).
- **Source de vérité unique absente pour la version** : `VERSION` est dupliqué manuellement dans au moins 7 fichiers (`version.py`, `DEBIAN/control`, `install.sh`, `deb-slim/install.sh`, `test_integration.sh`, `server.ts`, `src/` + docs).
- **Mélange de dépendances** dans `deb-slim/requirements.txt` (runtime vs outils de test/lint, plus paquets inutilisés `psutil` et `python-multipart`).
- **Couplage console démo / repo prod** : `server.ts` modifie directement `deb-slim/rules/rules.yaml` sans validation YAML ni synchronisation de version.
- **Absence de validation de schéma typée** pour `rules.yaml` (pas de modèle Pydantic ou JSON Schema).
- **Absence d'abstraction système** pour les commandes `dpkg`/`apt` (beaucoup d'appels `subprocess.run` répétés sans helper centralisé avec `LC_ALL=C`, `DEBIAN_FRONTEND=noninteractive`, gestion d'erreur homogène et logging).
- **Tests unitaires sans venv ni outillage CI** : les tests `FastAPI`/`PyYAML` sont skippés en environnement stdlib, et aucun workflow CI ne valide `pytest`, `ruff`, `mypy`, `build_deb.sh` ni `server.ts`.

---

## 9. Tests existants et couverture

### Exécution vérifiée (lecture seule, `PYTHONDONTWRITEBYTECODE=1`)

Commande : `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=deb-slim python3 -B -m unittest discover -s deb-slim/tests -v`
Résultat : **72 tests exécutés en 0,897s — `OK (skipped=2)`**.

| Fichier de test | Lignes | Tests | Observations |
|---|---:|---:|---|
| `test_api.py` | 273 | 8 | 2 tests skippés (`test_validate_rules_yaml_requires_protected_sections` faute de `PyYAML`, `test_fastapi_csrf_and_path_traversal_endpoints` faute de `FastAPI`/`httpx`). Ne teste pas `/api/meta-packages`, `/api/snapshots`, `/api/restore`, `/api/apply`, `/api/rules/raw`. |
| `test_cli.py` | 82 | 4 | Ne couvre ni `status`, ni `snapshots`, ni `restore`, ni `--apply`. |
| `test_desktop_fixer.py` | 85 | 4 | Ne teste pas le cas de collisions (plusieurs `.desktop` Vibe) ni le path traversal dans `target_name`. |
| `test_executor.py` | 139 | 4 | Ne teste ni `gnome_minimal`, ni `kernel`, ni `system`/`journal`, ni la création/échec de snapshot, ni les `returncode != 0`. |
| `test_gnome_minimal.py` | 193 | 11 | Ne teste pas le cas `proc.returncode != 0` ni la sortie `Purg `. |
| `test_meta_detector.py` | 148 | 12 | **Assertion manquante** : `test_get_blocked_apt_rules_prefix_matching` (`lines 137-144`) commente que `libreoffice-uiconfig-en-us` matche `libreoffice-`, mais ne l'asserte pas (et en réalité le code ne le bloque pas car `"libreoffice"` n'est pas dans `gnome_dependent_packages`). |
| `test_ncdu_parser.py` | 67 | 4 | Ne teste pas la profondeur extrême ni les chemins absolus malveillants dans le JSON. |
| `test_protected_deps.py` | 75 | 4 | Ne teste pas `Purg ` ni les erreurs `apt-get`. |
| `test_restore.py` | 164 | 8 | Ne teste pas `manual-*.txt`, les snapshots expirés, les échecs `apt-get --simulate` (`returncode != 0`), ni `restore_from_snapshot()`. |
| `test_rules_engine.py` | 122 | 5 | Ne teste pas `select_kernels_to_remove()` face au bug de sous-chaîne (`6.12.1` vs `6.12.10`) ni `expand_rule_matches()` avec `**`. |
| `test_snapshot.py` | 181 | 8 | Ne teste pas l'échec `dpkg-query`/`apt-mark` ni les timestamps dupliqués dans la même seconde ni les timestamps invalides dans `meta-*.json`. |

### Tests manquants prioritaires

1. Tests FastAPI complets avec `TestClient` réel (tous les endpoints `/api/*`, y compris `meta-packages`, `snapshots`, `restore`, `rules/raw`, `apply`).
2. Tests de sécurité multi-utilisateurs / authentification et tentative de contournement de `protected_paths`/`protected_packages` via `rules.yaml`.
3. Tests d'échec `subprocess` (`returncode != 0`, `dpkg` verrouillé, timeout, `Purg ` dans la simulation APT, échec `create_snapshot()` bloquant `apply`).
4. Tests de restauration sur `manual-*.txt`, snapshots expirés, paquets protégés absents de `rules.yaml` mais présents dans `GNOME_CRITICAL_PACKAGES`.
5. Tests de noyaux (collision de sous-chaîne `6.12.1` vs `6.12.10`, gestion `linux-headers-*`).
6. Tests de collisions et path traversal dans `desktop_fixer.py` et `ncdu_parser.py`.
7. Tests d'intégration réels sur **VM Debian 13 (Trixie) / Python 3.13** (`./test_integration.sh` mis à jour + contrôle `dpkg -i`, `systemctl`, `prerm`/`postrm`, `lint`, `mypy`).

---

## 10. Recommandations classées par priorité

### P0 — Bloquant avant toute release / usage réel
1. **Authentifier et restreindre l'accès à l'interface web** (ex. jeton de session généré au démarrage dans `/run/deb-slim/token` lisible uniquement par `root:adm` ou socket Unix + proxy local, ou désactivation du mode écriture sans jeton admin) et durcir `deb-slim.service`.
2. **Rendre les protections immuables dans le code** : `validate_rules_yaml_content()` et le moteur doivent toujours fusionner (union) la configuration YAML avec les ensembles hardcodés `DEFAULT_PROTECTED_PATHS`, `DEFAULT_PROTECTED_PACKAGES` et `GNOME_CRITICAL_PACKAGES` (impossibles à retirer via l'UI).
3. **Interdire les faux succès** : vérifier `proc.returncode` partout (`simulate_apt_remove`, `simulate_gnome_minimal`, `simulate_restore`, `executor.py`, `restore.py`), parser `Purg `, et interrompre `apply` réel si `create_snapshot()` échoue (sauf drapeau explicite `--no-snapshot`).
4. **Ajouter `DEBIAN_FRONTEND=noninteractive`** (et options dpkg non interactives) à tous les appels `apt-get` réels.
5. **Unifier la version** à partir de `deb_slim/version.py` dans `build_deb.sh` (`DEBIAN/control`), `test_integration.sh`, `install.sh`, `server.ts`, `src/` et la documentation, et supprimer `deb-slim/install.sh`.

### P1 — Important avant `deb-slim 2.0`
6. **Bloquer l'exposition de `/etc` et `/root`** : retirer l'autorisation de `/` exact dans `validate_scan_path()` ou exclure explicitement `/etc`, `/root`, `/boot` dans `disk_scanner.py`.
7. **Corriger `restore.py` et `cli.py`** : appliquer `assert_debian_trixie()` à `restore --apply` et `/api/apply`/`/api/restore`, refuser côté serveur les snapshots expirés (sauf `--force`), exploiter `manual-*.txt` (`apt-mark manual`) et préserver les permissions `0644` dans `atomic_write_rules()`.
8. **Sécuriser `executor.py` sur `/home/*`** : résoudre les chemins réels avant suppression, éviter le suivi de liens symboliques et documenter/atténuer les courses TOCTOU en `root`.
9. **Rendre les endpoints FastAPI non bloquants** (exécuter le travail synchrone via `run_in_threadpool` / tâche de fond avec verrou exclusif empêchant deux `apply`/`restore` concurrents).
10. **Corriger la détection noyau et méta-paquets** : corriger `current in img` en comparaison exacte de version, gérer `linux-headers-*`, remplacer `libmutter-14-0` par un motif générique (`libmutter-*`) et interroger dynamiquement APT (`apt-cache depends`) avec cache court pour éviter les 27 `dpkg-query` par requête.
11. **Réparer la séparation démo/prod** : dans `server.ts`, ajouter `PYTHONPATH=deb-slim` et la vérification CSRF sur `/api/repo/run-tests`, empêcher `POST /api/repo/rules` d'écrire dans `deb-slim/rules/rules.yaml` sans parsing YAML (ou travailler sur une copie en mémoire/temp).
12. **Corriger `desktop_fixer.py` et `app.js`** : éviter l'écrasement lors de renommages multiples, valider `target_name` (basename strict), échapper `data.latest` dans `app.js:491`, remplacer `confirm()`/`alert()` par la modale 2 étapes.

### P2 — Qualité, packaging et maintenabilité
13. Ajouter `prerm` et `postrm` dans `packaging/DEBIAN/` pour arrêter/désactiver `deb-slim.service` proprement.
14. Nettoyer `requirements.txt` / `DEBIAN/control` (retirer `psutil` et `python-multipart` inutilisés, séparer `requirements-dev.txt`).
15. Retirer `|| true` de `make lint`, ajouter `lint` dans `deb-slim/Makefile`, supprimer les fichiers dupliqués et reclasser `vibe-history` en `ATTENTION` (ou `enabled: false` hors caches `safe: true`).
16. Ajouter la validation de schéma (`pydantic` / JSON Schema) pour `rules.yaml` et un helper centralisé pour `apt`/`dpkg`.
17. Limiter la mémoire de `_rate_buckets`, ajouter la rotation sur `history.jsonl`, ajouter les en-têtes HTTP de sécurité, corriger `snapshot.py` (horodatage à la milliseconde + écriture atomique + `snapshot_dir` réel dans `/api/snapshots`).
18. Corriger `disk_scanner.py` (`top_home_directories` sans troncature prématurée pour les totaux, gestion des exceptions `future.result()`/`PermissionError`, suppression du `ThreadPoolExecutor` imbriqué) et `ncdu_parser.py` (limite de profondeur, rejet des chemins absolus enfants).

### P3 — Documentation & confort
19. Mettre à jour `README.md`, `CONTEXT.md`, `deb-slim/README.md`, `CONTRIBUTING.md`, `CHANGELOG.md` (ordre `[Unreleased]`, nombre réel de tests `72`, onglet Snapshots, correction du chemin `requirements.txt`).
20. Aligner le style du bandeau méta-paquets et des états vides Snapshots sur le thème sombre (`style.css`), ajouter le label `gnome_minimal` dans `app.js`.
21. Nettoyer le code mort (`detect_meta_packages` dans `executor.py`, imports inutilisés dans `rules_engine.py` et `cli.py`).

---

## 11. Proposition de plan correctif L0.2

Ce plan séquence les corrections en **4 lots courts et vérifiables**, sans réécriture complète, pour stabiliser la branche `1.1.x` avant d'ouvrir le chantier `deb-slim 2.0` :

### Lot 1 — Sécurité & fiabilité critique (P0)
- **Périmètre** : `app/main.py`, `deb_slim/rules_engine.py`, `deb_slim/executor.py`, `deb_slim/snapshot.py`, `deb_slim/restore.py`, `deb_slim/cli.py`, `packaging/deb-slim.service`.
- **Actions** :
  - Introduire une authentification locale par jeton + durcissement `systemd` + en-têtes de sécurité.
  - Verrouiller les protections par union obligatoire (`DEFAULT_PROTECTED_*` + `GNOME_CRITICAL_PACKAGES`) dans le moteur et `validate_rules_yaml_content()`.
  - Corriger le parsing APT (`Purg ` + `returncode != 0`), ajouter `DEBIAN_FRONTEND=noninteractive`, rendre le snapshot obligatoire et atomique avant `apply` réel, propager les échecs réels dans `report["items"]`.
  - Ajouter `assert_debian_trixie()` sur `/api/apply`, `/api/restore` et `cli.py restore --apply`, et bloquer côté serveur la restauration de snapshots expirés sans `--force`.
- **Critères d'acceptation** : un test vérifie qu'un `rules.yaml` vidé de `gnome-shell` reste bloqué ; un `returncode != 0` simulé sur `apt-get` ou `dpkg-query` fait échouer proprement la simulation/application ; `/api/apply` et `/api/restore` refusent les requêtes non authentifiées (`401/403`).

### Lot 2 — Corrections métier & API (P1)
- **Périmètre** : `scanner/disk_scanner.py`, `scanner/ncdu_parser.py`, `deb_slim/meta_detector.py`, `deb_slim/desktop_fixer.py`, `app/main.py`, `static/app.js`, `templates/index.html`, `rules/rules.yaml`.
- **Actions** :
  - Corriger `validate_scan_path("/")` (bloquer `/etc`, `/root`, `/boot`), passer les routes bloquantes dans un pool de threads avec verrou d'exécution exclusif, conserver les permissions `0644` sur `rules.yaml`.
  - Corriger `select_kernels_to_remove()` (comparaison exacte + `linux-headers-*`), remplacer `libmutter-14-0` par `libmutter-*`, mettre en cache la détection des méta-paquets (et interroger `apt-cache depends` ou documenter la limite), exploiter `manual-*.txt` dans `restore.py`.
  - Corriger `desktop_fixer.py` (collision + validation `target_name`), échapper `data.latest` et remplacer `confirm()`/`alert()` dans `app.js`, reclasser `vibe-history`.
- **Critères d'acceptation** : `api_meta_packages` ne fait plus 27 appels redondants ; `top_home_directories` gère `PermissionError` ; le XSS et les collisions `.desktop` sont couverts par des tests.

### Lot 3 — Packaging, séparation démo/prod & dette (P2)
- **Périmètre** : `packaging/build_deb.sh`, `packaging/DEBIAN/*`, `requirements.txt`, `Makefile`, `test_integration.sh`, `server.ts`, `src/`, suppression de `deb-slim/install.sh`.
- **Actions** :
  - Injecter dynamiquement `VERSION` dans `DEBIAN/control` lors de `build_deb.sh` ; ajouter `prerm`/`postrm` ; nettoyer `psutil` et `python-multipart` ; séparer `requirements-dev.txt`.
  - Réparer `server.ts` (`PYTHONPATH=deb-slim`, CSRF sur `/api/repo/run-tests`, ne plus modifier `rules.yaml` sans validation YAML) et lire la version dynamiquement depuis `deb_slim/version.py`.
  - Retirer `|| true` de `make lint`, ajouter `lint` dans `deb-slim/Makefile`, supprimer les fichiers dupliqués et mettre à jour `test_integration.sh` pour couvrir la v1.1.x.
- **Critères d'acceptation** : `build_deb.sh` génère un `.deb` dont `dpkg-deb -I` affiche la même version que `version.py` ; `POST /api/repo/run-tests` passe ; `ruff` et `mypy` s'exécutent en mode strict dans un venv.

### Lot 4 — Documentation & validation cible Debian 13 (P3)
- **Périmètre** : `README.md`, `CONTEXT.md`, `deb-slim/README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, VM Debian 13 (Trixie) / Python 3.13.
- **Actions** :
  - Aligner toute la documentation (version, SHA256 après build réel, 7 onglets, 72+ tests, chemin `requirements.txt`, ordre Keep a Changelog).
  - Exécuter `pytest` (avec `fastapi`/`httpx`/`pyyaml`), `ruff`, `mypy`, `build_deb.sh` et `./test_integration.sh` sur une VM **Debian 13 (Trixie) / Python 3.13** vierge, puis valider l'AppImage Copilot et `libmutter-*` sur GNOME 48.
- **Critères d'acceptation** : suite complète verte sur Python 3.13 (0 skip critique), paquet `.deb` installé/désinstallé proprement sous `systemd`, SHA256 publié et vérifié.
