# Changelog

Toutes les modifications notables de **deb-slim** sont consignées dans ce fichier.
Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et [Semantic Versioning](https://semver.org/lang/fr/).

## [Unreleased]

### Modifié
- **Dashboard** : statuts **PROTÉGÉ / NETTOYABLE / NEUTRE** avec raisons et consignes d’action, légende responsive et résumé des volumes; les cibles réellement présentes déterminent le récupérable et les chemins imbriqués ne gonflent pas le total.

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
