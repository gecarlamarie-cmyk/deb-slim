# CONTEXT — deb-slim

Document de référence technique pour reprendre, maintenir ou faire évoluer **deb-slim** sans casser les invariants de sécurité ni la cible système.

## 1. Mission & périmètre strict

- **Cible unique** : VM **Debian 13 (`trixie`)** multi-utilisateurs (`/home/*`) exécutant **GNOME**.
- **Hors périmètre** : Ubuntu, Debian 12 (`bookworm`) et autres distributions. `deb_slim/os_check.py` bloque le démarrage du serveur FastAPI et `deb-slim apply --execute` si `/etc/debian_version` (et `/etc/os-release`) ne correspondent pas à Debian 13 / `trixie`.
- **Usage headless** : aucune dépendance GUI (Tkinter/Qt). Tout passe par l’interface web (`http://localhost:8000`) ou la CLI (`deb-slim`).

## 2. Applications et données à préserver impérativement

| Élément | Emplacement / paquets | Garantie |
|---|---|---|
| GNOME Desktop | `gnome-shell`, `gdm3`, `nautilus`, `nautilus-data`, `gnome-control-center-data`, `seahorse`, `network-manager` | Dans `protected_packages` + simulation APT systématique |
| Système de base | `xserver-xorg-core`, `libc6`, `systemd`, `bash`, `coreutils`, `libwebkit2gtk*`, `libmozjs*`, `libllvm*`, `libicu*`, `mesa-libgallium` | Wildcards vérifiés dans `is_package_protected()` |
| Brave Browser | `~/.config/BraveSoftware/**` | Seul `~/.cache/BraveSoftware` est nettoyable |
| GitHub Copilot | `/opt/github-copilot/GitHub-Copilot-linux-x64.AppImage`, `~/.config/gh/**` | Raccourci global idempotent dans `/usr/share/applications/github-copilot.desktop` |
| Mistral Vibe | `/opt/Vibe/` / `le-chat-desktop`, `~/.vibe/config.toml`, `~/.config/vibe/**` | Seul `~/.vibe/vibehistory` est nettoyable ; doublons `.desktop.desktop` corrigés |
| Secrets utilisateur | `~/.local/share/keyrings/**`, `~/.local/share/pki/**`, `~/.git-credentials`, `~/.ssh/**` | Bloqués par `protected_paths` (non déblocables depuis l’UI) |
| Noyaux Linux | `linux-image-*` | Conserve toujours `uname -r` + au moins le noyau de secours le plus récent |

## 3. Invariants de sécurité (ne jamais affaiblir)

1. **Conservatisme par défaut** : au premier lancement de l’interface web, **0 règle** n’est cochée (`build_rules_list()` force `enabled=False`). Le mode **DRY-RUN** est toujours actif par défaut.
2. **Confirmation en 2 étapes** : le bouton `APPLIQUER` ouvre une modale listant les règles sélectionnées et reste désactivé tant que la case « Je comprends que cette action est irréversible » n’est pas cochée.
3. **Simulation APT obligatoire** : chaque paquet de la section `apt_packages` passe par `apt-get remove --simulate`. Si la sortie `Remv ` mentionne un paquet protégé, la règle devient `SKIPPED (protège GNOME)`.
4. **Anti-path-traversal (`/api/scan`)** : `validate_scan_path()` refuse les octets nuls, le segment `..`, les chemins relatifs et tout chemin hors `/` (exact), `/home`, `/usr`, `/var` et `/opt`.
5. **Protection CSRF** : middleware exigeant `X-Requested-With: deb-slim` sur toutes les requêtes `POST`, `PUT`, `PATCH`, `DELETE` vers `/api/*` (idem dans `server.ts` pour `POST /api/repo/rules`).
6. **Limitation de débit** : fenêtre glissante en mémoire à `10` requêtes mutantes/minute/IP (`HTTP 429` + `Retry-After`), surchargeable via `DEB_SLIM_RATE_LIMIT`.
7. **Édition sûre de `rules.yaml`** : `POST /api/rules/raw` parse avec `yaml.safe_load()`, impose la présence non vide de `protected_paths` et `protected_packages`, et écrit de manière atomique (`NamedTemporaryFile` + `os.replace`).
8. **Aucune exécution shell arbitraire** : `subprocess.run` est toujours appelé avec des listes d’arguments (`shell=False`) ; les commandes système passent par la liste blanche `_safe_system_command()`.
9. **Échappement XSS** : `deb-slim/static/app.js` passe toute valeur dynamique par `escapeHtml()` avant rendu.

## 4. Architecture du dépôt

Le dépôt associe deux couches cohérentes :
- **`/deb-slim/` + racine (`install.sh`, `Makefile`, `README.md`)** : l’application Python de production packagée en `.deb` (`amd64`), sans aucune dépendance Node.js.
  - `deb-slim/app/main.py` : FastAPI + Jinja2 + middlewares de sécurité.
  - `deb-slim/deb_slim/` : moteur métier (`rules_engine.py`, `executor.py`, `desktop_fixer.py`, `meta_detector.py`, `snapshot.py`, `restore.py`, `os_check.py`, `logger.py`, `version.py`, `cli.py`).
  - `deb-slim/scanner/` : `disk_scanner.py` (Python pur `ThreadPoolExecutor` + `shutil.disk_usage`) et `ncdu_parser.py` (JSON export `ncdu -o`).
  - `deb-slim/rules/rules.yaml` : source unique des règles (installée dans `/etc/deb-slim/rules.yaml` via `conffiles`, copie de secours dans `/usr/share/deb-slim/rules.yaml`).
  - `deb-slim/packaging/` : scripts et métadonnées `dpkg-deb` + unité `deb-slim.service`.
  - `deb-slim/tests/` : 11 suites compatibles `pytest` et `python3 -m unittest` (104 tests au total, dont 2 ignorés hors venv FastAPI/PyYAML).
- **Console de démonstration & livrables (`server.ts`, `src/`)** : interface React/Vite + Express permettant de tester le parcours sur un profil de référence Debian 13, d’inspecter les sources, d’éditer `rules.yaml`, d’exécuter les tests Python et de télécharger `deb-slim_1.1.0_amd64.deb`, son `.sha256` et l’archive `.tar.gz`.

## 5. Logging, packaging, snapshots et limites de restauration

- **Logs** : `/var/log/deb-slim.log` avec `RotatingFileHandler` (`5 Mo × 3 backups`), fallback automatique vers `~/.local/share/deb-slim/log` si `/var/log` n’est pas accessible en écriture. Historique des exécutions dans `deb-slim-history.jsonl`.
- **Snapshots** : `/var/backups/deb-slim/` (repli vers `~/.local/share/deb-slim/snapshots` si non accessible en écriture). Un échec de `create_snapshot()` bloque désormais toute application réelle (`dry_run=False`).
- **Limites connues de la restauration (`v1.1.x`)** :
  - `manual-<timestamp>.txt` est archivé pour référence mais les marques `apt-mark manual/auto` ne sont pas réappliquées automatiquement.
  - Les versions exactes enregistrées dans `packages-<timestamp>.tsv` ne sont pas épinglées : APT réinstalle la version courante disponible dans les dépôts.
  - Les fichiers personnels supprimés (caches, doublons AppImage/`.deb`) et la configuration système ne sont pas couverts par les snapshots `dpkg`.
  - La restauration exige un accès aux dépôts APT et refuse les snapshots expirés (> 30 jours) sauf `allow_expired=True`.
- **Build `.deb`** : `make build-deb` produit `deb-slim/dist/deb-slim_1.1.0_amd64.deb` et `deb-slim_1.1.0_amd64.deb.sha256` (version synchronisée automatiquement depuis `deb_slim/version.py`).
  - L’empreinte SHA256 doit être régénérée et reportée dans `install.sh` (`DEB_SHA256=...`) lors de chaque publication de release GitHub.
- **Check-list avant chaque nouvelle release GitHub** :
  1. Incrémenter `VERSION` dans `deb-slim/deb_slim/version.py`, `Version:` dans `deb-slim/packaging/DEBIAN/control` et `DEB_SLIM_VERSION` dans `install.sh`.
  2. Exécuter `make test` (vérifier sur un venv Debian 13 que les 2 tests `FastAPI`/`PyYAML` s’exécutent et passent).
  3. Exécuter `make build-deb`.
  4. Reporter le nouveau SHA256 dans `install.sh` (`DEB_SHA256=...`).
  5. Mettre à jour `CHANGELOG.md` puis publier le `.deb` et son `.sha256` dans GitHub Releases (`vX.Y.Z`).

## 6. Dashboard — classification et volumes

- `deb_slim/rules_engine.py:get_cleanable_patterns()` collecte les motifs de `caches_users.targets` et `caches_users.duplicate_apps.patterns`. `classify_path_status()` applique la priorité stricte **PROTÉGÉ** (via `is_path_protected()`), puis **NETTOYABLE** (correspondance avec un motif, descendance d’une cible ou dossier parent d’une cible), sinon **NEUTRE**. Les dossiers racines des motifs protégés terminés par `/**` sont aussi reconnus comme protégés.
- `scanner/disk_scanner.py:top_home_directories()` conserve son retour historique en liste par défaut et enrichit chaque entrée avec `size_bytes`, `protection_status` et `protection_reason`. Les arguments de classification restent optionnels; si `cleanable_patterns` est absent ou vide, toutes les lignes sont **NEUTRE**, même si `protected_paths` est transmis. L’import du moteur de règles est local à l’appel du scanner.
- Avec `include_summary=True`, le scanner renvoie les entrées et les totaux. `total_bytes` additionne les racines affichées sans recompter leurs sous-dossiers; `cleanable_bytes` ne compte que les cibles de nettoyage existantes sous les racines retenues; `protected_bytes` couvre les racines protégées; `neutral_bytes` correspond au reste. Ainsi un dossier parent classé NETTOYABLE n’est pas assimilé en entier à une cible récupérable.
- `GET /api/dashboard` charge la configuration active, passe les protections et motifs au scanner, puis conserve `top_home` comme liste rétrocompatible et expose les agrégats dans `home_totals` ainsi qu’un récapitulatif humain dans `home_summary`.
- `templates/index.html`, `static/app.js` et `static/style.css` présentent l’avertissement `.dash-warning`, les statuts **PROTÉGÉ 🔒**, **NETTOYABLE 🧹**, **NEUTRE ⚪**, les raisons et consignes au survol, la légende et les cartes de volumes. Les parents partiels sont signalés et leur taille n’est pas colorée comme entièrement récupérable. Les chaînes dynamiques injectées dans le DOM continuent de passer par `escapeHtml()`.
- Les protections CSRF, anti-path-traversal, rate limit et échappement n’ont pas été modifiées. `rules/rules.yaml` est inchangé : le Dashboard informe, il n’exécute pas de suppression.
- L’inventaire courant des tests unitaires et de non-régression est de **104 tests** répartis sur **11 fichiers**.

## 7. Validation observée et étapes restantes

### Déjà vérifié dans l’environnement de travail (L0.2)

- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=deb-slim python3 -B -m unittest discover -s deb-slim/tests -v` : **104 tests exécutés, OK (`skipped=2` — PyYAML/FastAPI/httpx absents)**.
- Voir `docs/audit/L0_2_CORRECTIONS.md` pour le détail des corrections, les résultats exacts des vérifications et la liste des points différés à L1 / Debian 13.
- Les commandes `make test` et `make lint` n’ont pas pu être lancées ici : l’exécutable `make`, Ruff et mypy sont absents. Aucune intégration réelle sur une VM Debian 13 (`trixie`) n’a été réalisée dans cet environnement.

### À faire avant une validation de release

1. Préparer un environnement de développement disposant de GNU Make et installer les dépendances de développement de `deb-slim/requirements.txt`.
2. Depuis la racine du dépôt, exécuter `make test` et `make lint`; vérifier explicitement les résultats Ruff/mypy et corriger toute régression avant de déclarer ces contrôles validés.
3. Sur une VM Debian 13 (`trixie`) de test, lancer `./test_integration.sh` et `make build-deb`; vérifier l’API du Dashboard et des snapshots avec les règles actives, puis contrôler visuellement l’absence de débordement aux largeurs mobile/tablette (notamment 390, 560 et 820 px).
4. Pour une release, appliquer ensuite la check-list de version, SHA256, paquet et publication de la section 5; ne pas considérer ces opérations comme accomplies tant que leurs résultats n’ont pas été observés.
