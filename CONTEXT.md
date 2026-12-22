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
  - `deb-slim/deb_slim/` : moteur métier (`rules_engine.py`, `executor.py`, `desktop_fixer.py`, `os_check.py`, `logger.py`, `version.py`, `cli.py`).
  - `deb-slim/scanner/` : `disk_scanner.py` (Python pur `ThreadPoolExecutor` + `shutil.disk_usage`) et `ncdu_parser.py` (JSON export `ncdu -o`).
  - `deb-slim/rules/rules.yaml` : source unique des règles (installée dans `/etc/deb-slim/rules.yaml` via `conffiles`, copie de secours dans `/usr/share/deb-slim/rules.yaml`).
  - `deb-slim/packaging/` : scripts et métadonnées `dpkg-deb` + unité `deb-slim.service`.
  - `deb-slim/tests/` : 7 suites compatibles `pytest` et `python3 -m unittest` (30 tests au total).
- **Console de démonstration & livrables (`server.ts`, `src/`)** : interface React/Vite + Express permettant de tester le parcours sur un profil de référence Debian 13, d’inspecter les sources, d’éditer `rules.yaml`, d’exécuter les tests Python et de télécharger `deb-slim_1.0.0_amd64.deb`, son `.sha256` et l’archive `.tar.gz`.

## 5. Logging, packaging et release

- **Logs** : `/var/log/deb-slim.log` avec `RotatingFileHandler` (`5 Mo × 3 backups`), fallback automatique vers `~/.local/share/deb-slim/log` si `/var/log` n’est pas accessible en écriture. Historique des exécutions dans `deb-slim-history.jsonl`.
- **Build `.deb`** : `make build-deb` produit `deb-slim/dist/deb-slim_1.0.0_amd64.deb` et `deb-slim_1.0.0_amd64.deb.sha256`.
  - SHA256 actuel (`1.0.0`) : `9ccb272208d58e51f668bc63ceb8643fb005b0058cfd740e88b1e8a5cda88acd`.
- **Check-list avant chaque nouvelle release GitHub** :
  1. Incrémenter `VERSION` dans `deb-slim/deb_slim/version.py`, `Version:` dans `deb-slim/packaging/DEBIAN/control` et `DEB_SLIM_VERSION` dans `install.sh`.
  2. Exécuter `make test` (vérifier sur un venv Debian 13 que les 2 tests `FastAPI`/`PyYAML` s’exécutent et passent).
  3. Exécuter `make build-deb`.
  4. Reporter le nouveau SHA256 dans `install.sh` (`DEB_SHA256=...`) et `README.md`.
  5. Mettre à jour `CHANGELOG.md` puis publier le `.deb` et son `.sha256` dans GitHub Releases (`vX.Y.Z`).
