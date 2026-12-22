# deb-slim (paquet Python)

Outil de nettoyage automatisé, réutilisable et conservateur pour **Debian 13 (`trixie`) + GNOME** (multi-utilisateurs sous `/home/*`).

Voir aussi le [README racine](../README.md) pour le guide visuel du Dashboard, [CONTEXT.md](../CONTEXT.md) et [CHANGELOG.md](../CHANGELOG.md).

## Prérequis
- **OS strictement requis** : Debian 13 (`trixie`). `/etc/debian_version` doit contenir `13` ou `trixie`, sinon le serveur et `apply --execute` refusent de démarrer.
- **Python** : `3.11+`

## Installation développement
```bash
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Depuis la racine du dépôt :
```bash
make run          # Web UI sur http://127.0.0.1:8000
make test         # Suite complète (33 tests, pytest ou unittest)
make lint         # ruff + mypy
make build-deb    # Génère dist/deb-slim_1.0.0_amd64.deb + .sha256
```

## Installation par paquet `.deb`
```bash
sudo dpkg -i dist/deb-slim_1.0.0_amd64.deb
sudo systemctl enable --now deb-slim.service
deb-slim --version
```

## Installation one-liner (GitHub Releases + vérification SHA256)
```bash
curl -fsSL https://raw.githubusercontent.com/gecarlamarie-cmyk/deb-slim/main/install.sh | sudo bash
```

## Dashboard et modules principaux
- `app/main.py` — Serveur FastAPI + Jinja2 (`/` et `/api/{dashboard,scan,rules,rules/raw,apply,history}`), protection CSRF, anti-path-traversal et limitation de débit; le Dashboard ajoute au Top 10 `/home/*` les statuts **PROTÉGÉ 🔒**, **NETTOYABLE 🧹** et **NEUTRE ⚪**, des raisons d’action au survol et un résumé conservateur des volumes.
- `deb_slim/` — Moteur de règles (`rules_engine.py`), exécuteur (`executor.py`), correcteur `.desktop` (`desktop_fixer.py`), contrôle OS (`os_check.py`), logging rotatif (`logger.py`), version/checksum (`version.py`), CLI (`cli.py`)
- `scanner/` — Scanner Python pur (`os.walk` + `ThreadPoolExecutor` + `shutil.disk_usage`) et parseur `ncdu -o` JSON
- `rules/rules.yaml` — Règles éditables commentées ligne par ligne (installé dans `/etc/deb-slim/rules.yaml`, préservé à l’upgrade via `conffiles`, copie de secours dans `/usr/share/deb-slim/rules.yaml`)
- `templates/` & `static/` — Interface web unique sombre, 6 onglets, toasts, spinners, modale de confirmation en 2 étapes et éditeur YAML
- `tests/` — `test_ncdu_parser.py`, `test_rules_engine.py`, `test_protected_deps.py`, `test_executor.py`, `test_desktop_fixer.py`, `test_cli.py`, `test_api.py`
- `packaging/` — `DEBIAN/{control,conffiles,postinst}`, `usr-bin-deb-slim`, `deb-slim.service`, `build_deb.sh`
