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
make test         # Suite complète (104 tests, pytest ou unittest)
make lint         # ruff + mypy
make build-deb    # Génère dist/deb-slim_1.1.0_amd64.deb + .sha256
```

## Installation par paquet `.deb`
```bash
sudo dpkg -i dist/deb-slim_1.1.0_amd64.deb
sudo systemctl enable --now deb-slim.service
deb-slim --version
```

## Installation one-liner (GitHub Releases + vérification SHA256)
```bash
curl -fsSL https://raw.githubusercontent.com/gecarlamarie-cmyk/deb-slim/main/install.sh | sudo bash
```

## Dashboard et modules principaux
- `app/main.py` — Serveur FastAPI + Jinja2 non privilégié (`/` et `/api/{dashboard,scan,rules,rules/raw,apply,history,meta-packages,snapshots,restore,diagnostics,diagnostics/history,diagnostics/{category|id}}`), authentification locale (`scrypt`), CSRF, anti-path-traversal et limitation de débit; toutes les opérations système passent exclusivement par le socket Unix IPC de `deb-slim-worker`.
- `deb_slim/diagnostics/` — Moteur de diagnostic lecture seule (9 sous-modules : `storage`, `memory`, `cpu`, `boot`, `apt`, `kernel`, `services`, `logs`, `security`), masquage récursif des secrets (`redaction.py`) et agrégat `dashboard` prêt pour le futur tableau de bord.
- `deb_slim/` — `worker.py`, `ipc_protocol.py`, `ipc_client.py`, `rules_engine.py`, `executor.py`, `desktop_fixer.py`, `meta_detector.py`, `snapshot.py`, `restore.py`, `os_check.py`, `logger.py`, `version.py`, `cli.py` (incluant `deb-slim diagnose`)
- `scanner/` — Scanner Python pur (`os.walk` + `ThreadPoolExecutor` + `shutil.disk_usage`) et parseur `ncdu -o` JSON
- `rules/rules.yaml` — Règles éditables commentées ligne par ligne (lecture seule côté web ; modification via `sudo` uniquement)
- `templates/` & `static/` — Interface web unique sombre, 7 onglets (incluant Snapshots), toasts, spinners, modale de confirmation en 2 étapes et éditeur YAML
- `packaging/` — `DEBIAN/{control,conffiles,postinst,prerm,postrm}`, `deb-slim-worker.{socket,service}`, `deb-slim-web.service`, `tmpfiles.d/deb-slim.conf`, `build_deb.sh`

## Limites de restauration (v1.1.x)
Les marques `apt-mark manual/auto` (`manual-*.txt`) et les versions exactes des paquets (`packages-*.tsv`) ne sont pas réappliquées/épinglées automatiquement. Les fichiers personnels supprimés et la configuration ne sont pas couverts par les snapshots `dpkg`. Une connexion ou des dépôts APT fonctionnels sont requis.

## Documentation diagnostic
Voir [docs/diagnostics/README.md](../docs/diagnostics/README.md), [docs/diagnostics/API.md](../docs/diagnostics/API.md) et [docs/diagnostics/L2_3_INTEGRATION_REPORT.md](../docs/diagnostics/L2_3_INTEGRATION_REPORT.md).

