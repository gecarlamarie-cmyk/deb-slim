# deb-slim

Outil de nettoyage automatisé, réutilisable et conservateur pour **Debian 13 (trixie) + GNOME** (multi-utilisateurs sous `/home/*`).

Préserve intégralement :
- Environnement de bureau **GNOME** (`gnome-shell`, `gdm3`, `nautilus`, `network-manager`, `seahorse`, etc.)
- Applications métier accessibles à tous les utilisateurs : **Brave**, **GitHub Copilot** (`/opt/github-copilot/`), **Mistral Vibe** (`/opt/Vibe/` ou `le-chat-desktop`)
- Secrets et sessions : `~/.config/**`, `~/.local/share/keyrings/**`, `~/.local/share/pki/**`, `~/.git-credentials`, `~/.ssh/**`, `~/.vibe/config.toml`

## Prérequis
- **OS strictement requis** : Debian 13 (`trixie`). `/etc/debian_version` doit contenir `13` ou `trixie`, sinon le serveur refuse de démarrer.
- Python **3.11+**

## Installation développement
```bash
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Ou avec le `Makefile` :
```bash
make install
make run          # Web UI sur http://localhost:8000
make scan         # Scan disque CLI
make rules        # Liste des règles et badges de risque
make apply        # Simulation dry-run (CONFIRM=1 pour exécuter)
make test         # Suite pytest (fallback unittest)
make build-deb    # Génère dist/deb-slim_1.0.0_amd64.deb + .sha256
```

## Installation par paquet `.deb`
```bash
sudo dpkg -i deb-slim_1.0.0_amd64.deb
sudo systemctl enable --now deb-slim.service
deb-slim --version
```

## Installation one-liner (GitHub Releases + vérification SHA256)
```bash
curl -fsSL https://raw.githubusercontent.com/<user>/deb-slim/main/install.sh | sudo bash
```

## Structure du dépôt
- `app/main.py` — Serveur FastAPI + Jinja2 (garde-fou OS au démarrage)
- `deb_slim/` — Moteur de règles, garde-fous chemins/paquets, correcteur `.desktop`, exécuteur dry-run/réel, CLI
- `scanner/` — Scanner Python pur (`os.walk` + `ThreadPoolExecutor` + `shutil.disk_usage`) et parseur `ncdu -o` JSON
- `rules/rules.yaml` — Règles éditables commentées ligne par ligne (installé dans `/etc/deb-slim/rules.yaml`, préservé à l'upgrade via `conffiles`)
- `templates/` & `static/` — Interface web unique sombre, lisible et responsive
- `tests/` — Tests `pytest` / `unittest` (parseur `ncdu`, moteur de règles, dépendances critiques GNOME, détection Debian 13)
- `packaging/` — `DEBIAN/control`, `conffiles`, `postinst`, `deb-slim.service`, `build_deb.sh`
- `install.sh` — Installateur avec contrôle Debian 13 et vérification `sha256sum -c`
