# deb-slim

![version](https://img.shields.io/badge/version-1.0.0-0284c7) ![os](https://img.shields.io/badge/Debian-13%20(trixie)-a80030) ![python](https://img.shields.io/badge/python-3.11%2B-3776ab)

Outil de nettoyage automatisé, conservateur et réutilisable pour **Debian 13 (`trixie`) + GNOME** (multi-utilisateurs sous `/home/*`). Il libère de l’espace disque tout en préservant intégralement GNOME, **Brave**, **GitHub Copilot** (`/opt/github-copilot/`), **Mistral Vibe** (`/opt/Vibe/` / `le-chat-desktop`) et les données personnelles (`~/.config`, trousseaux, SSH).

## Installation rapide (5 minutes)

### Option 1 — Script one-liner (recommandé)
```bash
curl -fsSL https://raw.githubusercontent.com/gecarlamarie-cmyk/deb-slim/main/install.sh | sudo bash
```
Le script vérifie Debian 13 (`trixie`), télécharge la release, contrôle son **SHA256**, installe le paquet `.deb` et active le service `systemd`.

### Option 2 — Paquet `.deb` local
```bash
make build-deb
sudo dpkg -i deb-slim/dist/deb-slim_1.0.0_amd64.deb
sudo systemctl enable --now deb-slim.service
```

## Utilisation Web (`http://localhost:8000`)

1. **Dashboard** : espace disque global (`df`) et top 10 des dossiers `/home/*`.
2. **Scan disque** : exploration hiérarchique façon `ncdu` (Python pur multi-threadé ou `ncdu -o`).
3. **Règles** : liste groupée avec recherche, filtre, tooltips et sélection manuelle (**aucune case cochée par défaut**).
4. **Rapport dry-run** : simulation préalable (incluant `apt-get remove --simulate`) puis confirmation en 2 étapes avant `APPLIQUER`.
5. **Historique** : audit des exécutions (`/var/log/deb-slim.log` avec rotation 5 Mo × 3).
6. **Configuration** : éditeur intégré de `rules.yaml` avec validation YAML et contrôle des sections protégées.

### Sécurité intégrée
- Validation anti-path-traversal sur `/api/scan` (bloque `..`, octets nuls et dossiers hors `/`, `/home`, `/usr`, `/var`, `/opt`).
- Protection CSRF par en-tête obligatoire `X-Requested-With: deb-slim` sur toutes les requêtes `POST/PUT/PATCH/DELETE` vers `/api/*`.
- Limitation de débit à 10 requêtes mutantes/minute/IP (`HTTP 429`).
- Garde-fous stricts `protected_paths` et `protected_packages` vérifiés avant toute sauvegarde ou suppression.

## Utilisation CLI (headless / SSH)

```bash
deb-slim --version          # Version + SHA256 de rules.yaml
deb-slim scan --path /home  # Scan disque
deb-slim rules              # Liste des règles et badges de risque
deb-slim apply --dry-run    # Simulation (défaut)
deb-slim apply --all-safe --execute
```

## Édition de `rules.yaml`

Le fichier actif est `/etc/deb-slim/rules.yaml` (marqué `conffiles`, préservé à chaque mise à jour). Vous pouvez l’éditer manuellement ou depuis l’onglet **Configuration** de l’interface web. Les sections `protected_paths` et `protected_packages` sont obligatoires.

## Développement

```bash
cd deb-slim && pip install -r requirements.txt
make run        # Lance uvicorn sur http://127.0.0.1:8000 --reload
make test       # Exécute tous les tests (pytest ou unittest)
make lint       # Vérifie avec ruff et mypy si installés
make build-deb  # Reconstruit deb-slim/dist/deb-slim_1.0.0_amd64.deb + .sha256
make clean      # Nettoie build/ et dist/
```

## Licence

Apache-2.0
