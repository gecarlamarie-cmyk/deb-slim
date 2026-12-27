# 🧹 deb-slim

![version](https://img.shields.io/badge/version-1.1.0-0284c7) ![os](https://img.shields.io/badge/Debian-13%20(trixie)-a80030) ![python](https://img.shields.io/badge/python-3.11%2B-3776ab)

Outil de nettoyage automatisé et conservateur pour **Debian 13 (`trixie`) + GNOME**, conçu pour les comptes sous `/home/*`. Il aide à repérer et libérer de l’espace tout en préservant GNOME, **Brave**, **GitHub Copilot** (`/opt/github-copilot/`), **Mistral Vibe** (`/opt/Vibe/` / `le-chat-desktop`) et les données personnelles (`~/.config`, trousseaux, certificats PKI, clés SSH).

Documentation complémentaire : [CONTEXT.md](CONTEXT.md) (architecture, invariants et décisions techniques) · [CHANGELOG.md](CHANGELOG.md) (historique des versions) · [docs/diagnostics/README.md](docs/diagnostics/README.md) (moteur de diagnostic) · [docs/diagnostics/API.md](docs/diagnostics/API.md) (API & IPC diagnostic).

## 🚀 Installation rapide

### Script d’installation (recommandé)
```bash
curl -fsSL https://raw.githubusercontent.com/gecarlamarie-cmyk/deb-slim/main/install.sh | sudo bash
```
Le script vérifie Debian 13 (`trixie`), télécharge la release depuis GitHub, contrôle son **SHA256**, installe le paquet `.deb` et active le service `systemd` (`deb-slim.service`).

### Paquet `.deb` local
```bash
make build-deb
sudo dpkg -i deb-slim/dist/deb-slim_1.1.0_amd64.deb
sudo systemctl enable --now deb-slim.service
deb-slim --version
```
> **Empreinte SHA256** : régénérée automatiquement dans `deb-slim/dist/deb-slim_1.1.0_amd64.deb.sha256` lors de `make build-deb` ; elle doit être reportée dans `install.sh` (`DEB_SHA256`) au moment de la publication d’une release GitHub.

## 🖥️ Interface Web (`http://localhost:8000`)

### 📊 Comprendre le Dashboard

Le Dashboard juxtapose l’occupation de la racine (`df`, via `shutil.disk_usage()`) et le Top 10 des dossiers trouvés sous `/home/*`. La taille d’un dossier n’est pas, à elle seule, une estimation de ce qui peut être supprimé : chaque ligne reçoit un statut fondé sur les protections et les motifs de nettoyage actifs.

| Statut | Icône | Signification et action conseillée |
|---|---|---|
| **PROTÉGÉ** | 🔒 | Une protection correspond au chemin. Ne jamais le supprimer : il peut contenir des secrets ou des données personnelles sensibles. La protection est prioritaire sur toute cible de nettoyage. |
| **NETTOYABLE** | 🧹 | Le chemin correspond à une cible de nettoyage ou contient une cible couverte. Pour agir, sélectionnez la règle dans **Règles**, puis vérifiez le **Rapport dry-run** avant toute exécution. |
| **NEUTRE** | ⚪ | Le chemin n’est pas reconnu comme une cible nettoyable. Examinez-le dans **Scan disque** et ne le supprimez pas à l’aveugle. |

Les raisons et consignes sont également disponibles au survol du badge. La légende et les cartes **Récupérable / Protégé / À analyser** distinguent les trois volumes. Le total évite de compter deux fois les dossiers parents et sous-dossiers; le volume récupérable ne compte que les cibles de nettoyage réellement présentes. Un dossier parent affiché NETTOYABLE n’est donc pas compté intégralement comme récupérable. Si aucun motif de nettoyage n’est fourni au scanner, les lignes restent **NEUTRE**, même si une liste de protections lui est transmise; l’API du Dashboard charge la configuration active avant le scan. **Le Dashboard est informatif et ne lance aucun nettoyage.**

### 🧭 Autres onglets (7 onglets au total)

1. **Scan disque** : exploration hiérarchique façon `ncdu` (scanner Python pur `os.walk` + `ThreadPoolExecutor` ou fallback `ncdu -o`).
2. **Règles** : liste groupée par catégorie avec recherche, tooltips et sélection manuelle (**aucune case cochée au premier lancement**). Boutons « Tout cocher (SÛR) » et « Tout décocher ».
3. **Rapport dry-run** : simulation préalable (incluant `apt-get remove --simulate`) puis modale de confirmation en 2 étapes (récapitulatif + case d’irréversibilité) avant `APPLIQUER`.
4. **Historique** : audit des exécutions persisté dans `/var/log/deb-slim.log` (rotation 5 Mo × 3 backups) et JSONL.
5. **Configuration** : éditeur intégré de `rules.yaml` avec compteur de lignes, validation YAML stricte, écriture atomique et mise à jour du SHA256.
6. **Snapshots** : liste des snapshots `dpkg` créés automatiquement avant chaque application réelle (badges récent/ancien/expiré) et déclenchement d’une restauration (simulation ou réinstallation APT).

### ⚠️ Limites connues de la restauration (v1.1.x)
- Le fichier `manual-<timestamp>.txt` est conservé pour référence, mais les marques `apt-mark manual/auto` ne sont **pas** réappliquées automatiquement.
- Les versions exactes figurant dans `packages-<timestamp>.tsv` ne sont **pas** épinglées : APT réinstalle la version courante disponible dans les dépôts.
- Les fichiers personnels supprimés (caches, doublons AppImage/`.deb`) et les fichiers de configuration ne sont **pas** couverts par les snapshots `dpkg`.
- La restauration nécessite des dépôts APT accessibles et refuse les snapshots expirés (> 30 jours) par défaut.

## 🔐 Sécurité intégrée
- **Démarrage restreint à Debian 13 (`trixie`)** : refuse de démarrer sur Ubuntu, Debian 12 ou toute autre distribution.
- **Anti-path-traversal sur `/api/scan`** : bloque `..`, octets nuls, chemins relatifs et dossiers hors `/`, `/home`, `/usr`, `/var`, `/opt` (`HTTP 403`).
- **Protection CSRF** : en-tête obligatoire `X-Requested-With: deb-slim` sur toutes les requêtes `POST/PUT/PATCH/DELETE` vers `/api/*` (`HTTP 403`).
- **Limitation de débit** : 10 requêtes mutantes/minute/IP par défaut (`HTTP 429` avec `Retry-After`, configurable via `DEB_SLIM_RATE_LIMIT`).
- **Validation YAML stricte** : `yaml.safe_load` uniquement + sections obligatoires non vides `protected_paths` et `protected_packages` (`HTTP 400`).
- **Échappement DOM** : toutes les chaînes dynamiques injectées côté client passent par `escapeHtml()`.

## ⌨️ Utilisation CLI (headless / SSH)

```bash
deb-slim --version                   # Version + chemin/SHA256 de rules.yaml + méta-paquets
deb-slim status                      # État méta-paquets, gnome_minimal et dernier snapshot
deb-slim scan --path /home --json    # Scan disque (Python pur ou ncdu -o)
deb-slim rules                       # Liste des règles et badges SÛR / ATTENTION / BLOQUÉ
deb-slim apply --dry-run             # Simulation (mode par défaut)
deb-slim apply --all-safe --execute  # Exécution réelle des règles SÛR (Debian 13 requis)
deb-slim snapshots                   # Liste des snapshots dpkg disponibles
deb-slim restore --dry-run           # Simulation de restauration depuis le dernier snapshot
deb-slim restore --apply             # Restauration réelle APT (Debian 13 requis)
deb-slim diagnose                    # Diagnostic système complet en lecture seule (worker IPC si actif)
deb-slim diagnose --category storage # Diagnostic ciblé sur une catégorie
deb-slim diagnose --json             # Sortie JSON structurée (sans secrets)
deb-slim diagnose --verbose          # Sortie détaillée (sources, horodatages, métriques)
```

## 🛠️ Édition de `rules.yaml`

Le fichier actif est `/etc/deb-slim/rules.yaml` (déclaré dans `DEBIAN/conffiles` et donc préservé lors des mises à jour, avec copie de secours dans `/usr/share/deb-slim/rules.yaml`). Vous pouvez l’éditer manuellement ou depuis l’onglet **Configuration** de l’interface web.

## 🗂️ Structure du dépôt

```text
.
├── install.sh                  # Installateur one-liner (Debian 13 + SHA256 + systemd)
├── Makefile                    # run, test, lint, build-deb, clean
├── README.md                   # Guide d'installation et d'utilisation
├── CONTEXT.md                  # Architecture, invariants et décisions techniques
├── CHANGELOG.md                # Journal des versions
└── deb-slim/
    ├── app/main.py             # FastAPI + Jinja2 + middlewares CSRF / rate-limit / path-traversal
    ├── deb_slim/
    │   ├── cli.py              # CLI headless (scan, rules, apply, status, snapshots, restore)
    │   ├── desktop_fixer.py    # Raccourcis globaux Copilot & correcteur .desktop Vibe
    │   ├── executor.py         # Exécuteur dry-run / réel + snapshot préalable bloquant
    │   ├── logger.py           # RotatingFileHandler (5 Mo × 3) + historique JSONL
    │   ├── meta_detector.py    # Détection des méta-paquets GNOME/KDE
    │   ├── os_check.py         # Contrôle strict /etc/debian_version (13 / trixie)
    │   ├── restore.py          # Diff & restauration APT depuis snapshot
    │   ├── rules_engine.py     # Chargement YAML, protected_paths/packages, simulate APT, noyaux
    │   ├── snapshot.py         # Création atomique, listing et rotation des snapshots dpkg
    │   ├── diagnostics/        # Moteur de diagnostic lecture seule (9 sous-modules + redaction)
    │   ├── worker.py           # Worker privilégié IPC (socket Unix SO_PEERCRED)
    │   ├── ipc_protocol.py     # Protocole IPC v1.0 strict + liste blanche fermée
    │   ├── ipc_client.py       # Client IPC non privilégié (web & CLI)
    │   └── version.py          # Version et SHA256 du rules.yaml actif
    ├── scanner/
    │   ├── disk_scanner.py     # Scanner Python pur ThreadPoolExecutor + df/du
    │   └── ncdu_parser.py      # Parseur JSON pour ncdu -o
    ├── rules/rules.yaml        # Règles conservatrices commentées ligne par ligne
    ├── templates/index.html    # UI web 7 onglets (Jinja2)
    ├── static/                 # style.css + app.js (toasts, spinners, modale 2 étapes, YAML, snapshots)
    ├── tests/                  # 11 suites (104 tests : parser, rules, deps, executor, desktop, cli, api, meta, gnome_minimal, snapshot, restore)
    ├── packaging/              # DEBIAN/{control,conffiles,postinst}, deb-slim.service, build_deb.sh
    └── requirements.txt        # Dépendances runtime, tests et lint
```

## 🧪 Développement & tests

```bash
cd deb-slim && pip install -r requirements.txt
make run        # Lance uvicorn sur http://127.0.0.1:8000 --reload
make test       # Exécute les 104 tests (pytest ou fallback unittest)
make lint       # Vérifie avec ruff et mypy (si installés)
make build-deb  # Génère deb-slim/dist/deb-slim_1.1.0_amd64.deb + .sha256
make clean      # Nettoie build/ et dist/
```

Sur une VM Debian 13 (`trixie`) neuve, vous pouvez valider l’installation complète (paquet `.deb`, service `systemd`, CLI, API et protections CSRF/path traversal) avec :
```bash
./test_integration.sh
```

## 📦 Release

Pour publier une nouvelle version :

```bash
# 1. Mettre à jour CHANGELOG.md
# 2. Incrémenter la version dans deb-slim/deb_slim/version.py,
#    deb-slim/packaging/DEBIAN/control et install.sh
# 3. Construire le paquet .deb
make build-deb

# 4. Créer le tag Git et publier la release GitHub (nécessite gh CLI)
./release.sh

# 5. Mettre à jour DEB_SHA256 dans install.sh avec la valeur affichée
```

Consultez [CONTRIBUTING.md](CONTRIBUTING.md) pour contribuer au projet.

## Licence

Apache-2.0
