# 🧹 deb-slim

![version](https://img.shields.io/badge/version-1.1.0-0284c7?style=flat-square)
![os](https://img.shields.io/badge/Debian-13%20(trixie)-a80030?style=flat-square&logo=debian&logoColor=white)
![python](https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white)
![architecture](https://img.shields.io/badge/architecture-web%20%2F%20worker%20IPC%20v1.0-0f766e?style=flat-square)
![tests](https://img.shields.io/badge/tests-211%20OK%20(2%20skipped)-16a34a?style=flat-square)
![license](https://img.shields.io/badge/license-Apache--2.0-64748b?style=flat-square)

Outil de maintenance, de diagnostic et de nettoyage conservateur pour **Debian 13 (`trixie`) + GNOME**, conçu pour les environnements multi-utilisateurs sous `/home/*`. Il sépare strictement l’interface web non privilégiée (`deb-slim-web`) d’un worker privilégié `root` (`deb-slim-worker`) via socket Unix, préserve **GNOME**, **Brave**, **GitHub Copilot** (`/opt/github-copilot/`), **Mistral Vibe** (`/opt/Vibe/` / `le-chat-desktop`) et toutes les données sensibles (`~/.config`, trousseaux, PKI, clés SSH).

> **📚 Documentation rapide** :
> [🧭 CONTEXT.md](CONTEXT.md) ·
> [📝 CHANGELOG.md](CHANGELOG.md) ·
> [🛡️ Sécurité L1](docs/architecture/L1_SECURITY_REPORT.md) ·
> [🛠️ Guide d’installation L1.3](docs/installation/L1_3_INSTALL_GUIDE.md) ·
> [🩺 Diagnostics L2](docs/diagnostics/README.md) ·
> [📡 API Diagnostics](docs/diagnostics/API.md) ·
> [✨ Recommandations L3](docs/recommendations/README.md) ·
> [📦 Snapshots v2 & Restauration L4](docs/snapshots/README.md)

---

## ✨ Fonctionnalités principales

| Domaine | Statut | Détails |
|---|---|---|
| 🔒 **Séparation `web` / `worker` (L1)** | ✅ Implémenté | Service web non privilégié (`deb-slim-web`, `127.0.0.1:8000`) + worker `root` (`deb-slim-worker`) via socket Unix `/run/deb-slim/worker.sock` (`SO_PEERCRED`), auth locale `scrypt`, jeton CSRF par session, `plan_token` HMAC à usage unique et audit JSONL. |
| 🩺 **Diagnostic système lecture seule (L2)** | ✅ Implémenté | 9 sous-modules (`storage`, `memory`, `cpu`, `boot`, `apt`, `kernel`, `services`, `logs`, `security`), masquage des secrets (`redaction.py`), score de santé informatif, historique compact, API `/api/diagnostics*` et CLI `deb-slim diagnose`. |
| 🧠 **Nettoyage intelligent par profils (L3)** | ✅ Implémenté | 3 profils cumulatifs (**`PRUDENT`** par défaut, **`ÉQUILIBRÉ`**, **`AVANCÉ`**), 52 règles enrichies rétrocompatibles, 7 détecteurs en lecture seule, calcul réel sans double comptage (`st_blocks * 512` + déduplication inode), simulation APT stricte, rapport avant exécution, verrou `fcntl.flock`, gestion des échecs partiels/interruptions et CLI `deb-slim recommend`. |
| 📸 **Snapshots logiques v2.0 (L4.2)** | ✅ Implémenté | Manifeste JSON versionné (`schema_version: "2.0"`), paquets et versions/architectures exactes (`packages.tsv`), sélections `manual`/`auto`/`hold`, sources APT expurgées (`auth.conf*` exclu), sauvegarde sélective opt-in de configurations (refus des secrets, clés privées et symlinks), empreintes SHA-256 par fichier, écriture atomique `.staging/` → `os.replace()`, épinglage `pins.json`, rotation post-commit préservant les snapshots invalides/épinglés, compatibilité lecture & migration v1 → v2. |
| ♻️ **Restauration contrôlée en 4 phases (L4.3)** | ✅ Implémenté | (1) Analyse & intégrité SHA-256 → (2) Diff paquets/versions/`manual`/`auto`/dépôts APT/configs → (3) Disponibilité `apt-cache policy` + simulation APT bloquant les paquets protégés → (4) Exécution confirmée avec sauvegarde préalable des configs actuelles et journalisation. Mode simulation **par défaut**. |
| 🖥️ **Interface Web FastAPI + Jinja2** | ✅ Implémenté | Dashboard (`PROTÉGÉ` / `NETTOYABLE` / `NEUTRE`), Scan disque, Règles (lecture seule sécurisée), Rapport dry-run, Historique, Configuration, Snapshots. |
| 🐧 **Garde-fous Debian 13 & GNOME** | ✅ Implémenté | Refus hors Debian 13 (`trixie`), protection `libmutter-*` et méta-paquets GNOME (`gnome-minimal` en opt-in explicite uniquement), conservation du noyau actif + 1 secours via `dpkg --compare-versions`. |

---

## 🏗️ Architecture de sécurité

```text
  Navigateur (localhost:8000) / SSH tunnel
               │  HTTP loopback uniquement + cookie HttpOnly; SameSite=Strict
               │  Auth scrypt + X-CSRF-Token + CSP stricte + rate limit
               ▼
  ┌──────────────────────────────────────────────────────┐
  │  deb-slim-web (utilisateur système non privilégié)   │
  │  FastAPI + Jinja2 · rules.yaml en LECTURE SEULE      │
  │  Aucun accès root / aucun import executor/restore    │
  └──────────────────────────┬───────────────────────────┘
                             │  Socket Unix /run/deb-slim/worker.sock
                             │  Protocole IPC v1.0 JSON strict (SO_PEERCRED)
                             │  Liste blanche fermée + plan_token HMAC
                             ▼
  ┌──────────────────────────────────────────────────────┐
  │  deb-slim-worker (root, sans port réseau)            │
  │  executor · diagnostics · snapshot v2 · restore      │
  │  Verrou exclusif · Audit JSONL append-only           │
  └──────────────────────────────────────────────────────┘
```

---

## 🚀 Installation rapide

### 🌐 Script d’installation (recommandé)
```bash
curl -fsSL https://raw.githubusercontent.com/gecarlamarie-cmyk/deb-slim/main/install.sh | sudo bash
```
Vérifie Debian 13 (`trixie`), contrôle l’empreinte **SHA256**, installe le paquet `.deb` et active les unités `systemd`.

### 📦 Construction et installation locale du paquet `.deb`
```bash
make build-deb
sudo apt install ./deb-slim/dist/deb-slim_1.1.0_amd64.deb
sudo systemctl status deb-slim-worker.socket deb-slim-web.service
deb-slim --version
```
> 🔑 **Connexion à l’interface web** : récupérez le jeton local sur la VM via `sudo cat /etc/deb-slim/auth.token`, puis ouvrez `http://127.0.0.1:8000` (ou via `ssh -L 8000:127.0.0.1:8000 user@vm`). Consultez [docs/installation/L1_3_INSTALL_GUIDE.md](docs/installation/L1_3_INSTALL_GUIDE.md) pour la rotation du jeton et le durcissement systemd.

---

## ⌨️ Utilisation CLI (headless / SSH)

### 🔍 État, scan & règles
```bash
deb-slim --version                          # Version + chemin/SHA256 de rules.yaml + méta-paquets
deb-slim status                             # Méta-paquets, mode gnome_minimal et dernier snapshot
deb-slim scan --path /home --json           # Scan disque (Python pur ou ncdu -o)
deb-slim rules                              # Règles et badges SÛR / ATTENTION / BLOQUÉ
deb-slim apply --dry-run                    # Simulation (défaut)
deb-slim apply --all-safe --execute         # Exécution réelle des règles SÛR (Debian 13 requis)
```

### 🩺 Diagnostic système (lecture seule — L2)
```bash
deb-slim diagnose                           # 9 catégories (utilise le worker IPC si actif)
deb-slim diagnose --category storage        # Catégorie ciblée (storage, memory, cpu, boot, apt, kernel, services, logs, security)
deb-slim diagnose --json                    # Sortie JSON structurée expurgée de tout secret
deb-slim diagnose --verbose                 # Sources, horodatages et métriques détaillées
```

### 🧠 Recommandations & exécution intelligente (L3)
```bash
deb-slim recommend --profile prudent        # Profil initial sûr (simulation seule)
deb-slim recommend --profile balanced       # Profil équilibré (caches lourds, doublons vérifiés, orphelins)
deb-slim recommend --profile advanced       # Profil avancé (anciens noyaux, apt-lists, paquets APT optionnels)
deb-slim recommend --profile prudent --json # Sortie JSON incluant le digest SHA256 du plan
# Exécution réelle uniquement avec confirmations explicites (Debian 13 requis) :
deb-slim recommend --profile balanced --execute --confirm --confirm-sensitive --expect-digest <sha256>
```

### 📸 Snapshots v2.0 & restauration contrôlée (L4)
```bash
# Snapshots v2.0 (manifeste versionné + SHA-256 + APT expurgé)
deb-slim snapshot create [--config /etc/apt/apt.conf.d/99local] [--reason "Avant maintenance"] [--json]
deb-slim snapshot list [--valid-only] [--json]
deb-slim snapshot verify [SNAPSHOT_ID] [--strict] [--json]
deb-slim snapshots                          # Alias de listing rétrocompatible

# Restauration contrôlée en 4 phases (simulation par défaut)
deb-slim restore verify [--snapshot ID] [--json]
deb-slim restore plan   [--snapshot ID] [--restore-configs] [--json]
deb-slim restore apply  [--snapshot ID] [--restore-configs] [--backup-dir DIR] [--json]           # Simulation !
deb-slim restore apply  [--snapshot ID] [--restore-configs] [--backup-dir DIR] --confirm [--json] # Exécution réelle
```

> ⚠️ **Limites importantes des snapshots `dpkg`** : un snapshot logique `deb-slim` **ne permet pas une restauration intégrale du système** (`full_system_restore_capable: false`). Il ne couvre ni `/home`, ni les bases de données (`/var/lib/**`), ni `/opt` / `/usr/local`, ni les fichiers `/etc` non sélectionnés, ni `/boot/efi`. Les sélections `manual`/`auto`/`hold` et les sources APT sont comparées mais non réappliquées automatiquement ; les versions exactes ne peuvent être réinstallées que si elles restent présentes dans les dépôts APT. Consultez [docs/snapshots/L4_3_RESTORE_REPORT.md](docs/snapshots/L4_3_RESTORE_REPORT.md).

---

## 🖥️ Interface Web & API (`http://127.0.0.1:8000`)

### 🚦 Classification du Dashboard

| Statut | Icône | Signification |
|---|:---:|---|
| **PROTÉGÉ** | 🔒 | Correspond à une règle de protection. Ne jamais supprimer (priorité absolue sur toute cible de nettoyage). |
| **NETTOYABLE** | 🧹 | Correspond à ou contient une cible de nettoyage. Vérifiez toujours le **Rapport dry-run** avant exécution. |
| **NEUTRE** | ⚪ | Non reconnu comme cible nettoyable. À examiner manuellement dans **Scan disque**. |

### 🔌 Routes API principales (`deb-slim/app/main.py`)

| Route | Méthode | Auth | Rôle |
|---|---|:---:|---|
| `/api/health` · `/api/auth/status` | `GET` | Non | État minimal & statut d’authentification |
| `/api/auth/login` · `/api/auth/logout` | `POST` | Jeton / Session | Connexion `scrypt` (`5/min`) et révocation |
| `/api/dashboard` · `/api/meta-packages` | `GET` | Session | Volumes, Top 10 `/home`, méta-paquets GNOME |
| `/api/scan` | `POST` | Session + CSRF | Exploration disque bornée via worker IPC |
| `/api/rules` · `/api/rules/raw` | `GET` | Session | Liste des règles et YAML actif (**lecture seule**, `POST` désactivé → `403`) |
| `/api/apply` · `/api/restore` | `POST` | Session + CSRF | Simulation (`dry_run`) → `plan_token` HMAC → exécution confirmée (`202`) |
| `/api/jobs/{job_id}` | `GET` | Session | Suivi de tâche asynchrone isolée par `peer_uid` |
| `/api/history` · `/api/snapshots` | `GET` | Session | Historique JSONL et liste des snapshots |
| `/api/diagnostics` · `/api/diagnostics/history` · `/api/diagnostics/{target}` | `GET` | Session | Diagnostic lecture seule + résumé `dashboard` (sans secrets) |

---

## 🛡️ Sécurité intégrée

- 🔐 **Isolation des privilèges** : `deb-slim-web` sans droit `root`, communication exclusive via socket Unix authentifié par `SO_PEERCRED`.
- 🔑 **Authentification locale `scrypt`** : jeton clair `root:adm 0640`, empreinte seule accessible au web, cookie `HttpOnly; SameSite=Strict`, TTL 1 h.
- 🧱 **Défenses web** : `X-CSRF-Token` par session, vérification `Origin`/`Host`, rate limiting glissant, CSP stricte (`script-src 'self'`), `X-Frame-Options: DENY`, `nosniff`, `no-store`, `escapeHtml()`.
- 🚫 **Protections immuables** : `DEFAULT_PROTECTED_PATHS`, `DEFAULT_PROTECTED_PACKAGES` et `GNOME_CRITICAL_PACKAGES` (incluant `libmutter-*`) fusionnés en dur ; aucune règle `BLOQUÉ` ou `gnome-minimal` ne peut être auto-sélectionnée.
- 🧪 **Secrets exclus des snapshots & diagnostics** : expurgation `user:pass@` dans les sources APT, exclusion `/etc/apt/auth.conf*`, refus des clés privées/symlinks/traversal pour les configs sélectives, masquage récursif dans `diagnostics/redaction.py`.
- 🐚 **Zéro shell arbitraire** : `subprocess.run(..., shell=False)` avec listes d’arguments strictes et timeouts bornés.

---

## 🗂️ Structure du dépôt

```text
.
├── install.sh                         # Installateur one-liner (Debian 13 + SHA256 + systemd)
├── Makefile                           # run, test, lint, build-deb, clean
├── release.sh                         # Publication tag Git / release GitHub
├── test_integration.sh                # Test d'intégration VM Debian 13
├── README.md · CONTEXT.md · CHANGELOG.md · CONTRIBUTING.md
├── docs/
│   ├── audit/                         # L0.1 Audit & L0.2 Corrections
│   ├── architecture/                  # L1.1 Sécurité, L1.2 IPC, L1 Rapport, L2.1, L3.1, L4.1
│   ├── installation/                  # Guide d'installation L1.3
│   ├── diagnostics/                   # Docs des 9 modules, API & rapports L2.2/L2.3
│   ├── recommendations/               # README & rapports L3.2/L3.3
│   └── snapshots/                     # README & rapports L4.2/L4.3
└── deb-slim/
    ├── app/                           # FastAPI non privilégié (main.py, auth.py)
    ├── deb_slim/
    │   ├── cli.py                     # CLI (scan, rules, apply, status, diagnose, recommend, snapshot, restore)
    │   ├── worker.py · ipc_protocol.py · ipc_client.py
    │   ├── rules_engine.py · executor.py · meta_detector.py · desktop_fixer.py
    │   ├── snapshot.py · restore.py · logger.py · os_check.py · version.py
    │   ├── diagnostics/               # 9 sous-modules + runner + models + exec_utils + redaction
    │   └── analysis/                  # models, size_estimator, apt_analyzer, detectors, recommender, execution
    ├── scanner/                       # disk_scanner.py & ncdu_parser.py
    ├── rules/rules.yaml               # 52 règles conservatrices commentées
    ├── templates/ & static/           # UI web 7 onglets (Jinja2 + CSS/JS)
    ├── packaging/                     # DEBIAN/*, deb-slim-web/worker.service, .socket, tmpfiles.d, build_deb.sh
    └── tests/                         # 19 suites (211 tests : L0 → L4.3)
```

---

## 🧪 Développement & tests

```bash
# Tests (sans Make)
PYTHONPATH=deb-slim python3 -m unittest discover -s deb-slim/tests -q

# Avec Make (environnement complet)
cd deb-slim && pip install -r requirements.txt
make run        # Lance uvicorn sur http://127.0.0.1:8000 --reload
make test       # Exécute les 19 suites (211 tests)
make lint       # ruff + mypy
make build-deb  # Génère deb-slim/dist/deb-slim_1.1.0_amd64.deb + .sha256
make clean      # Nettoie build/ et dist/
```

Validation complète sur VM Debian 13 (`trixie`) neuve :
```bash
./test_integration.sh
```

---

## 📄 Licence

Apache-2.0 — voir [CONTRIBUTING.md](CONTRIBUTING.md) pour contribuer.
