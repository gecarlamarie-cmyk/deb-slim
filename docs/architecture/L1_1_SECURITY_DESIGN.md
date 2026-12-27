# Architecture de sécurité `deb-slim` — L1.1

- **Date** : 2026-12-24
- **Statut** : Document de conception (aucun code modifié dans cette étape)
- **Cible** : Debian 13 (`trixie`) + GNOME, multi-utilisateurs (`/home/*`), `systemd`
- **Références** :
  - `CONTEXT.md`
  - `docs/audit/L0_1_AUDIT.md`
  - `docs/audit/L0_2_CORRECTIONS.md`
  - `deb-slim/packaging/deb-slim.service`
  - `deb-slim/packaging/DEBIAN/postinst`
  - `deb-slim/app/main.py`
  - `deb-slim/deb_slim/{executor.py,snapshot.py,restore.py,logger.py,rules_engine.py,desktop_fixer.py}`
  - `deb-slim/scanner/disk_scanner.py`
  - `deb-slim/rules/rules.yaml`

---

## 1. Objectif et principe directeur

L'audit `L0.1` a confirmé que `deb-slim.service` exécute actuellement FastAPI, le moteur de règles, le scanner et les opérations destructives dans **un seul processus `root`**, sans authentification sur `127.0.0.1:8000`, et avec une édition libre de `/etc/deb-slim/rules.yaml`.

L'objectif de `L1.1` est de séparer strictement :
1. **`deb-slim-web`** : surface d'exposition HTTP/HTML/JSON, exécutée sous un compte système **non privilégié**, sans aucune capacité root ni droit d'écriture sur le système ou la configuration.
2. **`deb-slim-worker`** : démon **privilégié `root`** minimaliste, sans écoute réseau HTTP, accessible uniquement via un socket Unix activé par `systemd`, n'exécutant qu'une **liste blanche fermée d'opérations typées**.

> **Principe non négociable : un socket Unix ne sécurise PAS à lui seul le worker.**  
> Si `deb-slim-web` est compromis (faille FastAPI, XSS, mauvaise validation HTTP, fuite de session), il pourra parler au socket Unix. La sécurité repose donc sur la **défense en profondeur** :
> - le worker ne fait **jamais** confiance aux chemins, commandes, paquets ou YAML reçus du client ;
> - le worker réapplique de manière autonome toutes les protections **immuables** codées en dur ;
> - le worker identifie le processus appelant via `SO_PEERCRED` (noyau Linux) et exige un jeton de planification (`plan_token`) à usage unique avant toute opération destructive ;
> - l'authentification des **utilisateurs humains** est contrôlée en amont par `deb-slim-web` (sans que `SO_PEERCRED` ne soit confondu avec l'identité de l'utilisateur final).

---

## 2. Diagramme d'architecture

```text
+-----------------------------------------------------------------------------+
| VM Debian 13 (trixie) — multi-utilisateurs (/home/*) + GNOME                |
|                                                                             |
|  [Administrateur / Navigateur]         [Administrateur / SSH]               |
|     | HTTP localhost:8000                 | sudo deb-slim ...               |
|     | Cookie session HttpOnly+SameSite    | (uid=0 vérifié par noyau)       |
|     | + jeton CSRF par session            |                                 |
|     v                                     |                                 |
|  +----------------------------------+     |                                 |
|  | deb-slim-web.service             |     |                                 |
|  | User=deb-slim-web                |     |                                 |
|  | Group=deb-slim-ipc               |     |                                 |
|  | Sans root, ProtectHome=yes,      |     |                                 |
|  | ProtectSystem=strict,            |     |                                 |
|  | ReadOnlyPaths=/etc/deb-slim      |     |                                 |
|  | AuthN/AuthZ web + CSRF + rate    |     |                                 |
|  | FastAPI + Jinja2 + static/       |     |                                 |
|  | Client IPC strict (no executor)  |     |                                 |
|  +-----------------+----------------+     |                                 |
|                    |                      |                                 |
|                    | AF_UNIX STREAM       | AF_UNIX STREAM                  |
|                    | JSON préfixé len(4B) | JSON préfixé len(4B)            |
|                    v                      v                                 |
|            +----------------------------------------+                       |
|            | /run/deb-slim/worker.sock              |                       |
|            | deb-slim-worker.socket (systemd)       |                       |
|            | Owner: root:deb-slim-ipc | Mode: 0660  |                       |
|            | Dossier: /run/deb-slim (0750)          |                       |
|            +-------------------+--------------------+                       |
|                                |                                            |
|                                v                                            |
|  +-------------------------------------------------------------------+      |
|  | deb-slim-worker.service (User=root, aucun port HTTP ouvert)       |      |
|  | 1. Vérifie SO_PEERCRED (uid == 0 OU uid == deb-slim-web)          |      |
|  | 2. Valide frame (len, UTF-8, taille max, JSON strict, v1.0)       |      |
|  | 3. Anti-rejeu (request_id TTL + freshness ±60s)                   |      |
|  | 4. Liste blanche d'opérations + schémas Pydantic/stricts          |      |
|  | 5. Charge /etc/deb-slim/rules.yaml (root-owned, lecture seule)    |      |
|  | 6. Applique union immuable DEFAULT_PROTECTED_* + GNOME_CRITICAL_* |      |
|  | 7. Vérifie plan_token HMAC à usage unique pour apply/restore réel |      |
|  | 8. Verrou exclusif (/run/deb-slim/worker.lock)                    |      |
|  | 9. Exécution sûre (O_NOFOLLOW/dirfd, shell=False, noninteractive) |      |
|  | 10. Journal d'audit append-only (root:adm 0640) + journald        |      |
|  +-------+---------------+-------------------+---------------+-------+      |
|          |               |                   |               |              |
|          v               v                   v               v              |
|  /etc/deb-slim/   /var/backups/      APT / dpkg /      /home/* (nettoyage   |
|  rules.yaml       deb-slim/          journalctl /      ciblé O_NOFOLLOW)    |
|  (root:deb-slim-  (root:adm 0750)    /boot / /usr/     + /usr/share/        |
|   web 0640)       + audit JSONL      share/apps        applications         |
+-----------------------------------------------------------------------------+

  [Hors périmètre prod : console de démonstration server.ts / src/]
  - Jamais packagée dans le .deb
  - Aucun accès à /run/deb-slim/worker.sock
  - Aucune écriture sur /etc/deb-slim/rules.yaml
```

### Pourquoi `disk.scan` et `disk.top_home` passent par le worker
Sur une VM Debian 13 multi-utilisateurs, les dossiers `/home/<user>` peuvent avoir des permissions `0750` ou `0700`. Un compte `deb-slim-web` strictement non privilégié ne peut pas mesurer ces tailles directement sans recevoir `CAP_DAC_READ_SEARCH` (ce qui lui donnerait accès en lecture à tout le disque, y compris `/etc/shadow`, `~/.ssh`, etc.).  
Plutôt que d'accorder une capacité dangereuse au serveur web, la mesure agrégée (`disk.top_home`, `disk.scan`) est déléguée au worker en **lecture seule** (`followlinks=False`), limitée aux racines autorisées (`/home`, `/usr`, `/var`, `/opt` — **`/` interdit**), avec profondeur et taille de réponse bornées, sans jamais exposer le contenu des fichiers.

---

## 3. Flux de communication

### 3.1 Authentification et consultation (lecture seule)
1. L'administrateur ouvre `http://127.0.0.1:8000` et s'authentifie (voir §4.3 — jeton d'administration local ou compte autorisé, **jamais** d'accès anonyme).
2. `deb-slim-web` vérifie la session (`HttpOnly`, `SameSite=Strict`, `Path=/`), le taux de requêtes et l'en-tête/jeton CSRF par session.
3. `deb-slim-web` ouvre une connexion sur `/run/deb-slim/worker.sock` et envoie une requête JSON `v1.0` (ex. `rules.list`, `snapshots.list`, `disk.top_home`).
4. `deb-slim-worker` vérifie `SO_PEERCRED`, le framing, le schéma, `request_id`/`timestamp`, exécute l'opération en lecture seule et renvoie une réponse structurée avec timeout borné.
5. `deb-slim-web` échappe les données côté template/DOM (`escapeHtml()`) et renvoie la réponse HTTP.

### 3.2 Flux protégé en 2 phases : `dry_run` → `plan_token` → `execute`
Toute opération mutante (`apply.execute`, `restore.execute`) est **impossible directement** : elle exige un `plan_token` signé par le worker et issu d'une simulation préalable réussie.

```text
Web UI                deb-slim-web                     deb-slim-worker
  |                        |                                  |
  |-- POST /api/apply ---->| (session OK, CSRF OK, rate OK)   |
  |   {selected_ids,       |--- IPC apply.dry_run ----------->| 1. SO_PEERCRED OK
  |    dry_run: true}      |    {selected_ids}                | 2. Charge rules.yaml (root)
  |                        |                                  | 3. Filtre IDs + union protégée
  |                        |                                  | 4. Simulate APT (Remv+Purg, rc=0)
  |                        |                                  | 5. Génère plan_token HMAC
  |                        |                                  |    (TTL 10 min, 1 usage, lié à
  |                        |<-- {report, plan_token, ---------|     rules_sha256 + IDs + uid)
  |<-- Rapport dry-run ----|     expires_at, rules_sha256}    |
  |    + plan_token        |                                  |
  |                        |                                  |
  | [Modale 2 étapes :     |                                  |
  |  case irréversibilité] |                                  |
  |                        |                                  |
  |-- POST /api/apply ---->| (session OK, CSRF OK, rate OK)   |
  |   {plan_token,         |--- IPC apply.execute ----------->| 1. SO_PEERCRED OK
  |    dry_run: false,     |    {plan_token,                  | 2. Vérifie HMAC + expiration
  |    confirm: true}      |     confirm_irreversible: true}  | 3. Vérifie usage unique (consommé)
  |                        |                                  | 4. Vérifie rules_sha256 inchangé
  |                        |                                  | 5. Vérifie Debian 13 (trixie)
  |                        |                                  | 6. Verrou exclusif worker.lock
  |                        |                                  | 7. Crée snapshot atomique (bloquant)
  |                        |                                  | 8. Lance job asynchrone (job_id)
  |                        |<-- {job_id, status: "RUNNING"} --|
  |<-- 202 {job_id} -------|                                  |
  |                        |                                  |
  |-- GET /api/jobs/{id} ->|--- IPC job.status {job_id} ----->| 9. Journalise audit JSONL + fin
  |<-- {status, report} ---|<-- {status, progress, report} ---|
```

### 3.3 Gestion de `rules.yaml` (élimination du vecteur d'édition arbitraire)
Dans `L0.1`, `/api/rules/raw` permettait à tout utilisateur local de vider `protected_paths`/`protected_packages` et d'ajouter des cibles arbitraires (`/etc`, `/home/*/.bashrc`, etc.).

En `L1.1`, **option A retenue par défaut (mode strict)** :
- `/etc/deb-slim/rules.yaml` appartient à `root:deb-slim-web` en mode **`0640`** (lecture seule pour `deb-slim-web`).
- L'onglet Configuration de l'interface web devient **lecture seule** (inspection du YAML actif, empreinte SHA256, explication des protections immuables).
- Toute modification de `rules.yaml` s'effectue par un administrateur (`sudo edit` / SSH), puis est validée par le worker à chaque rechargement (`union` obligatoire avec `DEFAULT_PROTECTED_PATHS`, `DEFAULT_PROTECTED_PACKAGES` et `GNOME_CRITICAL_PACKAGES`).
- **Option B (évolution future possible en L2)** : fichier séparé `/etc/deb-slim/policy.overrides.yaml` strictement monotone — ne peut qu'**activer/désactiver des IDs existants** ou **ajouter des protections supplémentaires**, jamais ajouter un nouveau chemin supprimable ni retirer une protection par défaut.

### 3.4 Flux CLI (`sudo deb-slim`)
- Les commandes en lecture (`--version`, `status`, `rules`, `snapshots`, `scan`) et les simulations (`apply --dry-run`, `restore --dry-run`) peuvent utiliser `/run/deb-slim/worker.sock` lorsqu'il est actif (en tant que `uid=0`, accepté par `SO_PEERCRED`), afin de passer par un **point unique d'application des règles et de journalisation**.
- En contexte hors `systemd` / dépannage (`root`), le fallback local reste possible uniquement si le processus est déjà `uid=0` et passe par le même moteur métier et la même union de protections. Un utilisateur non-root sans `sudo` ne peut pas ouvrir le socket (`Permission denied`).

---

## 4. Modèle de permissions et identités

### 4.1 Comptes système et groupes dédiés

| Entité | Type | UID/GID | Membre de | Rôle |
|---|---|---|---|---|
| `deb-slim-web` | Utilisateur système (`--system`, shell `/usr/sbin/nologin`, sans home) | dynamique | `deb-slim-ipc` | Exécute `deb-slim-web.service` (FastAPI/Jinja2) |
| `deb-slim-ipc` | Groupe système | dynamique | `deb-slim-web` uniquement | Autorise la connexion au socket `/run/deb-slim/worker.sock` |
| `root` | Existant | `0` | — | Exécute `deb-slim-worker.service` et `sudo deb-slim` |
| `adm` | Groupe système Debian existant | existant | administrateurs locaux | Lecture des logs d'audit et des snapshots |

> **Règle stricte** : aucun compte utilisateur standard (ni `adm`, ni `sudo`) n'est ajouté à `deb-slim-ipc`. Le groupe `deb-slim-ipc` ne contient **que** `deb-slim-web`.

### 4.2 Matrice des permissions fichiers et répertoires

| Chemin | Propriétaire:Groupe | Mode | `deb-slim-web` | `deb-slim-worker` | Utilisateurs `/home/*` |
|---|---|---|---|---|---|
| `/usr/lib/deb-slim/` | `root:root` | `0755` / `0644` | Lecture | Lecture | Lecture |
| `/usr/share/deb-slim/{templates,static}/` | `root:root` | `0755` / `0644` | Lecture | — | Lecture |
| `/etc/deb-slim/` | `root:deb-slim-web` | `0750` | Lecture/traversée | Lecture/écriture (admin) | Aucun |
| `/etc/deb-slim/rules.yaml` | `root:deb-slim-web` | `0640` | **Lecture seule** | Lecture (validation stricte) | **Aucun** |
| `/etc/deb-slim/web-auth.secret` | `root:deb-slim-web` | `0640` | Lecture | — (ou `root:adm` pour bootstrap admin) | **Aucun** |
| `/run/deb-slim/` | `root:deb-slim-ipc` | `0750` | Traversée (`+x`) | Lecture/écriture | **Aucun** |
| `/run/deb-slim/worker.sock` | `root:deb-slim-ipc` | `0660` | Connexion (`rw`) | Serveur (`systemd`) | **Aucun** |
| `/run/deb-slim/worker.lock` | `root:root` | `0600` | Aucun | Verrou exclusif `flock` | **Aucun** |
| `/run/deb-slim-web/` | `deb-slim-web:deb-slim-web` | `0700` | Lecture/écriture (sessions/tmp) | Aucun | **Aucun** |
| `/var/backups/deb-slim/` | `root:adm` | `0750` | **Aucun** | Lecture/écriture (`0640`) | **Aucun** (sauf `adm`) |
| `/var/log/deb-slim-worker.log` | `root:adm` | `0640` | **Aucun** | Écriture (append/rotation) | **Aucun** (sauf `adm`) |
| `/var/log/deb-slim-audit.jsonl` | `root:adm` | `0640` | **Aucun** | Append-only | **Aucun** (sauf `adm`) |
| `/home/*` | Utilisateurs | Existant | **Aucun** (`ProtectHome=yes`) | Ciblé, `O_NOFOLLOW`, allowlist règles | Propre compte |

> **Correction de détail importante** : aujourd'hui `deb_slim/logger.py` utilise `/var/log/deb-slim.log` et `deb_slim/snapshot.py` retombe sur `~/.local/share/deb-slim/snapshots`. En mode service `deb-slim-worker`, tout fallback silencieux vers `~/.local/share` est **interdit** : un échec d'écriture sur `/var/backups/deb-slim` ou `/var/log/deb-slim-audit.jsonl` doit provoquer un échec explicite (`ERR_SNAPSHOT_FAILED` / refus de démarrer).

### 4.3 Authentification humaine côté `deb-slim-web` (anti-confused-deputy)
Parce que la VM est multi-utilisateurs et que le service écoute en `127.0.0.1:8000`, `deb-slim-web` **doit** authentifier la personne derrière le navigateur avant de relayer toute requête vers le worker (en particulier les simulations, scans et exécutions) :
- **Jeton d'administration local** stocké dans `/etc/deb-slim/auth.token` (généré à l'installation avec `secrets.token_urlsafe(32)`, propriétaire `root:adm`, mode `0640` — **inaccessible** aux utilisateurs ordinaires, lisible par un admin via `sudo cat /etc/deb-slim/auth.token` ou membre `adm`).
- Note de cloisonnement : `deb-slim-web` ne lit pas `auth.token` en clair si possible — idéalement il compare uniquement un **hash `scrypt`/`argon2`/SHA-256 salé** stocké dans `/etc/deb-slim/web-auth.hash` (`root:deb-slim-web 0640`), si bien que même un dump mémoire de `deb-slim-web` ne révèle pas le jeton brut (sauf interception lors d'une connexion active).
- Après validation du jeton via `POST /api/auth/login` (`hmac.compare_digest`), `deb-slim-web` émet :
  - un cookie de session **`HttpOnly; SameSite=Strict; Path=/`** (ID de session aléatoire 256 bits, stockage en mémoire avec TTL 1 h, purge automatique) ;
  - un **jeton CSRF par session** transmis dans un en-tête personnalisé (`X-CSRF-Token`) et vérifié pour toute requête mutante (`POST`/`PUT`/`PATCH`/`DELETE`), en remplacement de l'en-tête statique `X-Requested-With: deb-slim`.
- Limitation de débit par IP et par session, avec purge des buckets expirés (correction de la croissance infinie de `_rate_buckets` identifiée en `L0.1`).
- En-têtes HTTP de sécurité ajoutés sur toutes les réponses : `Content-Security-Policy` stricte (pas d'inline script arbitraire), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` sur `/api/*`.

---

## 5. Contrat du protocole IPC (`v1.0`)

### 5.1 Transport et framing binaire
- Socket : `AF_UNIX`, `SOCK_STREAM`, `/run/deb-slim/worker.sock` (`0660`, `root:deb-slim-ipc`).
- **Framing strict** : chaque message est précédé d'une longueur binaire **big-endian unsigned 32 bits (`struct.pack(">I", length)`)**, suivie exactement de `length` octets UTF-8 valides contenant un objet JSON unique.
- **Tailles maximales** :
  - Requête (`web/cli -> worker`) : **64 KiB (`65 536` octets)** max. Rejet immédiat (`ERR_PAYLOAD_TOO_LARGE`) et fermeture de connexion avant allocation mémoire si `length > 65536` ou `length == 0`.
  - Réponse (`worker -> web/cli`) : **4 MiB (`4 194 304` octets)** max. Les résultats `disk.scan` sont tronqués de façon contrôlée (`truncated: true`) avant dépassement.
- **Parsing JSON strict** :
  - rejet de `NaN`, `Infinity`, `-Infinity` (`parse_constant` levant `ValueError`) ;
  - rejet des clés dupliquées (`object_pairs_hook`) ;
  - rejet des octets nuls `\x00` dans les chaînes et des caractères de contrôle inattendus ;
  - rejet de tout champ inconnu (`extra="forbid"`).

### 5.2 Enveloppe de requête et de réponse

#### Requête
```json
{
  "schema_version": "1.0",
  "request_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "timestamp": "2026-12-24T15:00:00Z",
  "operation": "apply.dry_run",
  "params": {
    "selected_ids": ["cache-uv", "cache-pip"]
  },
  "actor": {
    "channel": "web",
    "session_ref": "sess_a1b2c3d4",
    "remote_addr": "127.0.0.1"
  }
}
```
- `schema_version` : chaîne exacte `"1.0"`.
- `request_id` : UUIDv4 unique par requête (obligatoire).
- `timestamp` : date UTC ISO-8601. Fenêtre de fraîcheur : **±60 secondes** par rapport à l'horloge du worker (`ERR_REPLAY_DETECTED` hors fenêtre).
- `actor` : **métadonnée d'audit uniquement** (longueurs bornées, caractères filtrés) — jamais utilisée pour accorder un droit supplémentaire. L'identité de confiance provient exclusivement de `SO_PEERCRED`.

#### Réponse (succès)
```json
{
  "schema_version": "1.0",
  "request_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "ok": true,
  "result": { "...": "..." },
  "error": null,
  "duration_ms": 142
}
```

#### Réponse (erreur)
```json
{
  "schema_version": "1.0",
  "request_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "ok": false,
  "result": null,
  "error": {
    "code": "ERR_INVALID_PLAN_TOKEN",
    "message": "Jeton de simulation invalide, expiré ou déjà utilisé.",
    "retryable": false
  },
  "duration_ms": 2
}
```
Aucune stack trace Python, variable d'environnement, ni contenu de fichier système sensible ne doit être renvoyé dans `error.message`.

### 5.3 Liste blanche fermée des opérations IPC

| Opération | Type | Paramètres validés (strict) | Timeout | `SO_PEERCRED` autorisé | Effets / garanties |
|---|---|---|---|---|---|
| `system.ping` | Lecture | `{}` | 5 s | `0`, `deb-slim-web` | Version, `schema_version`, `os_ok`, `busy` |
| `rules.list` | Lecture | `{}` | 15 s | `0`, `deb-slim-web` | Règles évaluées (`enabled: false`), `rules_sha256`, protections actives |
| `rules.get_raw` | Lecture | `{}` | 10 s | `0`, `deb-slim-web` | Contenu `/etc/deb-slim/rules.yaml` (lecture seule) + `sha256` |
| `meta_packages.status` | Lecture | `{}` | 15 s | `0`, `deb-slim-web` | Méta-paquets versionnés (appel unique/cache court), règles APT bloquées |
| `snapshots.list` | Lecture | `{}` | 15 s | `0`, `deb-slim-web` | Liste validée, timestamps regex, badges, `snapshot_dir` réel |
| `history.list` | Lecture | `limit: int (1..200, défaut 50)` | 10 s | `0`, `deb-slim-web` | Dernières entrées JSONL (lecture bornée par fin de fichier) |
| `disk.usage` | Lecture | `{}` | 10 s | `0`, `deb-slim-web` | `shutil.disk_usage("/")` uniquement |
| `disk.top_home` | Lecture | `limit: int (1..20, défaut 10)` | 45 s | `0`, `deb-slim-web` | Top N sous `/home/*` + statuts `PROTÉGÉ`/`NETTOYABLE`/`NEUTRE`, sans contenu |
| `disk.scan` | Lecture | `path: str` (`/home`, `/usr`, `/var`, `/opt` uniquement, **`/` interdit**), `max_depth: int (1..4)`, `prefer_ncdu: bool` | 90 s | `0`, `deb-slim-web` | Arbre borné (ex. max 5 000 nœuds), `followlinks=False`, sans exposer `/etc`, `/root`, `/proc`, `/sys`, `/dev`, `/run` |
| `apply.dry_run` | Simulation | `selected_ids: list[str]` (1..64 IDs uniques `^[a-z0-9][a-z0-9_-]{0,63}$`) | 60 s | `0`, `deb-slim-web` | Résolution exclusive depuis `/etc/deb-slim/rules.yaml` + union protégée ; retourne rapport + `plan_token` HMAC (10 min, 1 usage) |
| `restore.dry_run` | Simulation | `timestamp: str \| null` (regex stricte), `allow_expired: bool` (faux par défaut ; **`true` réservé `uid=0`**) | 60 s | `0`, `deb-slim-web` | Diff + `apt-get install --simulate` ; refuse `EXPIRED`/`INVALID_SNAPSHOT` ; retourne rapport + `plan_token` HMAC |
| `apply.execute` | Mutant (job) | `plan_token: str (<=512 car.)`, `confirm_irreversible: Literal[true]` | Job 300 s/règle | `0`, `deb-slim-web` | Verrou exclusif ; `assert_debian_trixie()` ; `rules_sha256` inchangé ; snapshot atomique bloquant ; exécution réelle `shell=False` + `O_NOFOLLOW` ; retourne `job_id` |
| `restore.execute` | Mutant (job) | `plan_token: str (<=512 car.)`, `confirm_irreversible: Literal[true]` | Job 300 s | `0`, `deb-slim-web` | Verrou exclusif ; `assert_debian_trixie()` ; re-simulation APT avant `install -y` non interactif ; retourne `job_id` |
| `job.status` | Lecture | `job_id: UUIDv4` | 10 s | `0`, `deb-slim-web` | État du job (`RUNNING`, `OK`, `PARTIAL_ERROR`, `ERROR`), progression et rapport final (TTL mémoire 1 h) |

**Opérations explicitement ABSENTES de la liste blanche** :
- aucune écriture arbitraire de `rules.yaml` (`rules.write_raw` supprimé côté IPC web) ;
- aucune commande shell libre (`exec.command`, `system.run`) ;
- aucune suppression de chemin fourni par le client (`fs.delete`) ;
- aucune manipulation APT de nom de paquet libre (`apt.remove`, `apt.install`, `apt.purge`) ;
- aucune création/suppression manuelle de fichiers `.desktop` arbitraires.

### 5.4 Délais d'expiration, concurrence et anti-rejeu
- **Timeouts socket** : lecture du préfixe 4 octets et du corps : **5 s** ; inactivité connexion : **30 s**.
- **Connexions simultanées** : plafond de **8** connexions simultanées (file d'attente courte puis rejet `ERR_RATE_LIMITED`).
- **Exécution exclusive** : un seul job mutant (`apply.execute` ou `restore.execute`) actif à la fois, protégé par `asyncio.Lock` **et** `fcntl.flock(LOCK_EX | LOCK_NB)` sur `/run/deb-slim/worker.lock` (évite aussi la course avec `sudo deb-slim` en CLI).
- **Rate limiting IPC** (défense contre une compromission de `deb-slim-web`) :
  - opérations de lecture : max `60/min` par `peer_uid` ;
  - `disk.scan` : max `6/min` par `peer_uid` ;
  - simulations : max `10/min` par `peer_uid` ;
  - exécutions mutantes : max `2/min` par `peer_uid` (et `1` en cours max).
- **Protection anti-rejeu** :
  1. `timestamp` frais (±60 s).
  2. Cache borné en mémoire des `request_id` déjà vus par `peer_uid` (TTL **5 min**, taille max **4 096** entrées ; si plein, purge des expirées puis rejet prudent si saturé).
  3. **`plan_token` à usage unique** : signé HMAC-SHA256 avec une clé éphémère de 256 bits générée en mémoire au démarrage du worker (un redémarrage du worker invalide automatiquement tous les anciens tokens). Le payload lié au token inclut :
     ```json
     {
       "jti": "uuid",
       "op": "apply.execute",
       "peer_uid": 999,
       "rules_sha256": "...",
       "payload_hash": "sha256(sorted_selected_ids | timestamp)",
       "exp": 1766589000
     }
     ```
     Le `jti` est marqué consommé atomiquement **avant** le lancement du job.

### 5.5 Codes d'erreur normalisés
| Code | Signification | Statut HTTP côté web |
|---|---|---|
| `ERR_SCHEMA_VERSION` | `schema_version` ≠ `"1.0"` | `400` / `500` |
| `ERR_INVALID_FRAME` | Longueur 0, tronquée ou UTF-8 invalide | `400` |
| `ERR_PAYLOAD_TOO_LARGE` | Taille > 64 KiB (req) ou > 4 MiB (resp) | `413` |
| `ERR_INVALID_JSON` | JSON invalide, `NaN`, clé dupliquée ou champ inconnu | `400` |
| `ERR_UNKNOWN_OPERATION` | Opération absente de la liste blanche | `400` / `403` |
| `ERR_INVALID_PARAMS` | Paramètres hors schéma/bornes ou chemin interdit | `400` / `403` |
| `ERR_UNAUTHORIZED_PEER` | `SO_PEERCRED` refusé ou opération réservée `uid=0` | `403` |
| `ERR_REPLAY_DETECTED` | `request_id` déjà vu ou `timestamp` hors fenêtre ±60 s | `409` |
| `ERR_INVALID_PLAN_TOKEN` | Token absent, falsifié, expiré, déjà utilisé ou mauvais `peer_uid` | `409` |
| `ERR_RULES_CHANGED` | `rules_sha256` a changé entre `dry_run` et `execute` | `409` |
| `ERR_OS_UNSUPPORTED` | Hôte non Debian 13 (`trixie`) | `403` |
| `ERR_SNAPSHOT_FAILED` | Snapshot préalable impossible (exécution annulée) | `500` |
| `ERR_WORKER_BUSY` | Un job mutant est déjà en cours (`worker.lock`) | `409` |
| `ERR_RATE_LIMITED` | Quota IPC dépassé | `429` |
| `ERR_EXECUTION_FAILED` | Échec système/APT pendant l'exécution | `500` (ou rapport job) |
| `ERR_TIMEOUT` | Dépassement de délai interne ou IPC | `504` |
| `ERR_INTERNAL` | Erreur interne non exposée | `500` |

### 5.6 Vérification `SO_PEERCRED` et audit
Sur chaque socket accepté :
1. Le worker appelle `sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))` → `(peer_pid, peer_uid, peer_gid)`.
2. Le worker vérifie que `peer_uid == 0` **ou** `peer_uid == web_uid` (résolu au démarrage via `pwd.getpwnam("deb-slim-web")`). Toute autre identité entraîne journalisation d'alerte + `ERR_UNAUTHORIZED_PEER` + fermeture immédiate.
3. Chaque appel (succès, refus ou erreur) écrit une ligne structurée JSONL dans `/var/log/deb-slim-audit.jsonl` contenant : `ts`, `request_id`, `peer_pid`, `peer_uid`, `peer_gid`, `actor_channel`, `actor_session_ref`, `operation`, `params_summary` (jamais de secrets), `rules_sha256`, `plan_jti`, `job_id`, `outcome`, `error_code`, `duration_ms`.

---

## 6. Sécurité `systemd` et contraintes réelles Debian 13

Les unités cibles comprennent **trois fichiers** :
1. `deb-slim-worker.socket`
2. `deb-slim-worker.service`
3. `deb-slim-web.service`

### 6.1 `deb-slim-worker.socket`
```ini
[Unit]
Description=deb-slim — Socket Unix IPC du worker privilégié
PartOf=deb-slim-worker.service

[Socket]
ListenStream=/run/deb-slim/worker.sock
SocketUser=root
SocketGroup=deb-slim-ipc
SocketMode=0660
DirectoryMode=0750
RemoveOnStop=true
Backlog=8

[Install]
WantedBy=sockets.target
```
*Note* : avec `DirectoryMode=0750` et `SocketGroup=deb-slim-ipc`, vérifier sur Debian 13 (`systemd 257`) que le répertoire parent `/run/deb-slim` est bien créé en `root:deb-slim-ipc` (ou le déclarer via `RuntimeDirectory=deb-slim` + `RuntimeDirectoryMode=0750` + `tmpfiles.d` `/usr/lib/tmpfiles.d/deb-slim.conf` : `d /run/deb-slim 0750 root deb-slim-ipc -`). Déclarer **`tmpfiles.d`** garantit un propriétaire de dossier déterministe même avant la première activation du socket.

### 6.2 `deb-slim-web.service` (durcissement fort — aucun besoin root)
```ini
[Unit]
Description=deb-slim — Interface web non privilégiée (FastAPI)
After=network.target deb-slim-worker.socket
Wants=deb-slim-worker.socket
ConditionPathExists=/etc/deb-slim/rules.yaml

[Service]
Type=simple
User=deb-slim-web
Group=deb-slim-ipc
SupplementaryGroups=
WorkingDirectory=/usr/lib/deb-slim
Environment=PYTHONPATH=/usr/lib/deb-slim
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=DEB_SLIM_WORKER_SOCKET=/run/deb-slim/worker.sock
ExecStart=/usr/bin/python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log
Restart=on-failure
RestartSec=5
RuntimeDirectory=deb-slim-web
RuntimeDirectoryMode=0700
UMask=0077

# Isolation et privilèges minimaux
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictNamespaces=yes

# Système de fichiers
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateUsers=yes
ProtectProc=invisible
ProcSubset=pid
ReadOnlyPaths=/etc/deb-slim /usr/lib/deb-slim /usr/share/deb-slim
InaccessiblePaths=/var/backups/deb-slim /var/log/deb-slim-audit.jsonl /root /boot /etc/shadow /etc/ssh

# Noyau et réseau
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET
IPAddressDeny=any
IPAddressAllow=localhost
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @reboot @swap @debug @module @raw-io

# Ressources
MemoryMax=512M
TasksMax=64
LimitNOFILE=1024

# Logs gérés par journald (pas d'écriture dans /var/log)
StandardOutput=journal
StandardError=journal
SyslogIdentifier=deb-slim-web

[Install]
WantedBy=multi-user.target
```
*Points à valider sur Debian 13* : `IPAddressAllow=localhost` + `AF_INET` (ajouter `AF_INET6` uniquement si `localhost` résout en `::1`), `PrivateUsers=yes` (compatibilité accès socket `/run/deb-slim/worker.sock` — à tester ; retirer `PrivateUsers=yes` uniquement si `SO_PEERCRED` mappe mal l'UID dans le namespace utilisateur !), `MemoryDenyWriteExecute=yes` (tester avec `pydantic-core` / Python 3.13 avant activation).

### 6.3 `deb-slim-worker.service` (durcissement réaliste sans casser APT/dpkg/noyaux)
Un worker qui appelle `apt-get remove/purge/install`, `dpkg`, `update-initramfs`, `update-grub`, `journalctl --vacuum-time`, `update-desktop-database` et nettoie `/home/*/.cache` **ne peut pas** être enfermé avec `ProtectSystem=strict` ni `CapabilityBoundingSet=` vide. Un durcissement irréaliste bloquerait l'outil ou forcerait des contournements ultérieurs.

```ini
[Unit]
Description=deb-slim — Worker privilégié IPC (opérations prédéfinies)
Requires=deb-slim-worker.socket
After=local-fs.target deb-slim-worker.socket
ConditionPathExists=/etc/deb-slim/rules.yaml

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/usr/lib/deb-slim
Environment=PYTHONPATH=/usr/lib/deb-slim
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=LC_ALL=C
Environment=DEBIAN_FRONTEND=noninteractive
ExecStart=/usr/bin/python3 -m deb_slim.worker
Restart=on-failure
RestartSec=3
RuntimeDirectory=deb-slim
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
UMask=0022

# Isolation compatible avec APT/dpkg/grub/journalctl
PrivateTmp=yes
PrivateNetwork=no
ProtectHome=no
ProtectSystem=no
PrivateDevices=no
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectClock=yes
LockPersonality=yes
RestrictRealtime=yes

# Réseau : AF_UNIX (IPC), AF_INET/AF_INET6 (apt-get install restore/replace_with),
# AF_NETLINK (requêtes système/udev/apt)
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

# Capacités : garder uniquement ce dont APT/dpkg/nettoyage ont réellement besoin
# (à affiner expérimentalement sur Debian 13 avant de retirer davantage)
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID CAP_KILL CAP_SETGID CAP_SETUID CAP_SYS_CHROOT CAP_SYS_PTRACE CAP_SYS_ADMIN
# Note : CAP_SYS_ADMIN peut être nécessaire pour certains scripts postinst/mount/initramfs
#        ou chroot ; valider son retrait possible sur Debian 13.
# NoNewPrivileges=no et RestrictSUIDSGID=no requis si dpkg dépaquette/exécute
# des helpers setuid/setgid ou scripts mainteneur pendant restore/install.
NoNewPrivileges=no
RestrictSUIDSGID=no

SystemCallArchitectures=native
MemoryMax=1G
TasksMax=256
LimitNOFILE=4096

# Logs : journald (audit JSONL géré atomiquement par le worker dans /var/log/deb-slim-audit.jsonl)
StandardOutput=journal
StandardError=journal
SyslogIdentifier=deb-slim-worker

[Install]
WantedBy=multi-user.target
```

### 6.4 Justification pragmatique des restrictions du worker

| Directive | `deb-slim-web` | `deb-slim-worker` | Raison technique (sans bloquer les fonctions) |
|---|---|---|---|
| `User=` | `deb-slim-web` | `root` | Le web n'a aucun besoin root ; APT/dpkg/noyaux/multi-home exigent `root`. |
| `ProtectSystem=` | `strict` | `no` | `apt-get`, `dpkg`, `update-desktop-database` (`/usr/share/applications`) et purge noyau (`/boot`, `/lib/modules`) doivent écrire dans `/usr`, `/etc`, `/var`, `/boot`. |
| `ProtectHome=` | `yes` | `no` | Le nettoyage cible `/home/*/.cache/*` et doublons `/home/*/{Downloads,Téléchargements}`. La protection est assurée en code (`O_NOFOLLOW` + union immuable). |
| `PrivateTmp=` | `yes` | `yes` | Empêche les courses de liens symboliques dans `/tmp` partagé (et `ncdu` / `apt` fonctionnent avec un `/tmp` privé). |
| `PrivateDevices=` | `yes` | `no` | `update-initramfs` / `update-grub` lors de la purge des anciens noyaux inspectent les périphériques bloc (`/dev/*`). |
| `RestrictSUIDSGID=` | `yes` | `no` | `dpkg` peut installer des paquets contenant des binaires setuid/setgid lors d'une restauration (`restore.execute`). |
| `UMask=` | `0077` | `0022` | Les fichiers `.desktop` et paquets restaurés doivent conserver des modes lisibles (`0644`/`0755`) ; le worker force explicitement `0640` sur les snapshots et logs d'audit. |
| `NoNewPrivileges=` | `yes` | `no` (à tester) | À évaluer expérimentalement sur Debian 13 avec tous les scripts mainteneur (`apt-get install locales`, purge noyau) ; activer seulement si aucun script n'échoue. |
| `PrivateUsers=` | `yes` (à tester) | `no` | Vérifier sur Debian 13 que `SO_PEERCRED` transmet bien l'UID réel `deb-slim-web` (sinon désactiver sur le web). |
| `ReadWritePaths=` | `/run/deb-slim-web` (via `RuntimeDirectory`) | Système requis | Aucun chemin système inscriptible côté web. |

### 6.5 Renforcement contre les liens symboliques et courses TOCTOU (`/home/*`)
La séparation `web`/`worker` **ne supprime pas** le risque TOCTOU lorsqu'un worker `root` supprime des fichiers appartenant à des utilisateurs sous `/home/*` (un utilisateur malveillant peut remplacer `.cache/uv` par un lien symbolique vers `/home/bob/.ssh` ou `/etc` entre la vérification et `shutil.rmtree`).

Mesures obligatoires dans l'implémentation `L1.2` du worker :
1. **Résolution de chemin composante par composante avec descripteurs (`dirfd`)** : ouverture de `/home`, puis `<user>`, puis chaque segment avec `os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)`.
2. **Interdiction stricte des liens symboliques** : ne jamais suivre un symlink ni en répertoire racine de cible, ni en intermédiaire ; `unlink(..., dir_fd=...)` / `rmdir(..., dir_fd=...)` directement sur le descripteur vérifié.
3. **Vérification de frontière de montage (`st_dev`)** : refuser de descendre dans un sous-répertoire si `st_dev` diffère de celui du parent `/home/<user>` (empêche de traverser un bind-mount).
4. **Validation canonique et union immuable** : chaque cible est vérifiée contre `DEFAULT_PROTECTED_PATHS ∪ rules.yaml.protected_paths` **avant** descente et **sur le chemin réel résolu**.
5. **Rejet de `/` dans `disk.scan`** : seules les racines `/home`, `/usr`, `/var`, `/opt` sont acceptées, en excluant tout lien symbolique et sans jamais exposer `/etc`, `/root`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`.

---

## 7. Menaces et mesures de protection

| # | Menace | Vecteur | Mesure de protection `L1.1` | Résidu / limite assumée |
|---|---|---|---|---|
| T1 | Élévation de privilèges locale (`user -> root`) via HTTP | Requête `curl http://127.0.0.1:8000/api/apply` par un compte standard | AuthN web par jeton admin (`web-auth.hash`, `HttpOnly; SameSite=Strict`, CSRF par session) + séparation `deb-slim-web` non root | Un admin possédant `auth.token` ou `sudo` a légitimement accès |
| T2 | Compromission RCE/SSRF de `deb-slim-web` | Faille FastAPI / Jinja2 / dépendance Python | Web sans root ni droits d'écriture ; worker derrière liste blanche IPC stricte, validation de schéma, `plan_token` HMAC, **aucune** commande/chemin/YAML libre | Un `deb-slim-web` compromis peut encore déclencher une règle *autorisée* dans `rules.yaml` (atténué par rate-limit IPC, snapshots bloquants, protections immuables et audit) |
| T3 | Abus du socket Unix par un autre utilisateur local | Connexion directe à `/run/deb-slim/worker.sock` | Dossier `/run/deb-slim` `0750 root:deb-slim-ipc`, socket `0660`, contrôle noyau `SO_PEERCRED` (`uid == 0` ou `uid == deb-slim-web`) | Un compte déjà `root` contrôle déjà la machine |
| T4 | Contournement des garde-fous via `rules.yaml` | Modification de `protected_paths` / `protected_packages` via UI | `rules.yaml` en lecture seule pour le web (`0640 root:deb-slim-web`) ; `rules.write_raw` absent de l'IPC ; union immuable en code côté worker | Un `root` local éditant directement `rules.yaml` reste borné par l'union immuable en code |
| T5 | Injection de commandes / arguments APT | ID de règle ou nom de paquet malveillant | Zéro `shell=True` ; IDs résolus uniquement depuis `/etc/deb-slim/rules.yaml` ; `--` / validation stricte regex des noms de paquets et timestamps | Failles éventuelles dans `apt-get`/`dpkg` lui-même (couvertes par les mises à jour Debian) |
| T6 | Attaque par rejeu / saut de simulation | Rejeu d'un `apply.execute` ou appel sans `dry_run` | `timestamp` ±60 s + cache `request_id` (TTL 5 min) + `plan_token` HMAC à usage unique lié à `rules_sha256` et `peer_uid` | — |
| T7 | Course TOCTOU / symlink sous `/home/*` | Utilisateur local remplaçant `.cache/uv` par un symlink vers `~/.ssh` ou `/etc` | Suppression par `dirfd` + `O_NOFOLLOW` + vérification `st_dev` + exclusion de tout symlink | Les opérations APT officielles suivent la politique Debian `dpkg` |
| T8 | Déni de service (DoS) IPC / mémoire / CPU | Frames géantes, JSON imbriqués/malformés, scans massifs, requêtes parallèles | Limite 64 KiB (req) / 4 MiB (resp), timeouts 5–90 s, max 8 connexions, `flock` exclusif, rate limit par opération, plafond de nœuds `disk.scan` | Un `deb-slim-web` compromis peut saturer ses propres quotas (`ERR_RATE_LIMITED`) sans corrompre le système |
| T9 | Fuite d'informations sensibles (`/etc`, `/root`, logs) | `disk.scan` sur `/` ou lecture directe des snapshots/logs | `/` retiré de `disk.scan`, `InaccessiblePaths` sur `deb-slim-web`, snapshots `0750 root:adm`, audit `0640 root:adm` | Les tailles/noms sous `/home/*` sont visibles aux administrateurs authentifiés |
| T10 | Falsification ou effacement des traces d'audit | Processus web compromis réécrivant l'historique | Logs d'audit écrits **exclusivement** par le worker (`root:adm 0640`) + `journald` ; web sans aucun droit dessus | — |
| T11 | Confused deputy (utilisateur web non identifié) | Confusion entre `SO_PEERCRED` (`deb-slim-web`) et l'humain | `SO_PEERCRED` prouve le canal ; session web authentifiée prouve l'opérateur ; `actor` journalisé séparément dans l'audit | — |
| T12 | Régression par console de démo (`server.ts`) | Confusion entre démo et prod | Séparation stricte : `server.ts` exclu du `.deb`, sans accès socket ni `/etc/deb-slim/rules.yaml` | À sécuriser indépendamment en L2 |

---

## 8. Stratégie de migration progressive et réversible

La transition de `deb-slim.service` (monolithique `root`) vers `deb-slim-web` + `deb-slim-worker` s'effectue en **4 paliers vérifiables** :

### Palier L1.2 — Socle IPC et protections immuables (sans bascule systemd)
- Créer `deb_slim/ipc_protocol.py` (framing 4 octets, JSON strict, schémas v1.0, codes d'erreur, `plan_token` HMAC, cache anti-rejeu) et `deb_slim/worker.py` (boucle serveur `AF_UNIX`, `SO_PEERCRED`, verrou `worker.lock`, audit JSONL, gestionnaire de jobs).
- Rendre immuable l'union `DEFAULT_PROTECTED_PATHS` / `DEFAULT_PROTECTED_PACKAGES` / `GNOME_CRITICAL_PACKAGES` dans `rules_engine.py`, `executor.py` et `restore.py`.
- Implémenter la suppression sécurisée `O_NOFOLLOW` / `dirfd` / `st_dev` dans `executor.py` et retirer `/` de `validate_scan_path()` + `disk.scan`.
- Désactiver tout fallback vers `~/.local/share` lorsque le worker s'exécute en mode service (`--strict-paths`).
- **Critère de sortie** : tests unitaires complets IPC + `SO_PEERCRED` + `plan_token` + TOCTOU/symlink verts.

### Palier L1.3 — Authentification web et client IPC (`deb-slim-web`)
- Introduire l'authentification locale (`POST /api/auth/login`, `/api/auth/logout`, `/api/auth/status`, hash dans `/etc/deb-slim/web-auth.hash`, cookie `HttpOnly; SameSite=Strict`, CSRF par session, en-têtes CSP/nosniff/DENY, purge `_rate_buckets`).
- Créer `deb_slim/ipc_client.py` et remplacer dans `app/main.py` tous les appels directs à `executor`, `restore`, `snapshot`, `disk_scanner` et `atomic_write_rules` par des appels IPC typés.
- Passer l'onglet Configuration (`templates/index.html`, `static/app.js`) en lecture seule avec explication claire (`sudo` requis pour modifier `/etc/deb-slim/rules.yaml`), et mettre à jour la modale 2 étapes pour transporter `plan_token` + interrogation de `/api/jobs/{id}`.
- **Critère de sortie** : `app/main.py` n'importe plus `executor`, `restore`, ni `snapshot` ; aucune route HTTP anonyme ne renvoie de données système ni ne déclenche d'opération.

### Palier L1.4 — Packaging `.deb`, unités `systemd` et migration à la mise à jour
- Ajouter `deb-slim-worker.socket`, `deb-slim-worker.service`, `deb-slim-web.service` et `/usr/lib/tmpfiles.d/deb-slim.conf`.
- Mettre à jour `DEBIAN/postinst` :
  - création idempotente du groupe `deb-slim-ipc` et de l'utilisateur système `deb-slim-web` (`adduser --system --no-create-home --ingroup deb-slim-ipc deb-slim-web`) ;
  - création de `/etc/deb-slim/auth.token` (`root:adm 0640`) + `/etc/deb-slim/web-auth.hash` (`root:deb-slim-web 0640`) si absents (préservés à la mise à jour) ;
  - permissions `/etc/deb-slim` (`root:deb-slim-web 0750`), `rules.yaml` (`root:deb-slim-web 0640`), `/var/backups/deb-slim` (`root:adm 0750`), `/var/log/deb-slim-audit.jsonl` (`root:adm 0640`) ;
  - désactivation propre de l'ancien `deb-slim.service` monolithique (`systemctl disable --now deb-slim.service`) puis activation de `deb-slim-worker.socket` et `deb-slim-web.service` (le worker démarre à la demande via socket activation).
- Ajouter `DEBIAN/prerm` (arrêt/désactivation propres des 3 unités et de l'ancien `deb-slim.service`) et `DEBIAN/postrm` (`daemon-reload`, nettoyage `/run/deb-slim` ; suppression de l'utilisateur `deb-slim-web` et des logs/snapshots uniquement sur `purge` si souhaité/confirmé).
- **Plan de rollback** : tant que la version `1.1.0` est conservée en paquet de secours, la réinstallation de `deb-slim_1.1.0_amd64.deb` après `systemctl disable --now deb-slim-web.service deb-slim-worker.socket deb-slim-worker.service` restaure l'ancien fonctionnement (documenté dans le changelog de migration `2.0`).

### Palier L1.5 — Validation et réglage fin sur VM Debian 13 (`trixie`)
- Exécuter `systemd-analyze security deb-slim-web.service deb-slim-worker.service` et documenter le score et chaque exemption conservée.
- Tester en conditions réelles `apt-get remove/install` (`locales-all -> locales`), purge noyau (`update-initramfs`, `update-grub`), `journalctl --vacuum-time=7d`, `update-desktop-database`, création de snapshot et `restore`.
- Ajuster expérimentalement `PrivateUsers=yes` (web), `MemoryDenyWriteExecute=yes` (web), `NoNewPrivileges=` et `CapabilityBoundingSet=` (worker) sans dégrader les fonctionnalités.

---

## 9. Plan des tests de sécurité prévus

### 9.1 Protocole IPC et validation stricte (unitaires)
- Rejet des trames de longueur `0`, tronquées, > 64 KiB (requête) et troncature/erreur > 4 MiB (réponse).
- Rejet des payloads non UTF-8, contenant `\x00`, `NaN`/`Infinity`, clés JSON dupliquées, champs inconnus ou `schema_version != "1.0"`.
- Rejet de toute opération hors liste blanche (`rules.write_raw`, `exec.command`, `fs.delete`, `apt.remove`).
- Rejet des IDs de règles invalides, des timestamps malformés/traversal et des `selected_ids` dépassant 64 entrées.
- Vérification qu'aucune stack trace ni secret n'apparaît dans `error.message`.

### 9.2 Authentification `SO_PEERCRED`, anti-rejeu et `plan_token`
- Refus (`ERR_UNAUTHORIZED_PEER`) pour un `peer_uid` autre que `0` ou `deb-slim-web`.
- Refus d'un `restore.dry_run` avec `allow_expired=true` provenant de `deb-slim-web` (réservé `uid=0`).
- Rejet d'un `request_id` déjà traité (`ERR_REPLAY_DETECTED`) et d'un `timestamp` hors fenêtre ±60 s.
- Rejet d'un `apply.execute` / `restore.execute` sans `plan_token`, avec signature falsifiée, token expiré, token déjà consommé, token émis pour un autre `peer_uid`, ou après modification de `rules.yaml` (`ERR_RULES_CHANGED`).
- Vérification que `confirm_irreversible: false` est rejeté.

### 9.3 Invariants et frontières de privilèges
- Un `rules.yaml` altéré (sans `gnome-shell`, `libc6` ou `/home/*/.ssh/**`) reste bloqué grâce à l'union immuable codée en dur.
- Un `deb-slim-web` réel ne peut pas ouvrir en écriture `/etc/deb-slim/rules.yaml`, `/var/backups/deb-slim`, `/var/log/deb-slim-audit.jsonl`, ni lire `/etc/shadow`, `/root` ou `/home`.
- Un utilisateur local standard ne peut pas ouvrir `/run/deb-slim/worker.sock` (`EACCES`).
- Un appel HTTP sans session authentifiée reçoit `401`, et un appel avec session mais sans `X-CSRF-Token` reçoit `403` (l'ancien en-tête statique `X-Requested-With: deb-slim` ne suffit plus).
- Vérification des en-têtes HTTP de sécurité (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`).

### 9.4 TOCTOU, liens symboliques et scan disque
- Remplacement simulé d'une cible `.cache/uv` par un symlink vers un répertoire sensible : aucune suppression hors cible, erreur/blocage explicite journalisé.
- Test de traversée `dirfd` + `O_NOFOLLOW` sur symlink intermédiaire, symlink final et changement simulé de `st_dev` (mount boundary).
- Refus de `disk.scan` sur `/`, `/etc`, `/root`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`, chemins relatifs, `..` et symlinks sortant de `/home`, `/usr`, `/var`, `/opt`.
- Vérification de la troncature propre (`truncated: true`) lorsque l'arbre dépasse le plafond de nœuds.

### 9.5 Concurrence, résilience et intégration Debian 13
- Deux `apply.execute` simultanés : le second retourne `ERR_WORKER_BUSY` (verrou `worker.lock` partagé entre worker et CLI).
- Simulation de client lent (inactivité > 30 s, frame partielle > 5 s) : connexion fermée sans bloquer les autres clients.
- Dépassement du rate limit IPC et HTTP : `ERR_RATE_LIMITED` / `HTTP 429` + purge mémoire des buckets expirés.
- Échec d'écriture sur `/var/backups/deb-slim` ou `/var/log/deb-slim-audit.jsonl` : refus strict d'exécuter (`ERR_SNAPSHOT_FAILED`), aucun fallback vers `~/.local/share`.
- Validation VM Debian 13 (`trixie`) : `systemd-analyze security`, exécution réelle `apply`/`restore`/purge noyau/`journalctl`, audit JSONL complet, désinstallation (`dpkg -r`) et purge (`dpkg -P`) via `prerm`/`postrm`.
