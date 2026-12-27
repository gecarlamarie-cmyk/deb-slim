# Protocole IPC v1.0 — `deb-slim-worker` (L1.2)

Ce document décrit le contrat IPC implémenté en L1.2 entre `deb-slim-web` / CLI (non privilégiés) et `deb-slim-worker` (privilégié `root`), conformément à l'architecture définie dans `docs/architecture/L1_1_SECURITY_DESIGN.md`.

## 1. Transport et permissions

- **Transport** : socket Unix `AF_UNIX` / `SOCK_STREAM` uniquement (aucun port HTTP/TCP).
- **Chemin par défaut** : `/run/deb-slim/worker.sock` (activé par `deb-slim-worker.socket` via `LISTEN_PID` / `LISTEN_FDS=1`).
- **Répertoire** : `/run/deb-slim` en `0750 root:deb-slim-ipc` (`packaging/tmpfiles.d/deb-slim.conf`).
- **Socket** : `0660 root:deb-slim-ipc`. En mode autonome (hors systemd), le worker refuse de remplacer un lien symbolique ou un fichier non-socket.
- **Verrou exclusif** : `/run/deb-slim/worker.lock` (`O_NOFOLLOW`, `0600`, `flock(LOCK_EX | LOCK_NB)` + `threading.Lock`).
- **Authentification client** : identité noyau vérifiée via `SO_PEERCRED` (`pid`, `uid`, `gid`). Par défaut, seuls `root` (`uid=0`) et l'utilisateur système `deb-slim-web` (s'il existe) sont autorisés (*fail-closed*).

## 2. Framing et limites

- Chaque connexion transporte **une requête** et **une réponse**.
- **Format de trame** : préfixe binaire `uint32` big-endian (longueur du corps UTF-8 en octets) suivi du payload JSON strict.
- **Règles JSON strictes** :
  - encodage UTF-8 strict ;
  - objet JSON racine obligatoire ;
  - `NaN`, `Infinity`, `-Infinity` interdits ;
  - clés dupliquées interdites ;
  - octets nuls (`\x00`) interdits.
- **Limites actives** :
  - taille maximale de requête : `64 KiB` (`65 536` octets) ;
  - taille maximale de réponse : `4 MiB` (`4 194 304` octets) ;
  - délai maximal par trame : `5 s` (inactivité : `30 s`) ;
  - connexions simultanées maximales : `8` ;
  - nœuds retournés par `disk.scan` : `5 000` (`truncated: true` si dépassé) ;
  - fenêtre de fraîcheur `timestamp` : `±60 s` ;
  - cache anti-rejeu `(peer_uid, request_id)` : TTL `300 s`, max `4 096` entrées ;
  - quotas glissants par `(peer_uid, catégorie)` sur 60 s : `read: 60`, `scan: 6`, `simulate: 10`, `execute: 2`.

## 3. Enveloppe de requête et réponse

### Requête

```json
{
  "schema_version": "1.0",
  "request_id": "<UUIDv4>",
  "timestamp": "2026-12-24T12:00:00+00:00",
  "operation": "system.ping",
  "params": {},
  "actor": {
    "channel": "web",
    "session_ref": "<identifiant opaque>",
    "remote_addr": "127.0.0.1"
  }
}
```

Tout champ racine ou paramètre non déclaré dans le schéma provoque un rejet (`ERR_INVALID_JSON` ou `ERR_INVALID_PARAMS`). Le bloc `actor` sert uniquement à la corrélation d'audit et ne confère **aucune autorisation**.

### Réponse

```json
{
  "schema_version": "1.0",
  "request_id": "<UUIDv4 ou null>",
  "ok": true,
  "result": {},
  "error": null,
  "duration_ms": 12
}
```

En cas d'erreur, `ok: false`, `result: null` et `error: {"code": "ERR_...", "message": "...", "retryable": false}`.

## 4. Liste blanche fermée des 14 opérations

### Lecture

| Opération | Paramètres stricts | Notes |
|---|---|---|
| `system.ping` | `{}` | Version, `schema_version`, état OS Trixie, `busy` |
| `rules.list` | `{}` | Règles + union immuable des protections + `rules_sha256` |
| `rules.get_raw` | `{}` | Contenu YAML en **lecture seule** (`read_only: true`) |
| `meta_packages.status` | `{}` | Méta-paquets GNOME installés et règles bloquées |
| `snapshots.list` | `{}` | Snapshots `dpkg` disponibles |
| `history.list` | `limit` (`1..200`, défaut `50`) | Entrées récentes JSONL |
| `disk.usage` | `{}` | Occupation disque de `/` |
| `disk.top_home` | `limit` (`1..20`, défaut `10`) | Sous-dossiers volumineux de `/home` |
| `disk.scan` | `path` (`/home`, `/usr`, `/var`, `/opt` uniquement), `max_depth` (`1..4`), `prefer_ncdu` (`bool`) | `/` et traversal `..` / symlinks sortants interdits |
| `job.status` | `job_id` (UUIDv4) | Restreint au `peer_uid` propriétaire (ou `uid=0`) |

### Simulation (émet un `plan_token`)

| Opération | Paramètres stricts | Notes |
|---|---|---|
| `apply.dry_run` | `selected_ids` (`1..64` IDs `[a-z0-9][a-z0-9_-]{0,63}`) | Retourne le rapport et un `plan_token` à usage unique |
| `restore.dry_run` | `timestamp` (`YYYY-MM-DD_HHMMSS[_N]` ou `null`), `allow_expired` (`bool`) | `allow_expired: true` strictement réservé à `uid=0` |

### Mutations (verrou exclusif + `plan_token` + confirmation)

| Opération | Paramètres stricts | Notes |
|---|---|---|
| `apply.execute` | `plan_token` (HMAC), `confirm_irreversible: true` | Exige Debian 13 Trixie, verrou acquis avant consommation du jeton, `rules_sha256` inchangé |
| `restore.execute` | `plan_token` (HMAC), `confirm_irreversible: true` | Exige Debian 13 Trixie, `allow_expired` revérifié pour `uid=0`, `rules_sha256` inchangé |

Aucune opération d'écriture `rules.yaml`, d'exécution de commande shell, de suppression arbitraire ou de gestion de paquets hors règles n'est exposée.

## 5. Cycle de vie du `plan_token`

1. Généré uniquement après un `apply.dry_run` ou `restore.dry_run` réussi (`DRY_RUN_OK`).
2. Signé en HMAC-SHA256 avec une clé aléatoire en mémoire régénérée à chaque démarrage du worker (TTL `600 s`).
3. Lié à : `op`, `peer_uid`, `rules_sha256`, `payload_hash` des paramètres simulés et identifiant unique `jti`.
4. Le verrou exclusif est acquis **avant** `verify_and_consume()` afin qu'un `ERR_WORKER_BUSY` ne consomme jamais inutilement un jeton valide.
5. Une fois consommé, le `jti` est enregistré en mémoire et toute réutilisation retourne `ERR_INVALID_PLAN_TOKEN`.
6. Les protections codées en dur (`DEFAULT_PROTECTED_PATHS`, `DEFAULT_PROTECTED_PACKAGES`, `GNOME_CRITICAL_PACKAGES`) sont fusionnées de façon immuable côté worker avant chaque appel à `run_rules()`.

## 6. Codes d'erreur stables

| Code | Signification |
|---|---|
| `ERR_SCHEMA_VERSION` | `schema_version` différent de `"1.0"` |
| `ERR_INVALID_FRAME` | Trame nulle, tronquée, UTF-8 invalide ou erreur socket |
| `ERR_PAYLOAD_TOO_LARGE` | Dépassement `64 KiB` (requête) ou `4 MiB` (réponse) |
| `ERR_INVALID_JSON` | JSON invalide, `NaN`/`Infinity`, clé dupliquée, champ inconnu ou `\x00` |
| `ERR_UNKNOWN_OPERATION` | Opération absente de la liste blanche |
| `ERR_INVALID_PARAMS` | Paramètres hors schéma, chemin interdit ou `confirm_irreversible != true` |
| `ERR_UNAUTHORIZED_PEER` | UID noyau non autorisé, accès `job.status` tiers ou `allow_expired` non-root |
| `ERR_REPLAY_DETECTED` | Horodatage hors `±60 s` ou `(peer_uid, request_id)` déjà vu |
| `ERR_INVALID_PLAN_TOKEN` | Jeton absent, altéré, expiré, réutilisé ou mal scopé |
| `ERR_RULES_CHANGED` | `rules.yaml` modifié entre la simulation et l'exécution |
| `ERR_OS_UNSUPPORTED` | Exécution réelle refusée hors Debian 13 (trixie) |
| `ERR_SNAPSHOT_FAILED` | Échec du snapshot préalable signalé par `executor.py` |
| `ERR_WORKER_BUSY` | Verrou exclusif déjà détenu |
| `ERR_RATE_LIMITED` | Quota par catégorie, cache anti-rejeu ou connexions simultanées saturés |
| `ERR_EXECUTION_FAILED` | Échec d'une opération métier d'exécution ou restauration |
| `ERR_TIMEOUT` | Dépassement du délai de lecture/écriture socket |
| `ERR_INTERNAL` | Erreur interne assainie (aucune trace ni détail sensible exposé) |

## 7. Journalisation d'audit

- Fichier par défaut : `/var/log/deb-slim-audit.jsonl` (ouvert avec `O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW`, mode `0640`).
- Champs enregistrés : `ts`, `request_id`, `peer_pid`, `peer_uid`, `peer_gid`, `actor_channel`, `actor_session_ref`, `actor_remote_addr`, `operation`, `params_summary`, `rules_sha256`, `plan_jti`, `job_id`, `outcome`, `error_code`, `duration_ms`.
- Aucun `plan_token` brut ni contenu YAML n'est journalisé.
- Tous les refus (`DENIED`, `REJECTED`, `ERROR`) et fins de jobs asynchrones (`*.done`) sont tracés.

## 8. Unités systemd fournies (prêtes pour L1.4)

- `deb-slim/packaging/deb-slim-worker.socket` : activation socket `0660 root:deb-slim-ipc`.
- `deb-slim/packaging/deb-slim-worker.service` : service `root` durci avec capacités compatibles `apt`/`dpkg`/`update-grub`/`initramfs`.
- `deb-slim/packaging/deb-slim-web.service` : service `deb-slim-web` sans privilège (`ProtectSystem=strict`, `ProtectHome=yes`, `IPAddressAllow=localhost`, `InaccessiblePaths` sur les données privilégiées). Point à valider sur Debian 13 : compatibilité de `PrivateUsers=yes` avec l'UID transmis via `SO_PEERCRED`.
- `deb-slim/packaging/tmpfiles.d/deb-slim.conf` : création de `/run/deb-slim` (`0750 root deb-slim-ipc`).

## 9. Périmètre non migré en L1.2

Conformément aux contraintes de la phase L1.2 :
- `deb-slim/app/main.py`, `deb-slim/deb_slim/cli.py`, `deb-slim/deb_slim/executor.py`, `deb-slim/rules/rules.yaml`, `deb-slim/packaging/deb-slim.service`, `deb-slim/packaging/DEBIAN/postinst` et `deb-slim/packaging/build_deb.sh` n'ont pas été modifiés.
- La bascule de `app/main.py` vers `DebSlimIPCClient` relève de L1.3.
- L'installation des nouvelles unités systemd, du compte `deb-slim-web` et du groupe `deb-slim-ipc` dans le paquet `.deb` relève de L1.4.
- Les vérifications réelles systemd (`PrivateUsers=yes` / `SO_PEERCRED` / capacités `dpkg`/`grub`) restent à valider sur une VM Debian 13 (trixie).

## 10. Résultats des vérifications L1.2

- **Suite Python complète** : `Ran 129 tests in 14.501s — OK (skipped=2)` (104 tests existants + 25 nouveaux tests IPC/worker).
  - Commande : `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=deb-slim python3 -B -m unittest discover -s deb-slim/tests -v`.
  - Scénarios couverts : framing binaire (trame nulle, tronquée, trop grande), JSON strict (`NaN`/`Infinity`, clés dupliquées, `\x00`, UTF-8 invalide), versions de schéma, fraîcheur d'horodatage, anti-rejeu, liste blanche d'opérations, refus de `/` et d'évasion par lien symbolique dans `disk.scan`, protections immuables, cycle de vie `plan_token` (altération, expiration, réutilisation, `rules.yaml` modifié, non-consommation sur `ERR_WORKER_BUSY`), authentification `SO_PEERCRED`, `allow_expired` réservé à `uid=0`, isolation `job.status`, quotas par catégorie, erreurs internes assainies et hygiène du journal d'audit.
- **Vérification syntaxique et isolation client** : `AST OK` sur les 32 fichiers Python de `deb-slim/` ; `ipc_client.py` n'importe ni `executor`, ni `restore`, ni `snapshot`.
- **Limitation d'environnement** : `systemd-analyze` n'est pas installé dans ce conteneur Debian 12 ; la validation finale des unités systemd et de `PrivateUsers=yes` avec `SO_PEERCRED` reste à effectuer sur une VM Debian 13 (trixie).

