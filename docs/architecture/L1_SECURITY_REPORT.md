# Rapport de sécurité — `deb-slim` L1 (L1.1 → L1.3)

- **Date** : 2026-12-24
- **Périmètre** : Séparation `deb-slim-web` / `deb-slim-worker`, protocole IPC v1.0, authentification locale web, migration de toutes les routes FastAPI, durcissement packaging/systemd.

## 1. Synthèse de la séparation de privilèges

| Couche | Avant L1 | Après L1.3 |
|---|---|---|
| Processus web (`deb-slim-web`) | `root` monolithique | Compte système non privilégié `deb-slim-web` (`nologin`, sans home, sans capacités) |
| Accès réseau | `127.0.0.1:8000` anonyme | `127.0.0.1:8000` authentifié + `IPAddressDeny=any` / `IPAddressAllow=localhost` |
| Opérations privilégiées | Appels directs `executor`/`restore`/`snapshot` | Exclusivement via socket Unix `/run/deb-slim/worker.sock` (`0660 root:deb-slim-ipc`) |
| Identité IPC | Aucune | `SO_PEERCRED` noyau (`0` ou `deb-slim-web` uniquement) |
| `rules.yaml` côté web | Lecture/écriture libre | **Lecture seule** (`0640 root:deb-slim-web`, `POST /api/rules/raw` → `403`) |
| Actions réelles (`apply`/`restore`) | Directes sur flag `dry_run: false` | En 2 étapes obligatoires : `dry_run` → `plan_token` HMAC à usage unique + `confirm_irreversible: true` |
| Audit | Historique partagé | Journal JSONL append-only `root:adm 0640` écrit exclusivement par le worker |

## 2. Revue complète des routes FastAPI

| Route | Méthode | Auth | Protections actives | Opération IPC |
|---|---|---|---|---|
| `/` | `GET` | Non (shell HTML vide) | CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer` | Aucune |
| `/api/health` | `GET` | Non | Minimal (`status`, `version` uniquement) | Aucune |
| `/api/auth/status` | `GET` | Non | État booléen sans secret | Aucune |
| `/api/auth/login` | `POST` | Jeton local (`scrypt`) | Rate limit `5/min`, `Origin`, `X-Requested-With: deb-slim`, cookie `HttpOnly; SameSite=Strict` | Aucune |
| `/api/auth/logout` | `POST` | Session + CSRF | `Origin`, révocation session | Aucune |
| `/api/config/status` | `GET` | Session | `Cache-Control: no-store` | `system.ping` |
| `/api/dashboard` | `GET` | Session | `no-store` | `disk.usage`, `disk.top_home`, `rules.list`, `meta_packages.status` |
| `/api/scan` | `POST` | Session + CSRF | `Origin`, rate limit `10/min`, `validate_ipc_scan_path` (`/` et traversal refusés) | `disk.scan` |
| `/api/rules` | `GET` | Session | `read_only: true`, `no-store` | `rules.list`, `meta_packages.status` |
| `/api/rules/raw` | `GET` | Session | `read_only: true`, `no-store` | `rules.get_raw` |
| `/api/rules/raw` | `POST` | Session + CSRF | **Désactivé (`403 Forbidden`)** | Aucune |
| `/api/apply` | `POST` | Session + CSRF | `Origin`, rate limit, `dry_run` obligatoire pour obtenir `plan_token`, `confirm_irreversible=true` pour réel (`202`) | `apply.dry_run` / `apply.execute` |
| `/api/jobs/{job_id}` | `GET` | Session | UUIDv4 + isolation `peer_uid` côté worker | `job.status` |
| `/api/history` | `GET` | Session | `limit` borné `1..200`, `no-store` | `history.list` |
| `/api/snapshots` | `GET` | Session | `no-store` | `snapshots.list` |
| `/api/meta-packages` | `GET` | Session | `no-store` | `meta_packages.status` |
| `/api/restore` | `POST` | Session + CSRF | `Origin`, rate limit, `allow_expired=False` forcé, `plan_token` + `confirm_irreversible=true` (`202`) | `restore.dry_run` / `restore.execute` |

## 3. Protections applicatives et IPC vérifiées

- **Authentification locale** : le jeton brut reste dans `/etc/deb-slim/auth.token` (`root:adm 0640`), tandis que `deb-slim-web` ne lit que son empreinte `scrypt` dans `/etc/deb-slim/web-auth.hash` (`root:deb-slim-web 0640`). Comparaison en temps constant (`hmac.compare_digest`), sessions en mémoire bornées (64 max, TTL 1 h), refus fermé (`503`) si non configuré.
- **CSRF & origine** : jeton `X-CSRF-Token` aléatoire unique par session vérifié sur toutes les routes mutantes authentifiées, vérification `Origin`/`Host`, cookie `HttpOnly; SameSite=Strict`.
- **Anti-XSS & en-têtes** : `Content-Security-Policy` stricte (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy` restrictive, `Cache-Control: no-store` sur `/api/*`, échappement `escapeHtml()` côté JS et suppression de `alert`/`confirm`.
- **Limitation de débit** : fenêtres glissantes bornées (purge des buckets expirés) côté web (`5/min` login, `10/min` mutations) et côté worker (`read: 60`, `scan: 6`, `simulate: 10`, `execute: 2`).
- **Isolation du code web** : vérification AST confirmant qu'aucun import privilégié (`executor`, `restore`, `snapshot`, `rules_engine`, `meta_detector`, `logger`, `desktop_fixer`, `os_check`, `scanner`, `subprocess`, `shutil`, `yaml`) ni appel shell/destructif n'existe dans `app/main.py` ou `app/auth.py`.
- **Résilience IPC** : mapping stable des erreurs IPC vers HTTP (`503` si worker indisponible, `409` pour rejeu/`plan_token`/`rules.yaml` modifié/worker occupé, `429` sur quota, `504` sur timeout), bannière d'état côté UI, aucune trace interne exposée.

## 4. Résultats de vérification

- **Suite Python complète** : `Ran 132 tests in 18.335s — OK` (aucun échec, aucune erreur, aucun test ignoré).
  - Commande : `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=deb-slim python3 -B -m unittest discover -s deb-slim/tests -v`.
  - Nouveaux contrôles L1.3 : authentification `scrypt`, fail-closed si absent, sessions bornées TTL 1 h + CSRF par session, refus `401` sur toutes les routes protégées sans session, refus `403` sur origine croisée / CSRF invalide / `POST /api/rules/raw` / `disk.scan` sur `/`, rate limit connexion `5/min`, en-têtes CSP/`DENY`/`nosniff`/`no-store`, flux complet `apply` (`dry_run` → `plan_token` → `202` → `job.status`) sur un vrai worker Unix, `503` si worker indisponible, absence d'imports privilégiés dans `app/main.py` et `app/auth.py`, écoute `127.0.0.1` uniquement dans `deb-slim-web.service`.
- **Contrôles statiques & packaging** :
  - `AST OK` sur les 34 fichiers Python de `deb-slim/`.
  - `node --check deb-slim/static/app.js` : OK.
  - `bash -n` sur `build_deb.sh`, `DEBIAN/postinst`, `DEBIAN/prerm`, `DEBIAN/postrm`, `usr-bin-deb-slim` : OK.
  - Construction test `dpkg-deb` (`deb-slim_1.1.0_amd64.deb`, SHA256 `0c7b4711d8682d93d66827f90d4c65eb47a58fda05a6dc5290ddf0cfbb1b1e6c`) : les 3 unités systemd, `tmpfiles.d/deb-slim.conf`, `app/auth.py` et `etc/deb-slim/rules.yaml` (`0640`) sont présents ; l'ancien `deb-slim.service` et la console de démo (`server.ts`/`src/`) sont exclus.
- **Note** : `deb-slim/build/` et `deb-slim/dist/` ont été nettoyés après vérification de l'archive.


## 5. Points résiduels à valider sur VM Debian 13 (trixie)

1. Exécuter `systemd-analyze verify` et `systemd-analyze security` sur les 3 unités (`deb-slim-worker.socket`, `deb-slim-worker.service`, `deb-slim-web.service`).
2. Vérifier la compatibilité de `PrivateUsers=yes` et `MemoryDenyWriteExecute=yes` sur `deb-slim-web.service` avec `SO_PEERCRED`, Python 3.13 et `pydantic-core`.
3. Tester en réel sous `deb-slim-worker.service` : nettoyage APT (`locales-all → locales`), purge noyau (`update-initramfs` / `update-grub`), `journalctl --vacuum-time`, création et restauration de snapshot.
4. Envisager en L2 : politique de surcharge monotone optionnelle (si édition UI contrôlée souhaitée) et sécurisation séparée de la console de démo (`server.ts` / `src/`, exclue du paquet `.deb`).
