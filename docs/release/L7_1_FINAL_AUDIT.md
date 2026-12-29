# Audit final pré-publication — deb-slim 2.0 (L7.1)

**Date** : 2026-12-29  
**Périmètre** : architecture web/worker, permissions Unix, socket IPC, autorisations, commandes système, validation des entrées, moteur APT, protections de chemins, snapshots, restauration, ordonnanceur, API, CLI, journalisation, gestion des erreurs et packaging Debian.  
**Contrainte respectée** : aucun code source modifié, aucune publication effectuée.

---

## Décision de publication

> ## **NO GO**
>
> La base logicielle et l'isolation web/worker sont globalement saines (**262 tests exécutés : 260 réussis, 2 ignorés faute de PyYAML, 0 échec**), mais **deux anomalies bloquantes de packaging/installation (H-01 et H-02)** empêchent une installation fonctionnelle de la version séparée web/worker sur une machine Debian 13 vierge. Plusieurs anomalies moyennes (cohérence des protections CLI/restauration, couverture des cibles système critiques, `PrivateUsers=yes` non validé, arrêt gracieux sur `SIGTERM`) doivent également être corrigées avant toute publication.

---

## 1. Synthèse de la revue par domaine

| Domaine | État | Observations clés |
|---|---|---|
| Architecture web/worker | ✅ Solide | `app/main.py` et `app/auth.py` n'importent aucun module privilégié ; toute action système transite par socket Unix IPC. |
| Permissions Unix & packaging | ❌ Bloquant | `postinst` utilise le groupe inexistant `deb-slim-web` (H-01) ; `install.sh` active l'ancien `deb-slim.service` (H-02) ; `PrivateUsers=yes` non validé (M-01). |
| Socket IPC v1.0 | ✅ Solide | Framing binaire `>I`, JSON strict (sans `NaN`, clés dupliquées ni octet nul), fenêtre ±60 s, cache anti-rejeu, `SO_PEERCRED`, limite à 8 connexions simultanées. |
| Autorisations & CSRF | ✅ Solide | Empreinte `scrypt` (`hmac.compare_digest`), cookie `HttpOnly` + `SameSite=Strict`, CSRF par session, contrôle `Origin`, rate limiting, `cache-clean` bloqué pour non-root, `rules.yaml` en lecture seule côté web (`403`). |
| Commandes système | ⚠️ À durcir | Aucun `shell=True`, `os.system`, `eval`, `exec` ni `pickle` ; liste blanche fermée `_safe_system_command`. Manque `--` avant les noms de paquets `apt-get` (F-01). |
| Validation des paramètres | ✅ Solide | Regex et listes blanches strictes côté IPC et API ; borne des limites et des filtres. Un défaut mineur sur `max_total_mb: null` (F-04). |
| Moteur APT | ✅ Solide | Simulation `--simulate` préalable, détection de suppression de paquets protégés, blocage des restaurations non sûres. |
| Protections de chemins & paquets | ⚠️ À compléter | Secrets utilisateur et GNOME bien protégés, mais `apt`/`dpkg`/`/etc/**` absents de `DEFAULT_PROTECTED_*` (M-03) et fusion immuable non appliquée en CLI/restore direct (M-02). |
| Snapshots v2 | ✅ Solide | Manifeste JSON versionné, SHA-256 vérifiés, écriture atomique staging, permissions restrictives, expurgation des identifiants APT. |
| Restauration contrôlée | ✅ Solide | 4 phases, re-vérification pré-exécution, sauvegarde préalable `0600` des configs existantes, `full_system_restore_capable: False` assumé. |
| Ordonnanceur / maintenance | ⚠️ Partiel | Verrous `flock`, détection des conflits APT/dpkg, `cache-clean` verrouillé `root`. Mais `maintenance.task.toggle` web appelle `apply_systemd=False` (M-04). |
| API & interface web | ✅ Solide | Pas de CDN externe, pas de `style=` ni de gestionnaire inline dans `templates/index.html`, `escapeHtml()`, export HTML téléchargé en Blob. |
| CLI | ⚠️ À aligner | Contrôle OS strict Debian 13 avant opérations réelles, mais `_cmd_apply` ne passe pas par `merge_immutable_protections` (M-02). |
| Journalisation & erreurs | ⚠️ À durcir | `AuditLogger` utilise `O_NOFOLLOW` + `0640` et masque les détails internes (`ERR_INTERNAL`). `deb_slim/logger.py` n'utilise pas `O_NOFOLLOW` (F-03). |

---

## 2. Résultats des 10 scénarios obligatoires

| # | Scénario testé | Résultat observé | Verdict |
|---|---|---|---|
| 1 | Utilisateur non autorisé (socket Unix `SO_PEERCRED`) | Connexion rejetée avec `ok=False`, `ERR_UNAUTHORIZED_PEER`, entrée `DENIED` inscrite dans `audit.jsonl`. | ✅ PASS |
| 2 | Requête IPC malformée (JSON invalide, clé dupliquée, `NaN`, champ supplémentaire, schéma `9.9`) | Toutes rejetées (`ERR_INVALID_JSON` / `ERR_SCHEMA_VERSION`). | ✅ PASS |
| 3 | Tentative de commande arbitraire (`id; rm -rf /`, opération `shell.exec`) | `_safe_system_command` retourne `None` ; `validate_operation_params` rejette avec `ERR_UNKNOWN_OPERATION`. | ✅ PASS |
| 4 | Chemin interdit (`/`, `/etc`, `/etc/shadow`, `/root`, `/home/../etc/passwd`, `/boot`) | Tous rejetés côté scan IPC (`ERR_INVALID_PARAMS`). ⚠️ Hors scan, `is_path_protected('/etc/ssh/sshd_config')` retourne `False` (voir M-03). | ⚠️ PASS avec réserve |
| 5 | Paquet protégé (`gnome-shell`, `systemd`, `gdm3`, `dpkg`, `apt`) | `gnome-shell`, `systemd`, `gdm3` protégés (`True`). ⚠️ `dpkg` et `apt` retournent `False` (voir M-03). | ⚠️ PASS avec réserve |
| 6 | Simulation APT dangereuse (`Remv gnome-shell`) | `simulate_restore` retourne `safe=False` : *« La simulation menace un paquet protégé : gnome-shell »*. | ✅ PASS |
| 7 | Snapshot corrompu (altération `packages.tsv`) | `verify_snapshot` retourne `valid=False`, `status=CORRUPTED`. | ✅ PASS |
| 8 | Restauration impossible (snapshot corrompu / absent) | Refusée proprement (`CORRUPTED_SNAPSHOT` / `NOT_FOUND`), `full_system_restore_capable=False`. | ✅ PASS |
| 9 | Exécutions concurrentes (`MaintenanceLock` et verrou worker) | Second appel bloqué immédiatement (`MaintenanceLockError` / `ERR_WORKER_BUSY`). | ✅ PASS |
| 10 | Interruption d'une opération (échec snapshot préalable / `KeyboardInterrupt` sur `action="dir"`) | Échec snapshot : `apply` annulé (`ERROR`). ⚠️ `KeyboardInterrupt` pendant `_remove_path` est **propagé** sans statut `INTERRUPTED` dans `executor.run_rules` (voir M-05). | ⚠️ PASS avec réserve |

---

## 3. Anomalies classées par gravité

### Élevée (bloquantes pour publication)

- **H-01 — `chown` silencieux sur un groupe inexistant dans `packaging/DEBIAN/postinst` (l. 26–30, 48–49)**  
  Le script crée le groupe `deb-slim-ipc` et l'utilisateur `deb-slim-web` (`--ingroup deb-slim-ipc`), mais exécute `chown root:deb-slim-web` sur `/etc/deb-slim`, `rules.yaml` et `web-auth.hash` avec `2>/dev/null || true`. Le groupe `deb-slim-web` n'existant pas, ces fichiers restent `root:root 0750/0640` et le service `deb-slim-web` ne peut pas lire `web-auth.hash` ni démarrer l'authentification sur une installation neuve.  
  *Correction attendue* : utiliser `root:deb-slim-ipc` (ou créer explicitement le groupe dédié avec vérification stricte sans masquer l'erreur).

- **H-02 — `install.sh` obsolète (l. 8, 54)**  
  `install.sh` conserve `DEB_SLIM_VERSION:-1.1.0` et active l'ancien service monolithique supprimé `systemctl enable --now deb-slim.service` au lieu de `deb-slim-worker.socket` et `deb-slim-web.service`. Une installation via `install.sh` échoue ou lance une unité obsolète.  
  *Correction attendue* : aligner la version et activer `deb-slim-worker.socket` puis `deb-slim-web.service`, et documenter la vérification manuelle du script plutôt que `curl | sudo bash`.

### Moyenne

- **M-01 — `PrivateUsers=yes` non validé sur Debian 13 (`packaging/deb-slim-web.service:40`)**  
  L'isolation `PrivateUsers=yes` (déjà signalée par un commentaire interne) peut altérer la visibilité des UID/GID transmis via `SO_PEERCRED` et bloquer l'accès DAC au socket `/run/deb-slim/worker.sock` (`0660 root:deb-slim-ipc`).  
  *Correction attendue* : tester en conditions réelles sur VM Debian 13 (`trixie`) ou désactiver `PrivateUsers` si `SO_PEERCRED` ne reflète plus l'UID attendu.

- **M-02 — Fusion immuable des protections absente sur les chemins directs CLI/restauration**  
  `deb_slim/restore.py:221-228` (`_load_protected_packages`) et `deb_slim/cli.py:89-90` (`_cmd_apply`) utilisent directement `config.get("protected_packages")` / `config.get("protected_paths")` sans appeler `merge_immutable_protections(config)` (contrairement à `worker.py:380`). Vérifié par test : une liste partielle dans `rules.yaml` supprime `gnome-shell` de la liste protégée.  
  *Correction attendue* : appeler systématiquement `merge_immutable_protections(config)` dans `restore.py` et `cli.py`.

- **M-03 — Lacunes dans les protections codées en dur (`DEFAULT_PROTECTED_PACKAGES` / `DEFAULT_PROTECTED_PATHS`)**  
  `rules_engine.py` et `rules/rules.yaml` protègent bien GNOME et les secrets `/home/*`, mais ne listent pas `apt`, `dpkg`, `/etc/**`, `/etc/ssh/**`, `/boot/**` ni `/usr/bin/**` dans les garde-fous immuables.  
  *Correction attendue* : ajouter ces paquets et répertoires système critiques à la liste immuable (sans bloquer les règles APT autorisées sur `/var/lib/apt/lists` ou `/var/cache/apt/archives`).

- **M-04 — Bascule des tâches web désynchronisée des timers systemd (`worker.py:1175, 1195`)**  
  `maintenance.task.toggle` appelle `enable_task` / `disable_task` avec `apply_systemd=False`. L'interface web modifie donc uniquement l'état JSON sans activer/désactiver le timer systemd réel.  
  *Correction attendue* : soit appliquer réellement les unités des tâches lecture seule (avec contrôle d'erreur explicite), soit afficher clairement dans l'UI qu'une commande `systemctl` locale reste requise.

- **M-05 — Arrêt non gracieux des threads d'exécution et interruption `executor.run_rules`**  
  `worker.py:1557, 1625` lance `apply.execute` et `restore.execute` dans des threads `daemon=True` sans attente de fin dans `stop()` sur `SIGTERM`. De plus, `executor.run_rules()` propage `KeyboardInterrupt` pendant `_remove_path` au lieu de retourner un rapport `INTERRUPTED` journalisé.  
  *Correction attendue* : ajouter un délai de grâce (`join`) sur les jobs actifs lors de l'arrêt du worker et intercepter `KeyboardInterrupt` dans `executor.run_rules`.

### Faible

- **F-01 — Absence de séparateur `--` avant les noms de paquets `apt-get`**  
  Dans `executor.py` (l. 297, 391, 438, 529) et `restore.py` (l. 745, 1045), les noms de paquets sont passés sans `--` et sans validation regex stricte (risque théorique d'interprétation d'option si un TSV/YAML était altéré).

- **F-02 — Suppression directe de `/var/lib/apt/lists/*` (`executor.py:662-669`)**  
  Le bloc contourne `_remove_path()` et ne vérifie pas si `/var/lib/apt/lists` lui-même est un lien symbolique avant `glob("*")`.

- **F-03 — Ouverture des journaux sans `O_NOFOLLOW` ni mode `0640` (`deb_slim/logger.py:24, 70`)**  
  Contrairement à `worker.AuditLogger`, `logger.py` ouvre `deb-slim.log` et `deb-slim-history.jsonl` avec `open(..., "a")` sans protection contre les liens symboliques.

- **F-04 — Impossible de réinitialiser `max_total_mb` à `null` via l'API web (`app/main.py:883-892`)**  
  `api_admin_settings_update` ignore toute valeur `None` ; un utilisateur ayant fixé un quota disque ne peut pas le retirer depuis l'interface web.

- **F-05 — Métadonnées de packaging à finaliser (`packaging/DEBIAN/control`, `deb_slim/version.py`)**  
  `Maintainer` contient un placeholder (`maintainers@example.invalid`) et `Version` est restée à `1.1.0` au lieu de `2.0.0`.

### Informatif

- **I-01 — En-têtes HTTP mineurs (`app/main.py:247, 287`)**  
  `X-Forwarded-Proto` est pris en compte pour l'attribut `Secure` du cookie (sans risque majeur en écoute loopback strict `127.0.0.1:8000`, à restreindre si déploiement derrière proxy). La directive CSP `style-src 'self' 'unsafe-inline'` peut être resserrée en `style-src 'self'`, aucun style inline n'étant présent dans `index.html` ni `app.js`.

- **I-02 — Limites de l'environnement d'audit**  
  L'audit a été réalisé sur **Debian 12** sans `PyYAML` (2 tests ignorés), sans `fastapi` installé (stubs API utilisés) et sans PID 1 `systemd`. Une recette finale sur **VM Debian 13 (`trixie`) + GNOME** avec installation réelle du `.deb` est requise avant le passage en `GO`.

---

## 4. Plan de correction minimal avant `GO` (L7.2)

1. Corriger `packaging/DEBIAN/postinst` (`root:deb-slim-ipc`) et supprimer le masquage d'erreur sur `chown`.
2. Mettre à jour `install.sh` (`deb-slim-worker.socket` + `deb-slim-web.service` + version).
3. Appliquer `merge_immutable_protections` dans `restore.py` et `cli.py`, et compléter `DEFAULT_PROTECTED_PACKAGES` / `DEFAULT_PROTECTED_PATHS` (`apt`, `dpkg`, `/etc/**`, `/boot/**`).
4. Clarifier ou activer l'application systemd dans `maintenance.task.toggle`.
5. Ajouter l'arrêt gracieux des jobs (`SIGTERM`), la capture de `KeyboardInterrupt` dans `executor.run_rules`, le séparateur `--` pour `apt-get`, `O_NOFOLLOW` dans `logger.py` et la réinitialisation `max_total_mb: null`.
6. Valider le `.deb` complet sur VM **Debian 13 (`trixie`) + GNOME** (incluant `PrivateUsers=yes` et `PyYAML`/`FastAPI` réels), puis passer la version à `2.0.0` avec un `Maintainer` valide.
