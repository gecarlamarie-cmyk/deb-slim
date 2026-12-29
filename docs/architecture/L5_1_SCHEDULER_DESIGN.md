# Architecture L5.1 — Planification de maintenance (`systemd` timers) pour `deb-slim`

> **Statut** : Conception uniquement (aucune implémentation dans L5.1).
> **Cible** : **Debian 13 (`trixie`) + GNOME** (compatibilité headless / SSH et desktop).
> **Principe directeur** : Privilégier exclusivement les **timers `systemd` natifs** (`.timer` + `.service` `Type=oneshot`) plutôt qu'un ordonnanceur Python permanent. **Séparation stricte** entre tâches de diagnostic en lecture seule et tâches de nettoyage. **Aucune tâche destructive ou mutante n'est activée implicitement.**

---

## 1. Objectifs et non-objectifs

### 1.1 Objectifs
- Planifier de façon fiable, observable et bornée en ressources la maintenance préventive de `deb-slim` sur Debian 13.
- Exploiter l'infrastructure existante sans la dupliquer :
  - `deb-slim-worker.socket` / `deb-slim-worker.service` (IPC Unix `/run/deb-slim/worker.sock`),
  - moteur de diagnostic L2 (`storage`, `memory`, `cpu`, `boot`, `apt`, `kernel`, `services`, `logs`, `security`),
  - moteur de recommandations et d'exécution L3 (`analysis/recommender.py`, `analysis/execution.py`),
  - snapshots logiques v2 (`deb_slim/snapshot.py`) et verrous `flock`.
- Garantir que toute exécution programmée respecte les protections immuables (`DEFAULT_PROTECTED_PATHS`, `DEFAULT_PROTECTED_PACKAGES`, `GNOME_CRITICAL_PACKAGES`, dont `libmutter-*`).
- Empêcher tout conflit concurrent avec `apt`, `dpkg`, `unattended-upgrades`, `apt-daily*.service` et les autres opérations `deb-slim` (CLI, web, worker).
- Conserver un historique exploitable par la CLI, le futur Dashboard et la journalisation `journald`.

### 1.2 Non-objectifs
- Aucun démon Python résident (`APScheduler`, boucle `while True: time.sleep(...)`, thread cron interne dans `deb-slim-web` ou `deb-slim-worker`).
- Aucun appel automatique à `apt autoremove`, `apt full-upgrade`, suppression d'anciens noyaux, purge de configurations `/etc`, nettoyage `/home` sensible ou création/suppression de snapshots natifs Btrfs/LVM.
- Aucune implémentation de fichiers `.timer`, `.service` ou modules Python dans cette étape L5.1.

---

## 2. Pourquoi des timers `systemd` plutôt qu'un ordonnanceur Python permanent

| Critère | Timers `systemd` natifs | Ordonnanceur Python permanent |
| --- | --- | --- |
| **Empreinte mémoire / CPU** | **Nulle** entre deux exécutions | Processus résident permanent |
| **Persistance après arrêt/veille** | Native via `Persistent=true` | À réinventer (SQLite/JSONL, gestion fuseau/DST) |
| **Cloisonnement de sécurité** | Natif par unité (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryMax=`, `CPUQuota=`, `Nice=`, `IOSchedulingClass=idle`) | Tout le processus partage les privilèges les plus élevés |
| **Observation & contrôle admin** | `systemctl list-timers`, `journalctl -u ...`, `systemd-analyze calendar` | Outils propriétaires à maintenir |
| **Compatibilité Debian 13** | Standard du système (identique à `apt-daily.timer`, `fstrim.timer`, `logrotate.timer`) | Hors conventions Debian |
| **Cohabitation avec `deb-slim-web`** | Indépendant (le web peut être arrêté ou redémarré) | Couplage fort, risque d'exécution double |
| **Activation par défaut sûre** | Granulaire unité par unité (`systemctl enable --now <task>.timer`) | Risque d'activation globale implicite |

**Règle architecturale** : `systemd` déclenche, ordonne, isole et supervise les exécutions `oneshot`. Python exécute **une seule tâche bornée**, écrit le résultat, envoie éventuellement une notification locale non bloquante, puis quitte avec un code de retour explicite.

---

## 3. Séparation stricte des classes de tâches

Les tâches planifiables sont réparties en **deux classes hermétiques**, avec des unités `systemd`, des utilisateurs/privilèges, des journaux et des règles d'activation distincts.

| Propriété | Classe **A — Lecture seule (Observation)** | Classe **B — Nettoyage autorisé (Mutation)** |
| --- | --- | --- |
| **Unités concernées** | `daily-diagnose`, `weekly-storage`, `monthly-report`, `package-check`, `disk-thresholds` | `cache-clean` |
| **Activation à l'installation du `.deb`** | **Désactivée par défaut** (ou opt-in guidé pour le diagnostic uniquement ; proposition explicite post-install, **jamais** silencieuse pour une tâche mutante) | **STRICTEMENT DÉSACTIVÉE par défaut** (double opt-in : config + `systemctl enable --now`) |
| **Modifications disque système** | Aucune (hors écriture d'état/rapports dans son répertoire dédié) | Uniquement caches explicitement autorisés (liste blanche fermée) |
| **Interaction APT/dpkg** | Lecture seule (`dpkg-query`, `apt-cache`, simulation si sans verrou exclusif) | Soumise au verrou exclusif global + vérification des verrous `dpkg`/`apt` |
| **Snapshot logique v2 préalable** | Non requis | Obligatoire si une action touche un dépôt/paquet APT (non requis pour les caches purement régénérables explicitement listés) |
| **Cloisonnement `systemd`** | `ProtectSystem=strict`, `ReadOnlyPaths=/`, `NoNewPrivileges=yes`, `PrivateDevices=yes`, `CapabilityBoundingSet=` (vide si via IPC) | `ProtectSystem=strict`, `ReadWritePaths=` strictement énumérés (ou délégation exclusive via `deb-slim-worker`) |
| **Prise en charge dans `deb-slim-web`** | Lecture seule des rapports générés uniquement | Visualisation de l'état/historique ; activation exige droits admin locaux |

---

## 4. Modèle de tâche normalisé (`ScheduledTaskSpec`)

Toute tâche planifiée obéit à un schéma JSON/YAML déclaratif versionné (`schema_version: "1.0"`), stocké en lecture seule pour le runtime (ex. futur `/etc/deb-slim/scheduler.yaml`, déclaré dans `DEBIAN/conffiles` ou séparé de `/etc/deb-slim/rules.yaml` pour ne pas invalider le SHA-256 des règles de nettoyage).

### 4.1 Champs obligatoires

| Champ | Type | Description |
| --- | --- | --- |
| `id` | `string` | Identifiant stable (`^[a-z0-9][a-z0-9-]{1,40}$`), ex. `daily-diagnose`. |
| `version` | `string` | Version du contrat de tâche (ex. `"1.0"`). |
| `name` | `string` | Libellé court affiché dans CLI/Dashboard. |
| `kind` | `enum` | `read_only` \| `cleanup` (immutable pour un `id` donné). |
| `unit_name` | `string` | Nom d'unité `systemd` associé (ex. `deb-slim-daily-diagnose`). |
| `enabled_by_default` | `bool` | Toujours `false` pour `kind: cleanup`. |
| `destructive` | `bool` | `false` pour tout diagnostic ; `true` pour toute suppression de fichiers/caches. |
| `schedule.on_calendar` | `string` | Expression `systemd` `OnCalendar=` (ex. `*-*-* 09:15:00`). |
| `schedule.randomized_delay_sec` | `duration` | Étalement anti-pic (ex. `30m`, `2h`). |
| `schedule.persistent` | `bool` | `true` pour rattrapage après extinction (sauf contrôle temps réel trop fréquent). |
| `schedule.accuracy_sec` | `duration` | Tolérance de réveil `systemd` (ex. `15m` pour économiser la batterie). |
| `execution.user` | `string` | Utilisateur cible (`deb-slim-diag` / `deb-slim-ipc` via worker, ou `root` minimal). |
| `execution.via_worker` | `bool` | `true` si la tâche délègue ses collectes privilégiées/mutations à `deb-slim-worker.socket`. |
| `execution.timeout_sec` | `int` | Durée maximale (`TimeoutStartSec=`), empêchant toute tâche bloquée. |
| `execution.nice` / `io_class` | `int` / `enum` | Priorité basse (`Nice=15`, `IOSchedulingClass=idle`). |
| `allowed_actions` | `list[string]` | Liste blanche fermée d'opérations/catégories/IDs de règles. **Aucune wildcard `*`.** |
| `forbidden_actions` | `list[string]` | Interdictions explicites non surchargeables (ex. `apt-autoremove`, `apt-lists`, `kernel-purge`). |
| `conditions` | `object` | Prérequis `ConditionACPower`, `ConditionPathExists`, espace libre minimal, absence de verrous APT/dpkg/`deb-slim`, fenêtre horaire. |
| `failure_policy` | `object` | `max_retries`, `backoff_sec`, `on_conflict` (`defer` \| `skip`), `on_repeated_failure` (`notify` + `pause_after_n`). |
| `history` | `object` | Fichier JSONL dédié, rétention (`max_entries`, `max_age_days`), champs expurgés. |
| `notifications` | `object` | Seuil minimal (`none` \| `warning` \| `critical` \| `error`), canaux autorisés (`journal`, `desktop`, `mail_local`), anti-spam (`cooldown_sec`). |

### 4.2 Exemple illustratif de contrat (schéma cible)

```yaml
schema_version: "1.0"
id: "cache-clean"
kind: "cleanup"
unit_name: "deb-slim-cache-clean"
enabled_by_default: false          # JAMAIS activé implicitement
destructive: true
schedule:
  on_calendar: "Sun *-*-* 11:30:00"
  randomized_delay_sec: "45m"
  persistent: false                # Ne pas rattraper un nettoyage brutalement au boot
  accuracy_sec: "15m"
execution:
  user: "root"                     # ou délégation explicite à deb-slim-worker
  via_worker: true
  timeout_sec: 300
  nice: 19
  io_class: "idle"
allowed_actions:
  - "rule:cache-thumbnails"
  - "rule:cache-fontconfig"
  - "rule:apt-clean"               # Uniquement paquets .deb déjà installés (si opt-in explicite)
forbidden_actions:
  - "rule:apt-autoremove"
  - "rule:apt-lists"
  - "rule:user-trash"
  - "rule:vibe-history"
  - "rule:dup-*"
  - "kernel-purge"
  - "native-snapshot-delete"
conditions:
  require_ac_power: true
  require_no_apt_lock: true
  require_no_deb_slim_lock: true
  min_free_percent_root: 2.0       # Ne pas lancer de snapshot/cleanup complexe si / totalement saturé
  require_valid_rules_checksum: true
  dry_run_only_by_default: true    # Exige confirm_scheduled_cleanup: true en plus d'enable
failure_policy:
  on_conflict: "skip"              # Ne jamais bloquer en attendant indéfiniment
  max_retries: 0                   # Pas de retry automatique aveugle sur une tâche mutante
  pause_after_consecutive_failures: 3
notifications:
  min_severity: "warning"
  channels: ["journal", "desktop"]
  cooldown_sec: 86400
```

---

## 5. Catalogue des 6 types de tâches

| Tâche (`id`) | Classe | Fréquence (`OnCalendar=`) | Heure & étalement | `Persistent=` | Utilisateur d'exécution | Actions autorisées (liste blanche) | État initial |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`daily-diagnose`**<br>Diagnostic quotidien | **A** Lecture seule | Quotidienne | `*-*-* 09:15:00`<br>`+30m` | `true` | `deb-slim-sched` (membre `deb-slim-ipc`, sans root) via worker | `diagnostics.run` (catégories : `storage`, `memory`, `cpu`, `boot`, `apt`, `kernel`, `services`, `logs`, `security`) | Désactivée par défaut (recommandée en opt-in) |
| **`weekly-storage`**<br>Analyse hebdomadaire du stockage | **A** Lecture seule | Hebdomadaire | `Mon *-*-* 10:00:00`<br>`+45m` | `true` | `deb-slim-sched` via worker | `disk.usage`, `disk.top_home`, `disk.scan` (profondeur bornée `<= 4`, racines `/home`, `/var`, `/usr`, `/opt` uniquement — `/` interdit), comparaison tendance vs semaine précédente | Désactivée par défaut |
| **`monthly-report`**<br>Rapport mensuel | **A** Lecture seule | Mensuelle | `*-*-01 10:30:00`<br>`+1h` | `true` | `deb-slim-sched` (aucun privilège root requis) | Agrégation des historiques `diagnostics-history.jsonl`, `storage-history.jsonl`, `deb-slim-history.jsonl` et état des snapshots v2 (`snapshots.list` / `verify`) ; génération d'un rapport synthétique JSON + Markdown expurgé | Désactivée par défaut |
| **`package-check`**<br>Contrôle des paquets | **A** Lecture seule | Quotidienne ou hebdomadaire (défaut : `Wed,Sat`) | `Wed,Sat *-*-* 08:45:00`<br>`+30m` | `true` | `deb-slim-sched` via worker | `diagnostics.category` (`apt`, `kernel`), `meta_packages.status`, vérification paquets cassés / holds / anciens noyaux / écarts de simulation `apt-get -s` (sans `apt-get update` !) | Désactivée par défaut |
| **`disk-thresholds`**<br>Détection des seuils d'espace disque | **A** Lecture seule | Toutes les 6 h (ou horaire si opt-in) | `*-*-* 00/6:20:00`<br>`+10m` | `false` | `deb-slim-sched` (aucun root requis) | Lecture `statvfs` sur `/`, `/var`, `/boot`, `/boot/efi`, `/home` + alerte `warning` (>= 80 %) / `critical` (>= 90 %) et `inodes` (>= 85 %) avec hystérésis (ex. `-5 %`) et déduplication | Désactivée par défaut |
| **`cache-clean`**<br>Nettoyage des caches autorisés | **B** Nettoyage (mutante) | Hebdomadaire | `Sun *-*-* 11:30:00`<br>`+45m` | `false` | Exécution déléguée à `deb-slim-worker` (`root`) sous contrôle strict | Liste blanche **fermée** de règles `SÛR` régénérables uniquement (voir § 5.1) — **jamais** `apt-autoremove`, `apt-lists`, noyaux, corbeille ni doublons | **Strictement désactivée** (double opt-in) |

### 5.1 Règles autorisables vs interdites pour `cache-clean`

En cohérence avec `rules/rules.yaml` et L3.1/L3.2/L3.3 :

- **Admissibles (opt-in explicite règle par règle, profil `PRUDENT` maximum)** :
  - `cache-thumbnails` (`/home/*/.cache/thumbnails`),
  - `cache-fontconfig` (cache polices régénérable),
  - `apt-clean` (cache `.deb` dans `/var/cache/apt/archives/` — uniquement après vérification d'absence de verrou `apt`/`dpkg` et hors mise à jour en cours),
  - `journal-vacuum` (**optionnel avancé**, plafond minimal strict >= 14 j ou >= 200 Mo, **jamais** activé par défaut car réduit la traçabilité d'incident).
- **Non sélectionnables en tâche programmée sans action manuelle dédiée** :
  - `cache-brave-http`, `cache-mozilla`, `cache-pip`, `cache-npm`, `cache-uv`, `cache-playwright`, `cache-copilot-*` (peuvent perturber une session active ou supprimer des environnements de dev/hors-ligne ; ne doivent **jamais** être inclus implicitement),
  - `user-trash`, `user-npm-global`, `vibe-history`, `dup-*`.
- **Formellement interdites en exécution programmée** :
  - `apt-autoremove`, `apt-lists`, toute règle de risque `ATTENTION` ou `BLOQUÉ`,
  - toute suppression de paquet ou d'ancien noyau,
  - toute opération sur les snapshots natifs Btrfs/LVM ou la rotation destructive de snapshots non examinés,
  - toute règle dont le chemin ou paquet croise `DEFAULT_PROTECTED_PATHS`, `DEFAULT_PROTECTED_PACKAGES` ou `GNOME_CRITICAL_PACKAGES` (incl. `libmutter-*`).

### 5.2 Politique d'horaires et cohabitation avec les timers Debian 13

Debian 13 exécute déjà des timers système connus :
- `apt-daily.timer` (aléatoire sur 12 h, souvent 06:00 et 18:00),
- `apt-daily-upgrade.timer` (vers 06:00–07:00),
- `logrotate.timer` / `dpkg-db-backup.timer` (vers 00:00–01:00),
- `fstrim.timer` (lundi vers 00:00–01:00).

Les horaires par défaut de `deb-slim` (`08:45`–`11:30`, plus `RandomizedDelaySec=`) évitent délibérément minuit, 06:00 et 18:00, et garantissent que les rapports s'exécutent lorsque les tâches nocturnes Debian sont terminées.

---

## 6. Utilisateurs d'exécution et principe de moindre privilège

Pour préserver la séparation établie en L1 (`deb-slim-web` ≠ `deb-slim-worker`) :

| Acteur | UID / Groupe | Rôle dans la planification | Interdictions |
| --- | --- | --- | --- |
| **`deb-slim-sched`** *(nouvel utilisateur système sans login, à créer en L5.2)* | Système (`--system`), groupe primaire `deb-slim-ipc`, shell `/usr/sbin/nologin`, sans répertoire `/home` | Lance les timers de **classe A** (lecture seule) ; communique avec `deb-slim-worker.socket` via IPC ; écrit les rapports planifiés dans `/var/lib/deb-slim/scheduler/`. | Aucun accès direct en écriture à `/etc`, `/var/backups/deb-slim`, `/var/log/deb-slim-audit.jsonl`, `/home/*`. Aucune capacité Linux (`CapabilityBoundingSet=`). |
| **`deb-slim-worker`** *(existant)* | `root:root` (durci dans `deb-slim-worker.service`) | Exécute les collectes privilégiées demandées par `deb-slim-sched` et l'éventuelle exécution **classe B** (`cache-clean`) après validation complète, snapshot (si applicable) et verrous. | Refuse toute opération hors liste blanche IPC ou tout jeton/configuration invalide. |
| **`deb-slim-web`** *(existant)* | `deb-slim-web:deb-slim-ipc` | Consulte l'état des timers et les rapports déjà produits via IPC lecture seule. | **Ne crée, n'active ni ne désactive** directement d'unités `systemd`. |
| **Administrateur local (`root` / `sudo`)** | `uid=0` | Seul habilité à activer/désactiver un timer (`systemctl enable --now`), modifier `/etc/deb-slim/scheduler.yaml`, et donner le double opt-in pour `cache-clean`. | Aucun contournement des protections immuables. |

**Garde-fou important sur `SO_PEERCRED`** :
- En L1.2, `deb-slim-worker` vérifie `SO_PEERCRED` (`uid`/`gid`) du client Unix.
- L'ajout de `deb-slim-sched` exigera en L5.2 une **ACL explicite par opération IPC** :
  - `deb-slim-sched` autorisé pour : `system.ping`, `diagnostics.run`, `diagnostics.category`, `diagnostics.history`, `disk.usage`, `disk.top_home`, `disk.scan`, `meta_packages.status`, `snapshots.list`, `history.list`, et (si `cache-clean` opt-in actif) une opération dédiée `scheduler.cleanup_run` ultra-restreinte.
  - `deb-slim-sched` **refusé** pour : `restore.execute`, `apply.execute` libre, `rules.get_raw` si non nécessaire.
- Le fichier d'état `deb-slim-web` (`PrivateUsers=yes`) n'est pas modifié par L5.1.

### 6.1 Directives de durcissement `systemd` cibles

**Pour les unités de classe A (`deb-slim-{daily-diagnose,weekly-storage,monthly-report,package-check,disk-thresholds}.service`) :**
- `Type=oneshot`
- `User=deb-slim-sched` / `Group=deb-slim-ipc`
- `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `AmbientCapabilities=`
- `ProtectSystem=strict`, `ProtectHome=yes` (la lecture de `/home` pour `weekly-storage` passe exclusivement par `deb-slim-worker`)
- `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`
- `RestrictAddressFamilies=AF_UNIX` (aucun accès réseau !)
- `StateDirectory=deb-slim/scheduler`, `StateDirectoryMode=0750`
- `Nice=15`, `IOSchedulingClass=idle`, `MemoryMax=256M`, `TasksMax=32`, `TimeoutStartSec=120`

**Pour l'unité de classe B (`deb-slim-cache-clean.service`) :**
- `Type=oneshot`
- `ConditionPathExists=/etc/deb-slim/scheduler.yaml`
- `ConditionPathExists=/var/lib/deb-slim/scheduler/cleanup-enabled.flag` *(double verrou physique empêchant l'exécution même si quelqu'un active le timer par erreur)*
- `ConditionACPower=true` (configurable, `true` par défaut sur portable)
- `Nice=19`, `IOSchedulingClass=idle`, `MemoryMax=512M`, `TimeoutStartSec=300`
- Délégation au worker (`deb-slim-worker.socket`) + `ProtectSystem=strict` + `RestrictAddressFamilies=AF_UNIX` côté lanceur.

**Pour tous les `.timer` :**
- `RandomizedDelaySec=` (éviter les pics simultanés),
- `AccuracySec=15m`,
- `Persistent=true` uniquement sur les tâches de lecture seule quotidiennes/hebdo/mensuelles ; **`Persistent=false`** sur `disk-thresholds` et `cache-clean`.
- `Unit=<unit_name>.service`

---

## 7. Conditions d'exécution (garde-fous préalables)

Avant d'exécuter sa logique métier, chaque tâche évalue une séquence déterministe de préconditions. En cas de précondition non satisfaite, la tâche **n'échoue pas brutalement** : elle journalise le statut `SKIPPED` ou `DEFERRED` avec un motif précis.

| Condition | Classe A (lecture seule) | Classe B (`cache-clean`) | Comportement si non remplie |
| --- | --- | --- | --- |
| **OS cible (`Debian 13 trixie`)** | Signalé dans le rapport (`os_supported: false`) | **Bloquant** | Classe A continue (observation) ; Classe B : `SKIPPED_UNSUPPORTED_OS`. |
| **Existence & intégrité config** | Config valide, sinon valeurs sûres | `scheduler.yaml` + `rules.yaml` lisibles et checksum valide | Classe B : `SKIPPED_INVALID_CONFIG`. |
| **Flag d'opt-in explicite** | Timer activé | Timer activé **ET** `confirm_scheduled_cleanup: true` **ET** `cleanup-enabled.flag` | Classe B : `SKIPPED_NOT_OPTED_IN` (aucune suppression). |
| **Alimentation secteur (`AC`)** | Recommandé pour `weekly-storage` (non bloquant) | **Requis par défaut** (`ConditionACPower=true`) | `DEFERRED_ON_BATTERY` (reporté au prochain cycle). |
| **Absence de verrou `APT`/`dpkg`** | Vérifié pour `package-check` (si verrouillé : sauter la simulation APT) | **Strictement bloquant** | `DEFERRED_APT_BUSY` (aucune attente longue). |
| **Absence de verrou `deb-slim`** | Si `worker.lock`/`execution.lock` pris : éviter les scans lourds | **Strictement bloquant** | `DEFERRED_DEB_SLIM_BUSY`. |
| **Espace disque minimal** | Toujours exécutable (c'est le moment le plus utile !) | `cache-clean` autorisé même disque plein **sauf** création de snapshot préalable impossible | Signaler dans le rapport + alerte `critical`. |
| **Disjoncteur d'échecs (`circuit breaker`)** | Journalise sans bloquer la veille | Suspendu après `N` échecs consécutifs (défaut `3`) | `PAUSED_AFTER_FAILURES` + notification admin. |
| **Mode simulation par défaut** | N/A | **Simulation systématique** avant toute exécution réelle ; si `dry_run_only_by_default: true` non désactivé explicitement, aucune suppression | Écrit le plan simulé (`SIMULATED`) dans l'historique. |

---

## 8. Gestion des conflits (`APT`, `dpkg`, `unattended-upgrades`, `deb-slim`)

### 8.1 Sources de conflits identifiées sur Debian 13
1. **Verrous `dpkg` / `APT`** :
   - `/var/lib/dpkg/lock`
   - `/var/lib/dpkg/lock-frontend`
   - `/var/lib/apt/lists/lock`
   - `/var/cache/apt/archives/lock`
   - `/var/lib/dpkg/updates/*` (journal dpkg non vide = opération interrompue !)
2. **Services APT concurrents actifs** :
   - `apt-daily.service`, `apt-daily-upgrade.service`, `unattended-upgrades.service`, `packagekit.service`.
3. **Opérations `deb-slim` concurrentes** :
   - `/run/deb-slim/worker.lock` (déjà utilisé par `deb_slim/worker.py`),
   - `/run/deb-slim/execution.lock` (déjà utilisé par `deb_slim/analysis/execution.py`),
   - autre timer `deb-slim-*` en cours d'exécution.

### 8.2 Stratégie de résolution sans interblocage (non bloquante)

1. **Test non bloquant des verrous `APT`/`dpkg` (`flock LOCK_EX | LOCK_NB` en lecture/test uniquement)** :
   - Ne **jamais** créer ni supprimer les fichiers de verrou système `dpkg`/`apt`.
   - Si un fichier existe : tentative `fcntl.flock(fd, LOCK_EX | LOCK_NB)` (en lecture seule `O_RDONLY`, jamais de création de fichier lock manquant, fermeture immédiate si acquis pour test).
   - **Important** : sous Linux, `flock` sur un descripteur `O_RDONLY` peut ne pas voir un verrou `fcntl(F_WRLCK)` POSIX posé par `apt`/`dpkg` ! Il faut donc utiliser **`fcntl.fcntl(fd, fcntl.F_GETLK, ...)`** (ou ouverture `O_RDONLY` + `F_GETLK` avec `F_RDLCK`, ou test `F_WRLCK` si le worker a accès écriture sans tronquer ni modifier le contenu), **et** vérifier simultanément :
     - la présence de fichiers dans `/var/lib/dpkg/updates/` (signe d'interruption dpkg nécessitant `dpkg --configure -a`),
     - l'état `active`/`activating` des unités `apt-daily.service`, `apt-daily-upgrade.service`, `unattended-upgrades.service` (via `systemctl is-active`, sans privilège).
2. **Verrou exclusif `deb-slim` cohérent** :
   - Réutiliser les verrous existants `/run/deb-slim/worker.lock` et `/run/deb-slim/execution.lock`.
   - Ajouter un verrou de planification distinct **`/run/deb-slim/scheduler.lock`** (pour empêcher deux tâches planifiées lourdes de tourner simultanément), sans jamais prendre deux verrous dans un ordre différent (**ordre canonique unique** : `scheduler.lock` → `execution.lock` → `worker.lock` → contrôle `APT`/`dpkg`).
   - Les tâches **classe A** rapides (`disk-thresholds`, `monthly-report`) ne prennent **pas** `execution.lock` et restent donc observables même pendant une maintenance.
3. **Politique sur conflit** :
   - **Jamais d'attente infinie** ni de `kill` sur un processus `apt`/`dpkg`.
   - **Classe B (`cache-clean`)** : `SKIP` immédiat (`status: "DEFERRED_APT_BUSY"` ou `"DEFERRED_DEB_SLIM_BUSY"`) ; le prochain cycle planifié réessaiera naturellement.
   - **Classe A (`package-check`)** : ignore uniquement la sous-étape APT conflictuelle et marque le rapport `incomplete: true` avec `skipped_reason: "apt_lock_busy"`.
   - **Ordre `systemd`** : `After=local-fs.target network-online.target` (sans `Wants=network-online.target` bloquant) et `Conflicts=` **non utilisé** avec `apt-daily*.service` (un `Conflicts=` tuerait un `apt` en cours !).

### 8.3 Isolation vis-à-vis de `deb-slim apply` / `restore` / CLI
- Si un utilisateur lance `deb-slim apply --execute`, `deb-slim recommend --execute --confirm` ou `deb-slim restore apply --confirm` depuis la CLI ou le web, `worker.lock` / `execution.lock` sont déjà détenus.
- Le timer planifié voit immédiatement le verrou, journalise `DEFERRED_DEB_SLIM_BUSY` et quitte avec un code dédié (voir § 9) **sans** marquer le service en échec rouge `systemd`.

---

## 9. Politique d'échec, codes de retour et disjoncteur

### 9.1 Codes de sortie normalisés

| Code | Signification | Statut historique | Traitement `systemd` |
| --- | --- | --- | --- |
| `0` | Succès complet (ou simulation `SIMULATED` réussie) | `OK` / `SIMULATED` | Succès |
| `0` *(ou code neutre via `SuccessExitStatus=75`)* | Reporté proprement (verrou APT/dpkg/`deb-slim`, batterie, hors opt-in) | `DEFERRED_*` / `SKIPPED_*` | Neutre (pas d'alerte fausse) |
| `2` | Erreur de configuration / schéma invalide / OS non supporté | `CONFIG_ERROR` | Échec + notification `error` |
| `3` | Précondition sécurité violée (checksum règles invalide, snapshot échoué) | `BLOCKED` | Échec + notification `critical` |
| `4` | Échec partiel (ex. un contrôle de diagnostic en timeout, ou 1 cache non nettoyé) | `PARTIAL` | Avertissement + notification `warning` |
| `1` | Erreur d'exécution inattendue | `ERROR` | Échec + notification `error` |
| `124` | Timeout dépassé | `TIMEOUT` | Échec + notification `error` |

> L'usage de `SuccessExitStatus=75` (standard `EX_TEMPFAIL`) dans les unités `.service` permet à `deb-slim` de retourner un code distinct lisible (`75`) lorsqu'une tâche est reportée proprement pour conflit APT ou batterie, sans déclencher de faux statut `failed` dans `systemctl --failed`.

### 9.2 Politique de reprise et disjoncteur (`circuit breaker`)
- **Classe A (lecture seule)** :
  - 1 tentative supplémentaire optionnelle uniquement sur erreur transitoire (`Restart=no` côté `systemd` ; si souhaité, un seul retry interne après `backoff_sec: 30` pour une collecte IPC temporairement indisponible).
  - Les diagnostics incomplets sont **toujours persistés** avec `incomplete: true` (jamais transformés en faux `OK`).
- **Classe B (`cache-clean`)** :
  - **0 retry automatique** après une erreur réelle d'exécution ou de suppression partielle (éviter d'aggraver un incident disque/permissions).
  - **Disjoncteur** : un compteur `consecutive_failures` est persisté dans l'état du scheduler. Au-delà de `3` échecs consécutifs, la tâche passe en statut `PAUSED_AFTER_FAILURES` et refuse toute exécution ultérieure jusqu'à réarmement explicite par l'administrateur local.
- **Écriture atomique d'état** : tout fichier d'état du disjoncteur/historique est mis à jour via fichier temporaire + `fsync` + `os.replace()`.

---

## 10. Historique, rétention et expurgation des données

### 10.1 Fichiers dédiés (sans polluer `deb-slim-audit.jsonl` ni `deb-slim-history.jsonl`)

| Fichier | Producteur | Contenu | Rétention par défaut |
| --- | --- | --- | --- |
| `/var/lib/deb-slim/scheduler/runs.jsonl` | Toutes tâches A et B | Résumé d'exécution par run (`run_id`, `task_id`, `kind`, `started_at`, `duration_ms`, `exit_code`, `status`, `summary`, `skipped_reason`, `notifications_sent`) | `500` entrées max ou `180` jours, rotation atomique (`5 Mo × 3`) |
| `/var/lib/deb-slim/scheduler/storage-history.jsonl` | `weekly-storage`, `disk-thresholds` | Séries temporelles agrégées d'occupation disque (pour tendances & futur Dashboard) | `365` jours |
| `/var/lib/deb-slim/scheduler/reports/YYYY-MM.json` & `.md` | `monthly-report` | Rapport mensuel figé (synthèse diagnostic + stockage + paquets + actions + snapshots) | `12` mois |
| `/var/lib/deb-slim/scheduler/state.json` | Orchestrateur `oneshot` | État du disjoncteur, dernière notification par règle (anti-spam), dernière exécution par tâche | Persistant (permissions `0640`) |
| `/var/log/deb-slim-history.jsonl` *(existant)* | `deb-slim-worker` | Reçoit **en plus** l'entrée standard lorsqu'une exécution réelle `cache-clean` a lieu (traçabilité unifiée des mutations) | Rétention existante |
| `journald` | `systemd` (`SyslogIdentifier=deb-slim-sched-*`) | Sortie concise structurée en une ligne par événement majeur | Géré par `systemd-journald` |

### 10.2 Confidentialité et expurgation obligatoire
- Réutilisation stricte de `deb_slim/diagnostics/redaction.py` (`sanitize_diagnostic_payload`) avant toute écriture dans `runs.jsonl`, `reports/` ou notification.
- **Jamais** persistés : variables d'environnement, clés API, tokens, cookies, mots de passe, contenu de fichiers privés utilisateur, lignes `deb` APT avec identifiants (`user:pass@`).
- Les chemins personnels dans les rapports mensuels et notifications sont agrégés (ex. taille de `~/.cache`), sans lister de noms de documents privés.
- Permissions : répertoire `/var/lib/deb-slim/scheduler` en `0750` (`deb-slim-sched:deb-slim-ipc`), fichiers en `0640` (jamais world-readable).

---

## 11. Notifications (locales, opt-in, sans spam)

### 11.1 Canaux supportés par ordre de priorité
1. **`journal`** (toujours actif) : ligne structurée dans `journald` (`INFO` / `WARNING` / `ERR`), consultable via `journalctl -t deb-slim-sched-<task>`.
2. **`desktop`** (opt-in, uniquement si session GNOME active détectée) :
   - Sur Debian 13 + GNOME, un service système ne peut **pas** appeler directement `notify-send` sans le bus D-Bus utilisateur.
   - Stratégie propre et sûre : **aucune injection `su`/D-Bus fragile depuis `root`**. Le service écrit un événement non sensible dans `/var/lib/deb-slim/scheduler/notifications.jsonl` (lisible par le futur composant desktop/applet utilisateur ou via `deb-slim status` / bandeau Dashboard web).
   - Un éventuel relais utilisateur GNOME (`systemd --user` path unit `deb-slim-notify.path`) pourra être ajouté ultérieurement en option pour afficher `notify-send` proprement dans la session active.
3. **`mail_local`** (désactivé par défaut, opt-in admin pour serveurs headless) : uniquement si un MTA local est présent et explicitement configuré.
4. **Hors périmètre** : aucun webhook externe, aucun serveur SMTP distant, aucune télémétrie réseau.

### 11.2 Politique anti-spam et hystérésis
- **Seuils de gravité** : `info` (journal seul), `warning` (bandeau/desktop si opt-in), `critical` / `error` (notification prioritaire).
- **Déduplication / `cooldown_sec`** : une même alerte (ex. `disk:/var:warning`) n'est pas renvoyée plus d'une fois toutes les `24 h` (sauf aggravation `warning` → `critical`, qui notifie immédiatement).
- **Hystérésis** : pour `disk-thresholds`, l'alerte `warning` (`>= 80 %`) ne se réinitialise qu'en redescendant sous `75 %` ; `critical` (`>= 90 %`) sous `85 %`.
- **Sécurité des messages** : aucun chemin privé, aucun secret, aucun détail de pile Python dans une notification.

---

## 12. Interface CLI et intégration IPC / Web (prévues en L5.2/L5.3)

### 12.1 Commandes CLI prévues (hors implémentation L5.1)
```bash
deb-slim schedule list [--json]                  # État des 6 tâches, prochain déclenchement systemd, classe A/B
deb-slim schedule status [TASK_ID] [--json]      # Dernier run, disjoncteur, conflits récents
deb-slim schedule history [--task ID] [--limit N] [--json]
deb-slim schedule report [--month YYYY-MM] [--json]
deb-slim schedule run-once <TASK_ID> [--dry-run] # Exécution manuelle ponctuelle (via CLI admin)
deb-slim schedule enable <TASK_ID> [--confirm]   # Active le .timer (double opt-in exigé pour cache-clean)
deb-slim schedule disable <TASK_ID>              # Désactive le .timer (+ retrait flag pour cache-clean)
```

### 12.2 Nouvelles opérations IPC lecture seule envisagées (`1.x` compatible)
- `scheduler.list` — liste des tâches et prochaine échéance (lecture seule, sans modification `systemd`).
- `scheduler.history` — consultation bornée de `runs.jsonl` et `storage-history.jsonl` (expurgés).
- `scheduler.reports` — lecture du rapport mensuel JSON.
- **Refus délibéré côté web** : aucune opération IPC permettant à `deb-slim-web` d'activer un timer `cache-clean`, de modifier `scheduler.yaml`, ou de contourner `cleanup-enabled.flag`.

### 12.3 Données préparées pour le futur Dashboard
Chaque tâche expose une projection JSON compacte : `id`, `kind`, `enabled`, `next_run_at`, `last_run_at`, `last_status`, `consecutive_failures`, `paused`, `last_skipped_reason`, `disk_alerts_active`, `latest_monthly_report_id`.

---

## 13. Risques, limites et mesures d'atténuation

| Risque | Impact | Atténuation conçue |
| --- | --- | --- |
| **Suppression non désirée en tâche de fond** | Perte de cache utile / perturbation app | `cache-clean` strictement désactivé par défaut + double opt-in (`scheduler.yaml` + `cleanup-enabled.flag` + `enable --confirm`) + simulation par défaut + liste blanche fermée. |
| **Collision avec `apt upgrade` / `dpkg`** | Base dpkg verrouillée ou erreur APT | Contrôle `F_GETLK` + `/var/lib/dpkg/updates/` + unités `apt-daily*` + `Conflicts=` interdit + report propre (`DEFERRED_APT_BUSY`, exit `75`). |
| **Collision avec `deb-slim` CLI/web** | Exécution concurrente | Ordre de verrous canonique (`scheduler.lock` → `execution.lock` → `worker.lock`) + `SKIP` non bloquant. |
| **Réveil brutal de toutes les tâches au retour de veille** | Pic CPU/I/O/batterie | `RandomizedDelaySec=`, `AccuracySec=15m`, `Nice=15..19`, `IOSchedulingClass=idle`, `Persistent=false` sur `cache-clean` et `disk-thresholds`, `ConditionACPower=true` sur `cache-clean`. |
| **Boucle d'échec silencieuse ou spamming** | Usure disque / fatigue d'alerte | Disjoncteur après 3 échecs consécutifs (`PAUSED_AFTER_FAILURES`), `cooldown_sec: 86400`, hystérésis `5 %`. |
| **Fuite de données sensibles dans rapports/logs** | Exposition locale | Réutilisation obligatoire de `sanitize_diagnostic_payload`, permissions `0750`/`0640`, aucune lecture de fichiers privés utilisateur. |
| **Confusion entre `deb-slim-worker` et `deb-slim-sched`** | Élévation de privilèges | Utilisateur `deb-slim-sched` dédié sans root, ACL IPC fermée par opération, `ProtectSystem=strict`, `RestrictAddressFamilies=AF_UNIX`. |
| **Modification de `rules.yaml` cassant la traçabilité** | Dérive SHA-256 | Configuration de planification isolée dans `/etc/deb-slim/scheduler.yaml`, distincte de `/etc/deb-slim/rules.yaml`. |
| **Compatibilité `systemd` / `SO_PEERCRED` sur Debian 13** | Échec d'appel IPC | À valider explicitement sur VM Debian 13 réelle (en particulier interactions `PrivateUsers`, groupes secondaires et `F_GETLK` sur les verrous APT). |

---

## 14. Stratégie de déploiement incrémentale (hors L5.1)

| Étape | Contenu | Critères d'acceptation |
| --- | --- | --- |
| **L5.2 — Moteur de planification & unités lecture seule** | Modèle `ScheduledTaskSpec`, parseur/validateur `/etc/deb-slim/scheduler.yaml`, gestionnaire de conflits APT/dpkg/`deb-slim`, historique `runs.jsonl` & `storage-history.jsonl`, disjoncteur, unités `.timer`/`.service` **classe A uniquement** (désactivées par défaut), utilisateur `deb-slim-sched`, ACL IPC, CLI `schedule list/status/history/report/run-once`. | Tests unitaires complets (mocks verrous `F_GETLK`, `worker.lock`, batterie, disjoncteur, rotation JSONL, expurgation, `systemd-analyze verify` si disponible). |
| **L5.3 — Tâche `cache-clean` opt-in & notifications** | Unité `deb-slim-cache-clean.{timer,service}` avec double verrou (`cleanup-enabled.flag` + config), notification `notifications.jsonl` + unité optionnelle `systemd --user` GNOME, API IPC lecture seule pour le futur Dashboard. | Tests de refus sans double opt-in, refus sous verrou APT, refus si règle non autorisée, simulation par défaut, validation sur VM Debian 13 (`trixie`). |
| **L5.4 — Intégration Dashboard & documentation ops** | Vue de synthèse lecture seule dans `deb-slim-web` (état timers, alertes disque, rapports mensuels, tendances), mise à jour `README.md`, guide admin et packaging `.deb` (`postinst`/`prerm`/`postrm` propres sans activation implicite de tâche mutante). | Non-régression complète L0–L5 + tests VM Debian 13 réelle (redémarrage, veille/reprise, `apt-daily` simultané). |

---

## 15. Critères d'acceptation vérifiables (pour L5.2–L5.4)

1. Aucun démon Python permanent n'est ajouté : toute la récurrence repose sur des `.timer` `systemd`.
2. Les 5 tâches de classe A et la tâche `cache-clean` de classe B sont séparées par type, unité, utilisateur/privilèges, historique et politique d'échec.
3. Aucune tâche destructive (`cache-clean`) ne peut s'exécuter après simple installation du paquet `.deb` : triple verrou requis (`enabled` dans `scheduler.yaml`, `cleanup-enabled.flag`, `systemctl enable`).
4. Une simulation de verrou `apt`/`dpkg`, de `/var/lib/dpkg/updates/` non vide ou de `worker.lock`/`execution.lock` actif provoque un report propre (`DEFERRED_*`, exit `75`) sans modification ni erreur fatale.
5. `apt-autoremove`, `apt-lists`, les noyaux, la corbeille, les doublons et tout élément protégé (`DEFAULT_PROTECTED_*`, `GNOME_CRITICAL_PACKAGES` dont `libmutter-*`) sont formellement refusés en exécution planifiée.
6. Les rapports mensuels, historiques JSONL et notifications ne contiennent jamais de variables d'environnement, clés, tokens, mots de passe ou contenus de fichiers privés.
7. Après 3 échecs consécutifs sur `cache-clean`, le disjoncteur suspend la tâche jusqu'à intervention administrative explicite.
8. Toutes les alertes respectent l'hystérésis (5 %) et le cooldown (24 h).
