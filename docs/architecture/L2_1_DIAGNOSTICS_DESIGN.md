# Conception du module de diagnostic `deb_slim/diagnostics/` — L2.1

- **Date** : 2026-12-24
- **Statut** : Document de conception uniquement (aucun moteur implémenté dans cette étape)
- **Cible exclusive** : Debian 13 (`trixie`) + GNOME, `systemd`, Python 3.13
- **Références** : `docs/architecture/L1_1_SECURITY_DESIGN.md`, `docs/architecture/L1_2_IPC_PROTOCOL.md`, `docs/architecture/L1_SECURITY_REPORT.md`

---

## 1. Objectifs et principes directeurs

Le module indépendant `deb_slim/diagnostics/` fournira à `deb-slim 2.0` un état de santé complet, reproductible et compréhensible d'une VM Debian 13 (`trixie`), **sans jamais modifier le système**.

### Règles non négociables
1. **Strictement en lecture seule** : aucune suppression, aucun nettoyage, aucune modification de fichier, aucun redémarrage de service, aucun `apt-get update` implicite ni accès réseau sortant.
2. **Aucun faux « OK »** : une commande absente, une permission refusée ou un délai dépassé produit explicitement le statut `UNAVAILABLE`, `ERROR` ou `TIMEOUT`, jamais `OK`.
3. **Collecte bornée** : chaque commande possède un délai maximal, un plafond d'octets lus en sortie (`stdout`/`stderr`) et un nombre maximal d'éléments retournés.
4. **Hygiène des données** : aucune lecture du contenu de `/etc/shadow`, clés SSH privées, `/etc/deb-slim/auth.token`, jetons d'environnement ou lignes de journaux brutes potentiellement sensibles (troncature et masquage systématiques).
5. **Compatibilité avec la séparation de privilèges L1** : les collectes nécessitant une visibilité système (`systemd`, `journalctl`, `/etc/ssh`, permissions `deb-slim`) s'exécuteront ultérieurement dans `deb-slim-worker` via des opérations IPC en lecture seule. `deb-slim-web` n'exécutera aucune commande système locale.
6. **Dépendance OS explicite** : un contrôle initial vérifie Debian 13 (`trixie`) via `deb_slim.os_check.is_debian_trixie()`. Hors Debian 13, le diagnostic s'exécute en mode signalé (`os_supported: false`) ou refuse selon la politique CLI/worker retenue en L2.2.

---

## 2. Arborescence cible (`deb_slim/diagnostics/`)

```text
deb-slim/deb_slim/diagnostics/
├── __init__.py          # Exports publics (run_diagnostics, list_submodules, schémas)
├── models.py            # Modèle de données commun, énumérations, sérialisation JSON
├── exec_utils.py        # Exécution sûre lecture seule (shell=False, env LC_ALL=C, timeouts, caps)
├── redaction.py         # Masquage de secrets/jetons dans les extraits de journaux et config
├── runner.py            # Orchestrateur, budgets globaux, sélection de sous-modules, métriques
├── storage.py           # 1. Disques, partitions, occupation, inodes, points de montage
├── memory.py            # 2. RAM, swap, pression mémoire (PSI) et OOM récents
├── cpu.py               # 3. Charge système, informations CPU et pression CPU (PSI)
├── boot.py              # 4. Temps de démarrage, chaîne critique et état systemd global
├── apt.py               # 5. Paquets cassés, mises à jour locales, dépendances, orphelins
├── kernel.py            # 6. Noyau actif, noyaux installés, headers, redémarrage requis
├── services.py          # 7. Services actifs, arrêtés, en échec et unités deb-slim
├── logs.py              # 8. Erreurs récentes journald et volume des journaux
└── security.py          # 9. Vérifications de sécurité locales non intrusives
```

### Contraintes de `exec_utils.py`
- Appels exclusivement en liste d'arguments (`shell=False`), chemins absolus ou résolus via `shutil.which` avec `LC_ALL=C`, `LANG=C`, `PATH=/usr/sbin:/usr/bin:/sbin:/bin`.
- Lecture bornée de `stdout` et `stderr` (par défaut `128 KiB`, plafond absolu `512 KiB`) et terminaison propre (`kill` après timeout).
- Détection de commande absente (`FileNotFoundError`) retournant une erreur structurée `kind="missing_command"` convertie en `CheckStatus.UNAVAILABLE`.
- Aucune commande hors liste blanche figée dans chaque sous-module.

---

## 3. Modèle de données commun

Tous les neuf sous-modules produisent des structures identiques (`schema_version = "1.0"`), sérialisables en JSON strict (compatible IPC L1 et API web).

### Énumérations

```python
class Severity(str, Enum):
    INFO = "INFO"          # Information neutre, état normal
    LOW = "LOW"            # Point d'attention mineur / amélioration possible
    MEDIUM = "MEDIUM"      # Dégradation modérée ou risque à planifier
    HIGH = "HIGH"          # Risque significatif (espace faible, paquet cassé, exposition)
    CRITICAL = "CRITICAL"  # Défaillance grave ou blocage système imminent

class CheckStatus(str, Enum):
    OK = "OK"                  # Vérification réussie, aucun problème détecté
    WARN = "WARN"              # Seuil d'alerte ou recommandation détecté
    FAIL = "FAIL"              # Anomalie confirmée
    UNAVAILABLE = "UNAVAILABLE"# Commande, fichier noyau (/proc, /sys) ou droit absent
    TIMEOUT = "TIMEOUT"        # Collecte interrompue pour dépassement de délai
    ERROR = "ERROR"            # Erreur inattendue lors de la collecte ou du parsing

class RemediationKind(str, Enum):
    NONE = "NONE"                      # Informatif uniquement
    MANUAL = "MANUAL"                  # Action manuelle documentée (sudo / config)
    DEB_SLIM_RULE = "DEB_SLIM_RULE"    # Couvert par une règle existante de deb-slim (via dry-run)
    FUTURE_ACTION = "FUTURE_ACTION"    # Candidat à une action assistée L3 (non automatique)
```

### Objets communs

```python
@dataclass(frozen=True)
class RemediationInfo:
    possible: bool                  # True si une action corrective ultérieure est envisageable
    kind: RemediationKind           # NONE | MANUAL | DEB_SLIM_RULE | FUTURE_ACTION
    reference: str | None           # ex. ID de règle deb-slim ("apt-clean", "old-kernels") ou None
    requires_reboot: bool = False
    requires_root: bool = True

@dataclass(frozen=True)
class DiagnosticCheck:
    id: str                         # Identifiant stable "<module>.<check>"
    module: str                     # storage | memory | cpu | boot | apt | kernel | services | logs | security
    title: str                      # Libellé court en français
    description: str                # Ce qui est vérifié
    status: CheckStatus             # OK | WARN | FAIL | UNAVAILABLE | TIMEOUT | ERROR
    severity: Severity              # Gravité (INFO si OK, sinon niveau du constat)
    metrics: dict[str, Any]         # Données structurées bornées et typées
    explanation: str                # Explication lisible pour un non-spécialiste
    recommendation: str             # Conseil concret et sûr
    remediation: RemediationInfo    # Possibilité d'action corrective ultérieure
    source: str                     # Commande ou fichier source (sans arguments secrets)
    duration_ms: int                # Temps de collecte de ce contrôle
    truncated: bool = False         # True si une liste/sortie a atteint son plafond
    error_detail: str | None = None # Message assaini si UNAVAILABLE/TIMEOUT/ERROR

@dataclass(frozen=True)
class SubmoduleReport:
    module: str
    status: CheckStatus             # Pire statut utile (FAIL > WARN > OK ; UNAVAILABLE/TIMEOUT/ERROR tracés)
    highest_severity: Severity
    duration_ms: int
    checks: list[DiagnosticCheck]
    skipped_count: int = 0

@dataclass(frozen=True)
class DiagnosticReport:
    schema_version: str             # "1.0"
    generated_at: str               # ISO-8601 UTC
    os_supported: bool              # True sur Debian 13 (trixie)
    os_detail: str                  # Contenu assaini /etc/debian_version ou /etc/os-release
    hostname_hash: str | None       # Optionnel / non sensible selon politique UI
    read_only: bool                 # Toujours True
    duration_ms: int
    overall_status: CheckStatus
    summary: dict[str, int]         # Compteurs : ok, warn, fail, unavailable, timeout, error, critical, high
    modules: list[SubmoduleReport]
    truncated: bool = False
```

### Limites globales de collecte (`runner.py`)
- Délai maximal par sous-module : **10 s** (`apt` et `logs` : **15 s**).
- Délai global maximal d'un rapport complet : **60 s** (les sous-modules restants sont retournés en `TIMEOUT` sans bloquer le rapport partiel).
- Taille maximale du rapport sérialisé : **1 MiB** (largement sous la limite IPC de `4 MiB`).
- Plafond de lignes/entrées : indiqué dans chaque sous-module ci-dessous (`truncated: true` si dépassé).
- Exécution séquentielle ou pool borné (`max_workers=2` max pour les lectures `/proc`, jamais de concurrence lourde sur `dpkg`/`apt`/`journalctl`).

---

## 4. Spécification détaillée des 9 sous-modules

### 4.1 `storage` — Stockage, partitions, inodes et montages
**Budget** : `10 s` · **Plafond** : `64` points de montage, `64` périphériques blocs.  
**Filtre** : exclut les pseudo-systèmes (`proc`, `sysfs`, `tmpfs` optionnellement suivi à part, `devtmpfs`, `cgroup2`, `overlay` Docker sans taille propre, `squashfs` en lecture seule pour les seuils d'alerte).

| ID stable | Description | Collecte | Gravité (si anomalie) | Résultat structuré (`metrics`) | Explication & Recommandation | Corrective ultérieure |
|---|---|---|---|---|---|---|
| `storage.block_devices` | Inventaire des disques physiques/virtuels et partitions | `lsblk -J -b -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,MODEL,RO,RM` (timeout `5 s`, fallback `/proc/partitions`) | `INFO` | `{devices: [{name, type, size_bytes, fstype, mountpoint, readonly}], count}` | Vue d'ensemble des disques et partitions présents. Recommande de vérifier la cohérence des partitions non montées si inattendues. | `NONE` |
| `storage.disk_usage` | Occupation espace disque par point de montage persistant | `os.statvfs()` sur les entrées filtrées de `/proc/self/mounts` | `MEDIUM` (≥80%), `HIGH` (≥90%), `CRITICAL` (≥95%) | `{mounts: [{mountpoint, fstype, total_bytes, used_bytes, free_bytes, used_percent}]}` | Identifie les partitions proches de la saturation. Recommande d'inspecter via `deb-slim` (`scan` + `dry-run`) avant tout nettoyage. | `DEB_SLIM_RULE` (`caches_users`, `apt`, `kernel`) |
| `storage.inodes_usage` | Occupation des inodes par point de montage persistant | `os.statvfs()` (`f_files`, `f_ffree`) | `MEDIUM` (≥80%), `HIGH` (≥90%), `CRITICAL` (≥95%) | `{mounts: [{mountpoint, total_inodes, free_inodes, used_percent}]}` | De nombreux petits fichiers peuvent saturer une partition même avec de l'espace libre. Recommande de rechercher les dossiers contenant un grand nombre de petits fichiers (caches, journaux). | `DEB_SLIM_RULE` (`caches_users`) |
| `storage.mount_options` | Vérifie les montages critiques en lecture seule involontaire ou `/tmp`/`/boot` pleins | `/proc/self/mounts` | `CRITICAL` (`/` en `ro`), `HIGH` (`/var` ou `/boot` en `ro` ou `/boot` ≥85%) | `{readonly_critical: [...], boot_used_percent}` | Un montage passé en lecture seule signale souvent une erreur disque ou de système de fichiers. Recommande de consulter les logs noyau et `fsck` en maintenance. | `MANUAL` |

---

### 4.2 `memory` — RAM, swap et pression mémoire
**Budget** : `5 s` · **Plafond** : `16` zones swap, `10` événements OOM récents.

| ID stable | Description | Collecte | Gravité (si anomalie) | Résultat structuré (`metrics`) | Explication & Recommandation | Corrective ultérieure |
|---|---|---|---|---|---|---|
| `memory.ram_usage` | Consommation RAM totale, disponible, buffers/cache | Lecture directe `/proc/meminfo` | `MEDIUM` (<15% dispo), `HIGH` (<8% dispo), `CRITICAL` (<4% dispo) | `{total_bytes, available_bytes, used_bytes, buffers_bytes, cached_bytes, used_percent}` | Distingue la mémoire réellement disponible (`MemAvailable`) du cache récupérable. Recommande de fermer ou redimensionner les applications consommatrices si `MemAvailable` reste bas. | `MANUAL` |
| `memory.swap_usage` | Présence, taille et usage du swap (partition/fichier/zram) | Lecture `/proc/swaps` + `/proc/meminfo` | `LOW` (aucun swap), `MEDIUM` (swap ≥50%), `HIGH` (swap ≥80%) | `{swap_total_bytes, swap_used_bytes, swap_free_bytes, used_percent, devices: [{path, type, size_bytes, used_bytes}]}` | Un swap fortement sollicité traduit une pression mémoire prolongée. Recommande d'ajuster la RAM de la VM ou de prévoir un espace swap adapté. | `MANUAL` |
| `memory.pressure_psi` | Pression mémoire noyau (PSI `some`/`full`) | Lecture `/proc/pressure/memory` (si disponible dans le noyau) | `MEDIUM` (`some avg60 ≥ 5%`), `HIGH` (`full avg60 ≥ 2%`) | `{some: {avg10, avg60, avg300}, full: {avg10, avg60, avg300}}` | Mesure le temps pendant lequel les processus attendent de la mémoire. Recommande d'analyser les pics de charge applicative si les moyennes restent élevées. | `MANUAL` |
| `memory.oom_events` | Détection d'interventions récentes du tueur OOM (7 jours) | `journalctl -k --since "-7 days" --no-pager -n 200` filtré sur `Out of memory\|Killed process` (timeout `5 s`, redacted) | `HIGH` (≥1 événement sur 24h), `MEDIUM` (≥1 sur 7j) | `{oom_count_7d, oom_count_24h, last_seen, affected_comms}` | Indique si le noyau a dû interrompre un processus faute de mémoire. Recommande d'augmenter la mémoire ou d'identifier le service concerné. | `MANUAL` |

---

### 4.3 `cpu` — Charge système, informations processeur et pression CPU
**Budget** : `5 s`.

| ID stable | Description | Collecte | Gravité (si anomalie) | Résultat structuré (`metrics`) | Explication & Recommandation | Corrective ultérieure |
|---|---|---|---|---|---|---|
| `cpu.info` | Architecture, modèle, nombre de vCPU / cœurs logiques | `os.cpu_count()`, `/proc/cpuinfo`, `platform.machine()` (aucun subprocess) | `INFO` | `{arch, model_name, logical_cpus, physical_cores, virtualization_hint}` | Décrit la capacité processeur de la VM. Sert de référence pour interpréter la charge système. | `NONE` |
| `cpu.load_average` | Charge système 1/5/15 min rapportée au nombre de CPU | `os.getloadavg()` / `/proc/loadavg` | `MEDIUM` (`load5 / cpus ≥ 1.0`), `HIGH` (`load5 / cpus ≥ 2.0`), `CRITICAL` (`load15 / cpus ≥ 4.0`) | `{load1, load5, load15, logical_cpus, ratio_1m, ratio_5m, ratio_15m, running_procs, total_procs}` | Compare le nombre moyen de tâches actives/en attente aux cœurs disponibles. Recommande d'examiner les processus gourmands ou les entrées/sorties bloquantes en cas de ratio durablement > 1. | `MANUAL` |
| `cpu.pressure_psi` | Pression CPU noyau (PSI `some`) | Lecture `/proc/pressure/cpu` (si exposé) | `LOW` (`avg60 ≥ 15%`), `MEDIUM` (`avg60 ≥ 35%`), `HIGH` (`avg60 ≥ 60%`) | `{some: {avg10, avg60, avg300}}` | Quantifie la contention CPU ressentie par les processus. Recommande de vérifier le dimensionnement vCPU ou les tâches en arrière-plan. | `MANUAL` |
| `cpu.uptime` | Temps de fonctionnement continu et horloge locale | Lecture `/proc/uptime` | `INFO` | `{uptime_seconds, idle_seconds, uptime_human}` | Indique depuis quand le système n'a pas redémarré (utile en complément de `kernel.reboot_required`). | `NONE` |

---

### 4.4 `boot` — Temps de démarrage et état des unités `systemd`
**Budget** : `10 s` · **Plafond** : `20` unités les plus lentes, `30` lignes de chaîne critique.

| ID stable | Description | Collecte | Gravité (si anomalie) | Résultat structuré (`metrics`) | Explication & Recommandation | Corrective ultérieure |
|---|---|---|---|---|---|---|
| `boot.system_state` | État global du gestionnaire `systemd` | `systemctl is-system-running` (timeout `4 s`) | `INFO` (`running`), `MEDIUM` (`degraded`), `HIGH` (`maintenance`/`stopping`) | `{state}` | Résume si toutes les unités attendues ont démarré correctement. Recommande de consulter `services.failed` si l'état est `degraded`. | `MANUAL` |
| `boot.startup_time` | Décomposition du temps de démarrage (noyau, userspace, total) | `systemd-analyze time` (timeout `5 s`) | `LOW` (>45 s), `MEDIUM` (>90 s), `HIGH` (>180 s) | `{firmware_s, loader_s, kernel_s, initrd_s, userspace_s, total_s}` | Mesure le temps nécessaire pour atteindre l'état opérationnel. Recommande d'inspecter `boot.slow_units` si le démarrage est anormalement long. | `MANUAL` |
| `boot.slow_units` | Top des unités les plus longues à démarrer | `systemd-analyze blame --no-pager` (timeout `5 s`, max `20` entrées) | `LOW` (unité ≥15 s), `MEDIUM` (unité ≥45 s) | `{units: [{unit, duration_s}]}` | Identifie les services ralentissant l'initialisation (attente réseau, montage lent, etc.). Recommande d'analyser leur configuration avant toute désactivation manuelle. | `MANUAL` |
| `boot.critical_chain` | Chaîne critique des dépendances de démarrage | `systemd-analyze critical-chain --no-pager` (timeout `5 s`, max `30` lignes) | `INFO` | `{lines: [...]}` | Met en évidence la séquence bloquante du démarrage. Utile pour le diagnostic avancé d'une VM lente. | `NONE` |

---

### 4.5 `apt` — Paquets cassés, mises à jour et dépendances
**Budget** : `15 s` · **Plafond** : `100` paquets par liste (`truncated: true` si dépassé).  
**Règle stricte** : **aucun** `apt-get update` (pas d'accès réseau, pas de modification de `/var/lib/apt/lists`). L'analyse s'appuie uniquement sur la base `dpkg` et le cache APT local.

| ID stable | Description | Collecte | Gravité (si anomalie) | Résultat structuré (`metrics`) | Explication & Recommandation | Corrective ultérieure |
|---|---|---|---|---|---|---|
| `apt.broken_packages` | Paquets dans un état `dpkg` anormal (`half-configured`, `half-installed`, `unpacked`, etc.) | `dpkg-query -W -f='${Package}\t${Status}\n'` (timeout `8 s`) + `dpkg --audit` (timeout `5 s`) | `CRITICAL` (≥1 paquet cassé) | `{broken_count, packages: [{name, status}]}` | Un paquet interrompu bloque les futures mises à jour et restaurations. Recommande `sudo dpkg --configure -a` ou `sudo apt-get install -f` après vérification. | `MANUAL` |
| `apt.dependency_health` | Vérification de cohérence globale des dépendances (simulation seule) | `apt-get check -s` (timeout `10 s`, fallback `dpkg --audit`) | `HIGH` (incohérence détectée) | `{ok, issue_summary}` | Détecte les dépendances non satisfaites sans modifier le système. Recommande de résoudre les conflits avant tout nettoyage APT. | `MANUAL` |
| `apt.pending_updates` | Mises à jour disponibles d'après le cache APT local | `apt-get -s -o Debug::NoLocking=1 upgrade` (timeout `10 s`) + horodatage `/var/lib/apt/periodic` ou `/var/lib/apt/lists` | `LOW` (mises à jour normales), `HIGH` (mises à jour de sécurité détectées), `LOW` (cache >14 j) | `{upgradable_count, security_count, cache_age_days, packages: [{name, target_version, is_security}]}` | Estime les paquets à mettre à jour à partir du cache local (sans rafraîchissement réseau). Signale si le cache semble ancien. | `MANUAL` |
| `apt.residual_configs` | Paquets supprimés avec fichiers de configuration résiduels (`rc`) | `dpkg-query -W -f='${Package}\t${Status}\n'` filtré sur `deinstall ok config-files` | `LOW` (≥10 paquets `rc`) | `{count, packages: [...]}` | Liste les anciens fichiers de configuration restés présents après suppression. Recommande un examen avant purge éventuelle. | `FUTURE_ACTION` |
| `apt.held_packages` | Paquets figés (`apt-mark hold`) | `apt-mark showhold` (timeout `5 s`) | `INFO` (ou `LOW` si >0) | `{count, packages: [...]}` | Indique les paquets bloqués contre les mises à jour automatiques. Utile pour expliquer un retard de version. | `NONE` |
| `apt.meta_packages` | Détection des méta-paquets GNOME installés | Réutilise `deb_slim.meta_detector.detect_meta_packages_with_versions()` (lecture seule) | `INFO` | `{installed: [{name, version}], has_gnome_meta}` | Explique pourquoi certaines règles APT de `deb-slim` sont protégées par défaut pour préserver GNOME. | `DEB_SLIM_RULE` (`gnome_minimal` manuel) |

---

### 4.6 `kernel` — Noyau actif et noyaux installés
**Budget** : `5 s` · **Plafond** : `32` paquets noyau.

| ID stable | Description | Collecte | Gravité (si anomalie) | Résultat structuré (`metrics`) | Explication & Recommandation | Corrective ultérieure |
|---|---|---|---|---|---|---|
| `kernel.running` | Version et architecture du noyau en cours d'exécution | `platform.release()`, `platform.version()`, `/proc/version` | `INFO` | `{release, version, arch}` | Indique précisément le noyau actuellement chargé en mémoire. | `NONE` |
| `kernel.installed_images` | Inventaire des paquets `linux-image-*` installés (et `linux-headers-*`) | `dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' 'linux-image-*' 'linux-headers-*'` (timeout `5 s`) | `LOW` (≥3 images), `MEDIUM` (≥5 images) | `{images: [{package, version, is_running}], headers_count, removable_candidates_count}` | Un nombre excessif d'anciens noyaux consomme `/boot` et `/lib/modules`. `deb-slim` conserve toujours le noyau actif et au moins un noyau de secours. | `DEB_SLIM_RULE` (`old-kernels`) |
| `kernel.reboot_required` | Détermine si un noyau plus récent est installé sans être actif ou si `/var/run/reboot-required` existe | Comparaison version triée `linux-image-*` vs `platform.release()` + existence `/run/reboot-required` | `MEDIUM` (redémarrage requis) | `{reboot_required, running_release, latest_installed_package, flag_file_present}` | Une mise à jour noyau n'est active qu'après redémarrage de la VM. Recommande de planifier un redémarrage propre. | `MANUAL` |
| `kernel.modules_present` | Vérifie la présence de `/lib/modules/<release>` et de l'initrd correspondant dans `/boot` | `Path.is_dir()` / `Path.glob()` (lecture seule) | `HIGH` (absent pour le noyau actif) | `{modules_dir_exists, initrd_exists, vmlinuz_exists}` | L'absence d'initrd ou de modules du noyau actif peut compromettre un redémarrage ou l'ajout de pilotes. | `MANUAL` |

---

### 4.7 `services` — Services actifs, arrêtés et en échec
**Budget** : `8 s` · **Plafond** : `50` services listés par catégorie (`truncated: true` si dépassé).

| ID stable | Description | Collecte | Gravité (si anomalie) | Résultat structuré (`metrics`) | Explication & Recommandation | Corrective ultérieure |
|---|---|---|---|---|---|---|
| `services.failed` | Unités `systemd` en état `failed` | `systemctl list-units --state=failed --no-legend --no-pager --output=json` (fallback texte si format absent, timeout `5 s`) | `HIGH` (≥1 unité en échec), `CRITICAL` (service critique ou `deb-slim-worker` en échec) | `{failed_count, units: [{unit, load, active, sub, description}]}` | Signale les services qui n'ont pas démarré ou se sont arrêtés sur erreur. Recommande de consulter leur journal (`journalctl -u <unit>`). | `MANUAL` |
| `services.summary` | Comptage des services actifs, arrêtés/inactifs et activés | `systemctl list-units --type=service --all --no-legend --no-pager` (timeout `6 s`) | `INFO` | `{active_count, inactive_count, failed_count, other_count, sample_active: [...]}` | Donne une vision synthétique du nombre de services chargés sur la VM. | `NONE` |
| `services.deb_slim_health` | État des unités propres à `deb-slim` (`worker.socket`, `worker.service`, `web.service`) | `systemctl show --property=LoadState,ActiveState,SubState` sur les 3 unités (timeout `4 s`) | `HIGH` (`worker.socket` ou `web.service` inactif/en échec) | `{units: {socket: {...}, worker: {...}, web: {...}}, socket_exists}` | Vérifie que la séparation web/worker est opérationnelle. Recommande de vérifier `systemctl status` si une unité est arrêtée. | `MANUAL` |
| `services.desktop_session` | Présence des services essentiels GNOME / affichage (`gdm`, `NetworkManager`, `dbus`) | `systemctl is-active` (timeout `4 s`) | `MEDIUM` (service attendu absent/inactif) | `{states: {gdm, dbus, networkmanager}}` | Aide à confirmer qu'une maintenance précédente n'a pas dégradé l'environnement de bureau. | `MANUAL` |

---

### 4.8 `logs` — Erreurs récentes et volume des journaux
**Budget** : `15 s` · **Plafond** : `50` entrées d'erreurs agrégées, `20` fichiers `/var/log` volumineux, `160` caractères max par message masqué.

| ID stable | Description | Collecte | Gravité (si anomalie) | Résultat structuré (`metrics`) | Explication & Recommandation | Corrective ultérieure |
|---|---|---|---|---|---|---|
| `logs.journal_usage` | Volume disque occupé par `systemd-journald` | `journalctl --disk-usage` (timeout `5 s`) | `LOW` (≥500 MiB), `MEDIUM` (≥1 GiB), `HIGH` (≥2 GiB) | `{journal_bytes, journal_human}` | Un journal trop volumineux peut réduire l'espace disponible sur `/var`. Recommande la règle `journalctl --vacuum-time` via simulation préalable. | `DEB_SLIM_RULE` (`journal_vacuum`) |
| `logs.recent_errors` | Comptage et regroupement des erreurs `err`/`crit`/`alert`/`emerg` sur les 24 dernières heures | `journalctl -p err..emerg --since "-24 hours" --no-pager -n 200 -o json` (timeout `8 s`, filtré + `redaction.py`) | `LOW` (1–10 erreurs), `MEDIUM` (11–50), `HIGH` (>50 ou `crit`/`emerg` présent) | `{total_sampled, sampled_limit_reached, by_priority: {...}, top_units: [{unit, count, sample_redacted}]}` | Regroupe les erreurs récentes par service afin d'identifier rapidement un composant instable, sans exposer de secrets ni lignes brutes massives. | `MANUAL` |
| `logs.var_log_files` | Fichiers les plus volumineux sous `/var/log` (sans suivre de liens symboliques) | Parcours borné `os.walk("/var/log", followlinks=False)` (max `2 000` entrées, top `20`) | `LOW` (fichier ≥100 MiB), `MEDIUM` (≥500 MiB) | `{total_bytes, largest_files: [{path, size_bytes}]}` | Détecte les journaux texte anormalement gros ou mal pivotés par `logrotate`. | `MANUAL` |
| `logs.audit_health` | Présence, mode et lisibilité du journal d'audit `deb-slim` | `os.lstat("/var/log/deb-slim-audit.jsonl")` + comptage rapide de lignes (aucune lecture de secrets) | `MEDIUM` (absent ou trop permissif > `0640`) | `{exists, mode_octal, size_bytes, is_symlink}` | Vérifie que la piste d'audit des opérations privilégiées est présente et protégée contre la lecture publique. | `MANUAL` |

---

### 4.9 `security` — Vérifications de sécurité non intrusives
**Budget** : `10 s` · **Plafond** : `64` ports en écoute, `30` chemins anormaux.  
**Principe strict** : aucune attaque, aucun scan réseau externe, aucune lecture de mots de passe/clés privées, aucun test de force brute.

| ID stable | Description | Collecte | Gravité (si anomalie) | Résultat structuré (`metrics`) | Explication & Recommandation | Corrective ultérieure |
|---|---|---|---|---|---|---|
| `security.listening_ports` | Inventaire des sockets TCP/UDP en écoute (`localhost` vs toutes interfaces) | `ss -H -tuln` (timeout `5 s`, fallback `/proc/net/tcp*`) | `INFO` (loopback seul), `MEDIUM` (service non attendu sur `0.0.0.0`/`::`, `HIGH` si port `8000` exposé hors loopback) | `{listeners: [{proto, addr, port, is_loopback}], external_count, deb_slim_exposed}` | Vérifie quels ports sont accessibles depuis le réseau, et notamment que `deb-slim` reste strictement limité à `127.0.0.1:8000`. | `MANUAL` |
| `security.ssh_config` | Contrôle passif des directives SSH clés (`PermitRootLogin`, `PasswordAuthentication`) | `sshd -T` si installé et lisible (timeout `4 s`, fallback lecture bornée de `/etc/ssh/sshd_config` sans clés) | `LOW` (`PasswordAuthentication yes`), `HIGH` (`PermitRootLogin yes`) | `{ssh_installed, permit_root_login, password_auth, pubkey_auth}` | Signale les paramètres SSH permissifs courants sur une VM Debian. Recommande l'authentification par clé et l'interdiction de connexion `root` par mot de passe. | `MANUAL` |
| `security.firewall_status` | Présence et état passif d'un pare-feu local (`nftables` / `ufw`) | `systemctl is-active nftables ufw` + existence `/etc/nftables.conf` (aucune modification ni `nft list` complet sensible) | `LOW` (aucun pare-feu actif détecté) | `{nftables_active, ufw_active, config_present}` | Indique si un filtrage réseau local est actif. Recommande d'envisager un pare-feu si la VM est joignable depuis un réseau partagé. | `MANUAL` |
| `security.unattended_upgrades` | Vérification de l'installation et de l'état de `unattended-upgrades` | `dpkg-query -W unattended-upgrades` + `systemctl is-active unattended-upgrades` | `LOW` (non installé ou inactif) | `{installed, active}` | Les mises à jour de sécurité automatiques réduisent l'exposition aux failles connues. | `MANUAL` |
| `security.deb_slim_permissions` | Contrôle des propriétaires/modes critiques de `deb-slim` | `os.lstat()` sur `/etc/deb-slim`, `rules.yaml`, `auth.token`, `web-auth.hash`, `/var/backups/deb-slim`, `/run/deb-slim/worker.sock` | `HIGH` (mode trop large, lien symbolique ou propriétaire inattendu) | `{checks: [{path, mode, uid, gid, is_symlink, ok}]}` | Vérifie que le cloisonnement de `deb-slim` est intact (pas de lecture publique des jetons, règles ni snapshots). | `MANUAL` |
| `security.core_files_perms` | Contrôle des permissions des fichiers système sensibles de base | `os.lstat()` sur `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers` (jamais lus !) | `CRITICAL` (`/etc/shadow` lisible par tous ou `/etc/passwd` inscriptible par tous) | `{files: [{path, mode, uid, gid, ok}]}` | Détecte une dégradation critique des droits d'accès de base du système sans lire le contenu des fichiers. | `MANUAL` |
| `security.pending_security_updates` | Synthèse du nombre de mises à jour de sécurité en attente (cache local) | Réutilise le résultat de `apt.pending_updates` (pas de double exécution) | `HIGH` (`security_count > 0`) | `{security_count, cache_age_days}` | Met en avant les correctifs de sécurité disponibles localement. Recommande une mise à jour planifiée via `sudo apt update && sudo apt upgrade`. | `MANUAL` |

---

## 5. Intégration future avec l'architecture L1 (`IPC`, `CLI`, `Web`)

*Cette section documente le contrat cible pour `L2.2` / `L2.3` ; aucune route ni opération n'est ajoutée dans cette étape.*

### Opérations IPC prévues (en lecture seule)
- `diagnostics.list` (`{}`) → liste des 9 sous-modules et identifiants stables de contrôles.
- `diagnostics.run` (`{modules: list[str] | null}`) → exécute tout ou partie des 9 sous-modules côté `deb-slim-worker`, avec quota dédié (ex. `4/min` par `peer_uid`) et verrou de collecte léger distinct du verrou de mutation `worker.lock` (un diagnostic ne bloque pas ni ne modifie `apply`/`restore`).
- Pour éviter un dépassement de `frame_timeout`, une exécution complète pourra retourner un `job_id` réutilisant `job.status` (modèle déjà en place en L1.2).

### Surface CLI et Web prévue
- CLI : `deb-slim diag [--module storage,apt] [--json]` (lecture seule, utilisable via socket worker ou localement sous `uid=0`).
- Web (`deb-slim-web`) : nouvel onglet **Diagnostic** authentifié (session + CSRF), uniquement en lecture seule, affichant gravité, statut, explication et recommandation ; aucune exécution de commande corrective depuis cet onglet.

### Journalisation et confidentialité
- Chaque appel `diagnostics.run` sera journalisé dans `/var/log/deb-slim-audit.jsonl` (modules demandés, durée, statut global, identité appelant).
- `redaction.py` masquera les motifs courants (jetons `Bearer`, mots de passe `password=...`, clés privées PEM, `auth.token`, cookies) avant insertion dans `metrics.sample_redacted` ou `error_detail`.

---

## 6. Stratégie de tests et découpage des prochaines étapes

### Tests prévus en L2.2 (sans accès root ni commandes réelles obligatoires)
- Validation des schémas JSON stricts et de l'unicité/stabilité de tous les IDs de contrôles.
- Simulation de commandes absentes (`FileNotFoundError` → `UNAVAILABLE`), codes de retour non nuls (`ERROR`), timeouts (`TIMEOUT`), sorties trop volumineuses (`truncated: true`).
- Vérification des seuils de gravité (`INFO` → `CRITICAL`) sur des jeux de données `/proc/meminfo`, `statvfs`, `dpkg-query`, `journalctl`, `ss`, `sshd -T` synthétiques.
- Tests de `redaction.py` (aucun secret transmis dans les extraits).
- Vérification statique AST qu'aucun sous-module de `deb_slim/diagnostics/` n'appelle `shell=True`, `unlink`/`rmtree`, `apt-get install/remove/purge`, `systemctl start/stop/restart` ou `os.chmod`/`os.chown`.

### Découpage recommandé
- **L2.2** : implémentation du socle (`models.py`, `exec_utils.py`, `redaction.py`, `runner.py`) et des 9 sous-modules + tests unitaires complets.
- **L2.3** : exposition IPC en lecture seule (`diagnostics.list`, `diagnostics.run`), sous-commande CLI `deb-slim diag` et onglet web **Diagnostic**.
- **L2.4** : validation complète sur VM Debian 13 (`trixie`) avec commandes réelles (`lsblk`, `systemd-analyze`, `journalctl`, `ss`, `sshd -T`, `dpkg-query`).
