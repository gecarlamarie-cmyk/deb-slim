# Rapport L5.2 — Moteur de maintenance programmée (`systemd` timers)

## 1. Livrables implémentés

Sous-paquet `deb_slim/maintenance/` (aucun démon Python permanent — exécutions `oneshot` déclenchées par timers `systemd` ou CLI) :

| Fichier | Rôle |
| --- | --- |
| `deb_slim/maintenance/models.py` | Contrat `ScheduledTaskSpec`, codes de sortie normalisés (`0`, `1`, `2`, `3`, `4`, `75`, `124`, `130`), validation stricte (`OnCalendar`, absence d'injection/wildcard, liste blanche fermée `cache-thumbnails`/`cache-fontconfig`/`apt-clean`), 6 tâches standard L5.1. |
| `deb_slim/maintenance/locks.py` | Verrou exclusif non bloquant `MaintenanceLock` (`scheduler.lock`), sonde des verrous externes `worker.lock`/`execution.lock`, détection POSIX `fcntl.F_GETLK` + `/var/lib/dpkg/updates/` + unités `apt-daily*`/`unattended-upgrades`. |
| `deb_slim/maintenance/systemd_units.py` | Générateur d'unités `.service`/`.timer` durcies (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `RestrictAddressFamilies=AF_UNIX`, `SuccessExitStatus=75`, `ConditionACPower=true` et `cleanup-enabled.flag` sur `cache-clean`, aucun `Conflicts=` avec `apt-daily*`) + `SystemdManager`. |
| `deb_slim/maintenance/store.py` | CRUD atomique (`tasks.json`), état & disjoncteur (`state.json`), flag `cleanup-enabled.flag`, historiques JSONL rotatifs et expurgés (`runs.jsonl`, `storage-history.jsonl`, `notifications.jsonl`), rapports mensuels `reports/YYYY-MM.{json,md}`. |
| `deb_slim/maintenance/engine.py` | Orchestrateur `MaintenanceEngine` (tâches lecture seule immédiates, nettoyage opt-in avec simulation par défaut, disjoncteur après 3 échecs consécutifs, hystérésis 5 % et cooldown 24 h avec contournement sur aggravation). |
| `deb_slim/maintenance/__init__.py` | Exports publics. |

## 2. Commandes CLI ajoutées (`deb_slim/cli.py`)

```bash
deb-slim maintenance list [--json]
deb-slim maintenance status [TASK_ID] [--json]
deb-slim maintenance run <TASK_ID> [--dry-run] [--execute] [--confirm] [--scheduled] [--reset-breaker] [--json]
deb-slim maintenance enable <TASK_ID> [--confirm] [--systemd] [--json]
deb-slim maintenance disable <TASK_ID> [--systemd] [--json]
deb-slim maintenance history [--task ID] [--limit N] [--json]
deb-slim maintenance render-units [--task ID] [--output-dir DIR] [--json]
```

Le contrôle OS `assert_debian_trixie()` s'applique à `maintenance run <task> --execute`.

## 3. Garanties de sécurité

- **Diagnostic disponible immédiatement** (`daily-diagnose`, `weekly-storage`, `monthly-report`, `package-check`, `disk-thresholds`).
- **Nettoyage (`cache-clean`) strictement désactivé par défaut** : exige `root`, `--confirm`, `confirm_scheduled_cleanup: true` et le flag physique `cleanup-enabled.flag`, uniquement sur des règles `SÛR` de la liste blanche fermée.
- **Aucune suppression de paquet, de noyau ou de fichier sensible** (les règles `apt-autoremove`, `apt-lists`, `dup-*`, `user-trash`, `vibe-history`, etc. sont refusées).
- **Conflits gérés sans blocage** : `scheduler.lock` → contrôle `execution.lock`/`worker.lock` → contrôle APT/`dpkg` → report propre (`exit 75`).
- **Correction détectée et résolue pendant les tests** : dans `_exec_disk_thresholds()`, la sauvegarde de l'état d'alertes est désormais effectuée avant `_emit_notification()` afin de ne jamais écraser les horodatages de cooldown `notifications_last_sent`.

## 4. Tests et documentation

- Suite ajoutée : `deb-slim/tests/test_maintenance.py` (10 tests couvrant modèles, CRUD, diagnostics, double opt-in, verrous concurrents, conflits APT/dpkg, batterie, `SIGINT`/`TimeoutError`, disjoncteur, hystérésis/cooldown, unités `systemd` et CLI).
- Guide d'installation / désinstallation `systemd` : `docs/maintenance/L5_2_SYSTEMD_INSTALL.md`.
- Note d'environnement : les tests `systemd` utilisent des mocks car `systemctl` / PID 1 systemd et `PyYAML` ne sont pas présents dans le conteneur ; une vérification `systemd-analyze verify` et `systemctl list-timers` reste à effectuer sur une VM Debian 13 (`trixie`) réelle.
